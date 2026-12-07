// Browser Cryptography (WebCrypto ES256 DPoP/DBSC, WebAuthn FIDO2 CTAP 2.1/2.3 ML-DSA-65)
// and Fetch/SSE Client for `firewall-api`.

import type { EcPublicJwk, P2EnforcementMode, WebAuthnAssertionPayload } from "./types.js";

function cryptoSafeSessionGet(key: string): string | null {
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function cryptoSafeSessionSet(key: string, val: string): void {
  try {
    sessionStorage.setItem(key, val);
  } catch {
    // Ignore storage restrictions
  }
}

function cryptoSafeSessionRemove(key: string): void {
  try {
    sessionStorage.removeItem(key);
  } catch {
    // Ignore storage restrictions
  }
}

let csrfToken = cryptoSafeSessionGet("fw_csrf_token") ?? "";
let dpopMode: P2EnforcementMode =
  (cryptoSafeSessionGet("fw_dpop_mode") as P2EnforcementMode | null) ?? "disabled";
let dbscMode: P2EnforcementMode =
  (cryptoSafeSessionGet("fw_dbsc_mode") as P2EnforcementMode | null) ?? "disabled";
let p2KeyPairPromise: Promise<{ privateKey: CryptoKey; publicJwk: EcPublicJwk }> | null = null;
let sseAbortController: AbortController | null = null;
let sseReconnectTimer: number | null = null;

export function getCsrfToken(): string {
  return csrfToken;
}

export function getP2Modes(): { dpop: P2EnforcementMode; dbsc: P2EnforcementMode } {
  return { dpop: dpopMode, dbsc: dbscMode };
}

const CRYPTO_IDB_NAME = "fw_gateway_p2";
const CRYPTO_IDB_STORE = "keys";
const CRYPTO_IDB_KEY = "active_session_p256";

interface StoredP2KeyRecord {
  privateKey: CryptoKey;
  publicJwk: EcPublicJwk;
}

function cryptoOpenIdb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    try {
      if (typeof indexedDB === "undefined") {
        resolve(null);
        return;
      }
      const req = indexedDB.open(CRYPTO_IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(CRYPTO_IDB_STORE)) {
          db.createObjectStore(CRYPTO_IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function cryptoLoadStoredP2Key(): Promise<StoredP2KeyRecord | null> {
  const db = await cryptoOpenIdb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(CRYPTO_IDB_STORE, "readonly");
      const req = tx.objectStore(CRYPTO_IDB_STORE).get(CRYPTO_IDB_KEY);
      req.onsuccess = () => {
        const rec = req.result as StoredP2KeyRecord | undefined;
        db.close();
        if (
          rec &&
          rec.privateKey instanceof CryptoKey &&
          rec.publicJwk &&
          typeof rec.publicJwk.x === "string" &&
          typeof rec.publicJwk.y === "string"
        ) {
          resolve(rec);
        } else {
          resolve(null);
        }
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
}

async function cryptoSaveStoredP2Key(rec: StoredP2KeyRecord): Promise<void> {
  const db = await cryptoOpenIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(CRYPTO_IDB_STORE, "readwrite");
      tx.objectStore(CRYPTO_IDB_STORE).put(rec, CRYPTO_IDB_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

export async function clearP2SigningKey(): Promise<void> {
  p2KeyPairPromise = null;
  const db = await cryptoOpenIdb();
  if (!db) return;
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(CRYPTO_IDB_STORE, "readwrite");
      tx.objectStore(CRYPTO_IDB_STORE).delete(CRYPTO_IDB_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

export function setSessionState(
  token: string,
  dpop?: P2EnforcementMode,
  dbsc?: P2EnforcementMode,
): void {
  csrfToken = token;
  if (token) {
    cryptoSafeSessionSet("fw_csrf_token", token);
  } else {
    cryptoSafeSessionRemove("fw_csrf_token");
    cryptoSafeSessionRemove("fw_dpop_mode");
    cryptoSafeSessionRemove("fw_dbsc_mode");
    void clearP2SigningKey();
  }
  if (dpop) {
    dpopMode = dpop;
    if (token) cryptoSafeSessionSet("fw_dpop_mode", dpop);
  }
  if (dbsc) {
    dbscMode = dbsc;
    if (token) cryptoSafeSessionSet("fw_dbsc_mode", dbsc);
  }
}

export function bytesToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function jsonToBase64Url(obj: unknown): string {
  return bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

export function base64UrlToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const padLen = (4 - (b64u.length % 4)) % 4;
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const bin = atob(b64);
  const ab = new ArrayBuffer(bin.length);
  const out = new Uint8Array(ab);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function sha256Hex(input: string): Promise<string> {
  if (!crypto?.subtle) {
    throw new Error("Browser does not support WebCrypto SHA-256 (HTTPS required)");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return bytesToBase64Url(digest);
}

async function ensureP2SigningKey(): Promise<{ privateKey: CryptoKey; publicJwk: EcPublicJwk }> {
  if (!crypto?.subtle) {
    throw new Error("WebCrypto is unavailable (HTTPS required for DPoP/DBSC)");
  }
  if (!p2KeyPairPromise) {
    p2KeyPairPromise = (async () => {
      const stored = await cryptoLoadStoredP2Key();
      if (stored) {
        return stored;
      }
      const pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign", "verify"],
      );
      const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const publicJwk: EcPublicJwk = {
        crv: rawJwk.crv ?? "P-256",
        kty: rawJwk.kty ?? "EC",
        x: rawJwk.x ?? "",
        y: rawJwk.y ?? "",
      };
      const record: StoredP2KeyRecord = { privateKey: pair.privateKey, publicJwk };
      await cryptoSaveStoredP2Key(record);
      return record;
    })();
  }
  return p2KeyPairPromise;
}

async function signCompactEs256Jws(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const { privateKey } = await ensureP2SigningKey();
  const hdrB64 = jsonToBase64Url(header);
  const payB64 = jsonToBase64Url(payload);
  const signingInput = `${hdrB64}.${payB64}`;
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${bytesToBase64Url(sigBuf)}`;
}

async function buildDpopProof(method: string, path: string, token: string): Promise<string> {
  const { publicJwk } = await ensureP2SigningKey();
  const cleanPath = path.split("#")[0].split("?")[0];
  const htu = `https://${window.location.host}${cleanPath.startsWith("/") ? cleanPath : `/${cleanPath}`}`;
  const jti = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const iat = Math.floor(Date.now() / 1000);
  const ath = await sha256Base64Url(token);
  return signCompactEs256Jws(
    { typ: "dpop+jwt", alg: "ES256", jwk: publicJwk },
    { htm: method.toUpperCase(), htu, jti, iat, ath },
  );
}

async function buildDbscProof(challenge: string): Promise<string> {
  const { publicJwk } = await ensureP2SigningKey();
  const iat = Math.floor(Date.now() / 1000);
  return signCompactEs256Jws(
    { typ: "dbsc+jwt", alg: "ES256", jwk: publicJwk },
    { jti: challenge, iat },
  );
}

function unquoteHeaderChallenge(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1);
  }
  return trimmed.length > 0 ? trimmed : null;
}

export async function completeDbscRegistration(initialChallenge?: string | null): Promise<string> {
  if (!crypto?.subtle) {
    throw new Error("WebCrypto is unavailable for DBSC (HTTPS required)");
  }
  let challenge = unquoteHeaderChallenge(initialChallenge ?? null);
  if (!challenge) {
    const chRes = await apiFetch("/api/v1/auth/dbsc/challenge", "POST", {});
    if (!chRes.ok) {
      throw new Error(`DBSC challenge error (${chRes.status}): ${await chRes.text()}`);
    }
    const chData = (await chRes.json()) as { challenge?: string };
    challenge =
      chData.challenge ?? unquoteHeaderChallenge(chRes.headers.get("Sec-Session-Challenge"));
  }
  if (!challenge) {
    throw new Error("DBSC challenge is empty");
  }
  const proofJwt = await buildDbscProof(challenge);
  const regRes = await apiFetch("/api/v1/auth/dbsc/register", "POST", { proof_jwt: proofJwt });
  const regText = await regRes.text();
  if (!regRes.ok) {
    throw new Error(`DBSC registration failed (${regRes.status}): ${regText}`);
  }
  return regText;
}

export async function refreshDbscSession(initialChallenge?: string | null): Promise<string> {
  if (!crypto?.subtle) {
    throw new Error("WebCrypto is unavailable for DBSC refresh");
  }
  let challenge = unquoteHeaderChallenge(initialChallenge ?? null);
  if (!challenge) {
    const chRes = await apiFetch("/api/v1/auth/dbsc/challenge", "POST", {});
    if (!chRes.ok) {
      throw new Error(`DBSC challenge error (${chRes.status}): ${await chRes.text()}`);
    }
    const chData = (await chRes.json()) as { challenge?: string };
    challenge =
      chData.challenge ?? unquoteHeaderChallenge(chRes.headers.get("Sec-Session-Challenge"));
  }
  if (!challenge) {
    throw new Error("DBSC refresh challenge is empty");
  }
  const proofJwt = await buildDbscProof(challenge);
  const refRes = await apiFetch("/api/v1/auth/dbsc/refresh", "POST", { proof_jwt: proofJwt });
  const refText = await refRes.text();
  if (!refRes.ok) {
    throw new Error(`DBSC refresh failed (${refRes.status}): ${refText}`);
  }
  return refText;
}

function isPreAuthPath(path: string): boolean {
  return (
    path === "/api/v1/auth/bootstrap" ||
    path === "/api/v1/auth/bootstrap/status" ||
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/webauthn/login" ||
    path === "/api/v1/auth/webauthn/challenge"
  );
}

export async function performWebAuthnAssertion(
  username: string,
  actionDigestHex?: string,
): Promise<WebAuthnAssertionPayload> {
  if (!navigator.credentials || typeof navigator.credentials.get !== "function") {
    throw new Error("Browser does not support WebAuthn / FIDO2 (HTTPS required)");
  }
  const chBody: Record<string, unknown> = { username };
  if (actionDigestHex) {
    chBody.action_digest_hex = actionDigestHex;
  }
  const chRes = await apiFetch("/api/v1/auth/webauthn/challenge", "POST", chBody);
  if (!chRes.ok) {
    throw new Error(`Failed to fetch WebAuthn challenge: ${await chRes.text()}`);
  }
  const chData = (await chRes.json()) as {
    challenge: string;
    rp_id: string;
    timeout_ms?: number;
    allow_credentials?: string[];
  };
  const publicKeyOptions: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToBytes(chData.challenge),
    rpId: chData.rp_id,
    timeout: chData.timeout_ms ?? 120_000,
    userVerification: "required",
  };
  if (Array.isArray(chData.allow_credentials) && chData.allow_credentials.length > 0) {
    publicKeyOptions.allowCredentials = chData.allow_credentials.map((id) => ({
      type: "public-key",
      id: base64UrlToBytes(id),
    }));
  }
  const cred = (await navigator.credentials.get({
    publicKey: publicKeyOptions,
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("FIDO2 authenticator did not return an assertion");
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    username,
    credential_id_b64: bytesToBase64Url(cred.rawId),
    authenticator_data_b64: bytesToBase64Url(resp.authenticatorData),
    client_data_json_b64: bytesToBase64Url(resp.clientDataJSON),
    signature_b64: bytesToBase64Url(resp.signature),
  };
}

export interface RegisterWebAuthnOptions {
  hasExistingKey: boolean;
  ctap23Mldsa65Enabled: boolean;
  currentPassword?: string;
  totpCode?: string;
}

export async function registerWebAuthnKey(
  username: string,
  opts: RegisterWebAuthnOptions,
): Promise<string> {
  if (!navigator.credentials || typeof navigator.credentials.create !== "function") {
    throw new Error("Browser does not support WebAuthn registration (HTTPS required)");
  }
  let stepUpAssertion: WebAuthnAssertionPayload | undefined;
  const cleanedTotp = (opts.totpCode ?? "").replace(/[\s-]+/g, "");
  if (opts.hasExistingKey) {
    const stepUpDigest = await sha256Hex(`webauthn-register:${username}`);
    stepUpAssertion = await performWebAuthnAssertion(username, stepUpDigest);
  } else {
    if (!opts.currentPassword || opts.currentPassword.length === 0) {
      throw new Error("Enter your current password to register the first FIDO2 key");
    }
    if (!/^[0-9]{6}$/.test(cleanedTotp)) {
      throw new Error("Enter a valid 6-digit TOTP code to register the first FIDO2 key");
    }
  }
  const createDigest = await sha256Hex(`webauthn-create:${username}`);
  const chRes = await apiFetch("/api/v1/auth/webauthn/challenge", "POST", {
    username,
    action_digest_hex: createDigest,
  });
  if (!chRes.ok) {
    throw new Error(`Challenge error: ${await chRes.text()}`);
  }
  const chData = (await chRes.json()) as { challenge: string; rp_id: string; timeout_ms?: number };
  const userIdBytes = new TextEncoder().encode(username);
  const pubKeyCredParams: PublicKeyCredentialParameters[] = [
    { type: "public-key", alg: -7 },
    { type: "public-key", alg: -8 },
  ];
  if (opts.ctap23Mldsa65Enabled) {
    pubKeyCredParams.push({ type: "public-key", alg: -49 });
  }
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToBytes(chData.challenge),
      rp: { id: chData.rp_id, name: "Rust NGFW Appliance" },
      user: { id: userIdBytes, name: username, displayName: username },
      pubKeyCredParams,
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
      timeout: chData.timeout_ms ?? 120_000,
      attestation: "direct",
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("FIDO2 key registration was cancelled");
  }
  const att = cred.response as AuthenticatorAttestationResponse;
  const payload: Record<string, unknown> = {
    username,
    attestation_object_b64: bytesToBase64Url(att.attestationObject),
    client_data_json_b64: bytesToBase64Url(att.clientDataJSON),
  };
  if (stepUpAssertion) {
    payload.step_up_assertion = stepUpAssertion;
  } else {
    payload.current_password = opts.currentPassword;
    payload.totp_code = cleanedTotp;
  }
  const regRes = await apiFetch("/api/v1/auth/webauthn/register", "POST", payload);
  if (!regRes.ok) {
    throw new Error(`Server key registration error: ${await regRes.text()}`);
  }
  return await regRes.text();
}

export async function apiFetch(
  path: string,
  method: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
  signal?: AbortSignal,
  allowAuthRetry = true,
): Promise<Response> {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && csrfToken) {
    headers["X-Firewall-CSRF"] = csrfToken;
  }
  let attachedDpop = false;
  if (!isPreAuthPath(path) && csrfToken && dpopMode !== "disabled" && crypto?.subtle) {
    try {
      headers["DPoP"] = await buildDpopProof(method, path, csrfToken);
      headers["Authorization"] = `DPoP ${csrfToken}`;
      attachedDpop = true;
    } catch {
      // Fallback without DPoP when WebCrypto is unavailable
    }
  }
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
  });

  if (allowAuthRetry && res.status === 401 && !isPreAuthPath(path) && csrfToken && crypto?.subtle) {
    const dbscChallenge = res.headers.get("Sec-Session-Challenge");
    if (dbscChallenge && !path.startsWith("/api/v1/auth/dbsc/")) {
      const prevDbscMode = dbscMode;
      setSessionState(csrfToken, dpopMode, "required");
      try {
        if (prevDbscMode !== "disabled") {
          try {
            await refreshDbscSession(dbscChallenge);
          } catch {
            await completeDbscRegistration();
          }
        } else {
          await completeDbscRegistration(dbscChallenge);
        }
        return apiFetch(path, method, body, extraHeaders, signal, false);
      } catch {
        return res;
      }
    }
    if (!attachedDpop) {
      const clonedText = await res.clone().text();
      if (clonedText.includes("DPoP")) {
        setSessionState(csrfToken, "required", dbscMode);
        return apiFetch(path, method, body, extraHeaders, signal, false);
      }
    }
  }
  return res;
}

export function closeEventStream(): void {
  if (sseReconnectTimer !== null) {
    window.clearTimeout(sseReconnectTimer);
    sseReconnectTimer = null;
  }
  if (sseAbortController) {
    sseAbortController.abort();
    sseAbortController = null;
  }
}

export function connectEventStream(
  onStatus: (state: "connected" | "reconnecting" | "offline", text: string) => void,
  onEvent: (payload: string) => void,
  onAuthLost: () => void,
  backoffMs = 2000,
): void {
  closeEventStream();
  const ctrl = new AbortController();
  sseAbortController = ctrl;

  const scheduleReconnect = (nextMs: number) => {
    if (ctrl.signal.aborted || !csrfToken) return;
    onStatus("reconnecting", `SSE retry in ${Math.round(nextMs / 1000)}s`);
    sseReconnectTimer = window.setTimeout(() => {
      if (!ctrl.signal.aborted && csrfToken) {
        connectEventStream(onStatus, onEvent, onAuthLost, Math.min(15_000, Math.round(nextMs * 1.5)));
      }
    }, nextMs);
  };

  void (async () => {
    try {
      const res = await apiFetch(
        "/api/v1/events/stream",
        "GET",
        undefined,
        { Accept: "text/event-stream" },
        ctrl.signal,
      );
      if (res.status === 401 || res.status === 403) {
        onStatus("offline", "SSE rejected");
        onAuthLost();
        return;
      }
      if (!res.ok || !res.body) {
        scheduleReconnect(backoffMs);
        return;
      }
      onStatus("connected", "SSE online");
      const reader = res.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffered = "";
      let eventDataLines: string[] = [];

      while (!ctrl.signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        buffered += decoder.decode(value, { stream: true });
        let nlIdx = buffered.indexOf("\n");
        while (nlIdx >= 0) {
          const rawLine = buffered.slice(0, nlIdx).replace(/\r$/, "");
          buffered = buffered.slice(nlIdx + 1);
          if (rawLine === "") {
            if (eventDataLines.length > 0) {
              const payload = eventDataLines.join("\n");
              eventDataLines = [];
              onEvent(payload);
            }
          } else if (rawLine.startsWith("data:")) {
            eventDataLines.push(rawLine.slice(5).trimStart());
          }
          nlIdx = buffered.indexOf("\n");
        }
      }
      if (!ctrl.signal.aborted) {
        scheduleReconnect(2000);
      }
    } catch {
      if (!ctrl.signal.aborted) {
        scheduleReconnect(backoffMs);
      }
    }
  })();
}

export function wrapB64AsPem(label: string, b64: string): string {
  const lines = [`-----BEGIN ${label}-----`];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push(`-----END ${label}-----`, "");
  return lines.join("\n");
}

export function triggerDownload(filename: string, content: BlobPart, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 5000);
}
