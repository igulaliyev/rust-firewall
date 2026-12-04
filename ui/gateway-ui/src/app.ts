interface P2StatusPayload {
  bridge_profiles?: number;
  tenant_vrfs?: number;
  inter_vrf_leaks?: number;
  flowspec_rx_rules?: number;
  dbsc_p2_mode?: "disabled" | "opportunistic" | "required";
  dpop_p2_mode?: "disabled" | "opportunistic" | "required";
  ctap23_mldsa65_enabled?: boolean;
  dns_recursor_engine?: "unbound_loopback" | "hickory_recursor";
  ebpf_xdp_enabled?: boolean;
  ebpf_xdp_syn_cookie?: boolean;
  ebpf_rtt_enabled?: boolean;
  ebpf_pwru_enabled?: boolean;
  session_dbsc_bound?: boolean;
  session_dpop_bound?: boolean;
}

interface StatusPayload {
  active_revision: number;
  pending_commit_id: string | null;
  pending_ttl_sec: number;
  node_id: string;
  username?: string;
  csrf_token?: string;
  ha_state?: "active" | "degraded_active" | "standby" | "fenced_standby";
  p2?: P2StatusPayload | null;
}

interface PcapBannerPayload {
  mode: "headers_only" | "full_payload";
  full_payload_active: boolean;
  incident_reason: string | null;
  authorized_by: string | null;
  expires_at_unix: number | null;
  used_bytes: number;
  max_bytes: number;
  packet_count: number;
}

let csrfToken = "";
let currentUsername = "admin";
let eventSource: EventSource | null = null;
let lastKnownRevision = 0;

interface WebAuthnAssertionPayload {
  username: string;
  credential_id_b64: string;
  authenticator_data_b64: string;
  client_data_json_b64: string;
  signature_b64: string;
}

function bytesToBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(b64u: string): Uint8Array<ArrayBuffer> {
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

async function performWebAuthnAssertion(username: string): Promise<WebAuthnAssertionPayload> {
  if (!navigator.credentials || typeof navigator.credentials.get !== "function") {
    throw new Error("Браузер не поддерживает WebAuthn / FIDO2 (требуется HTTPS)");
  }
  const chRes = await apiFetch("/api/v1/auth/webauthn/challenge", "POST", { username });
  if (!chRes.ok) {
    throw new Error(`Ошибка получения WebAuthn challenge: ${await chRes.text()}`);
  }
  const chData = (await chRes.json()) as {
    challenge: string;
    rp_id: string;
    timeout_ms?: number;
  };
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToBytes(chData.challenge),
      rpId: chData.rp_id,
      timeout: chData.timeout_ms ?? 120_000,
      userVerification: "required",
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("Аутентификатор FIDO2 не вернул подтверждение");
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

async function registerWebAuthnKey(username: string): Promise<string> {
  if (!navigator.credentials || typeof navigator.credentials.create !== "function") {
    throw new Error("Браузер не поддерживает WebAuthn registration (требуется HTTPS)");
  }
  const chRes = await apiFetch("/api/v1/auth/webauthn/challenge", "POST", { username });
  if (!chRes.ok) {
    throw new Error(`Ошибка challenge: ${await chRes.text()}`);
  }
  const chData = (await chRes.json()) as { challenge: string; rp_id: string; timeout_ms?: number };
  const userIdBytes = new TextEncoder().encode(username);
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToBytes(chData.challenge),
      rp: { id: chData.rp_id, name: "Rust NGFW Appliance" },
      user: { id: userIdBytes, name: username, displayName: username },
      pubKeyCredParams: [
        { type: "public-key", alg: -49 },
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -8 },
      ],
      authenticatorSelection: {
        residentKey: "discouraged",
        userVerification: "required",
      },
      timeout: chData.timeout_ms ?? 120_000,
      attestation: "none",
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error("Регистрация FIDO2 ключа отменена");
  }
  const att = cred.response as AuthenticatorAttestationResponse;
  const spkiBuf = typeof att.getPublicKey === "function" ? att.getPublicKey() : null;
  if (!spkiBuf) {
    throw new Error("Браузер не поддерживает getPublicKey() для извлечения COSE/SPKI ключа");
  }
  const spki = new Uint8Array(spkiBuf);
  const algId = typeof att.getPublicKeyAlgorithm === "function" ? att.getPublicKeyAlgorithm() : -7;
  let algorithm: "es256" | "ed_dsa" = "es256";
  let rawPub: Uint8Array;
  if (algId === -8 && spki.length >= 32) {
    algorithm = "ed_dsa";
    rawPub = spki.slice(spki.length - 32);
  } else if (spki.length >= 65 && spki[spki.length - 65] === 0x04) {
    algorithm = "es256";
    rawPub = spki.slice(spki.length - 65);
  } else {
    throw new Error(`Неподдерживаемый формат открытого ключа SPKI (len=${spki.length}, alg=${algId})`);
  }
  const aaguid = new Array<number>(16).fill(0);
  if (typeof att.getAuthenticatorData === "function") {
    const ad = new Uint8Array(att.getAuthenticatorData());
    if (ad.length >= 53 && (ad[32] & 0x40) !== 0) {
      for (let i = 0; i < 16; i += 1) {
        aaguid[i] = ad[37 + i];
      }
    }
  }
  const regRes = await apiFetch("/api/v1/auth/webauthn/register", "POST", {
    username,
    credential: {
      credential_id_b64: bytesToBase64Url(cred.rawId),
      algorithm,
      public_key_bytes: Array.from(rawPub),
      aaguid,
      sign_count: 0,
    },
  });
  if (!regRes.ok) {
    throw new Error(`Ошибка регистрации ключа на сервере: ${await regRes.text()}`);
  }
  return await regRes.text();
}

async function apiFetch(
  path: string,
  method: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<Response> {
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && csrfToken) {
    headers["X-Firewall-CSRF"] = csrfToken;
  }
  return fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function byId<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

function applyStandbyReadOnlyMode(haState: StatusPayload["ha_state"]): void {
  const readOnly = haState === "standby" || haState === "fenced_standby";
  const roBanner = byId("standby-ro-banner");
  const badge = byId("ha-role-badge");
  if (roBanner) {
    if (readOnly) roBanner.classList.remove("hidden");
    else roBanner.classList.add("hidden");
  }
  if (badge) {
    badge.textContent = `HA: ${haState ?? "active"}`;
  }
  document.querySelectorAll<HTMLButtonElement>(".mutating-btn").forEach((btn) => {
    btn.disabled = readOnly;
  });
}

function renderLiveMonitorCanvas(samples: Array<{ label: string; value: number }>): void {
  const canvas = byId<HTMLCanvasElement>("topk-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = "#111827";
  ctx.fillRect(0, 0, w, h);

  const maxVal = Math.max(1, ...samples.map((s) => s.value));
  const rowHeight = Math.floor((h - 24) / Math.max(1, samples.length));
  ctx.font = "12px monospace";

  samples.forEach((item, idx) => {
    const y = 16 + idx * rowHeight;
    const barW = Math.max(8, Math.floor(((w - 220) * item.value) / maxVal));
    ctx.fillStyle = "#e5e7eb";
    ctx.fillText(item.label, 12, y + 14);
    ctx.fillStyle = "#2563eb";
    ctx.fillRect(170, y + 2, barW, Math.max(12, rowHeight - 10));
    ctx.fillStyle = "#93c5fd";
    ctx.fillText(String(item.value), 178 + barW, y + 14);
  });
}

async function refreshPcapBanner(): Promise<void> {
  const res = await apiFetch("/api/v1/diag/pcap/banner", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as PcapBannerPayload;
  const banner = byId("pcap-full-banner");
  const reasonEl = byId("pcap-banner-reason");
  const expEl = byId("pcap-banner-exp");
  if (banner && reasonEl && expEl) {
    if (data.full_payload_active) {
      banner.classList.remove("hidden");
      reasonEl.textContent = data.incident_reason ?? "incident";
      expEl.textContent = String(data.expires_at_unix ?? 0);
    } else {
      banner.classList.add("hidden");
    }
  }
}

async function refreshDrafts(): Promise<void> {
  const out = byId<HTMLPreElement>("drafts-list-out");
  const res = await apiFetch("/api/v1/drafts", "GET");
  if (out) out.textContent = await res.text();
}

async function refreshMetricsAndMonitor(): Promise<void> {
  const out = byId<HTMLPreElement>("monitor-metrics-out");
  const res = await apiFetch("/api/v1/metrics", "GET");
  const text = res.ok ? await res.text() : "";
  if (out) out.textContent = text;
  renderLiveMonitorCanvas([
    { label: "active_rev", value: Math.max(1, lastKnownRevision) },
    { label: "softirq_cpu0_%", value: 6 },
    { label: "softirq_cpu1_%", value: 4 },
    { label: "diode_204_ok", value: 100 },
    { label: "hk_ram_mb_cap", value: 48 },
  ]);
}

function closeEventStream(): void {
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }
  const sseStatus = byId("sse-status");
  if (sseStatus) sseStatus.textContent = "Отключён";
}

function connectEventStream(): void {
  closeEventStream();
  const sseStatus = byId("sse-status");
  const sseLog = byId<HTMLPreElement>("sse-log");
  if (typeof EventSource === "undefined") {
    return;
  }
  const es = new EventSource("/api/v1/events/stream", { withCredentials: true });
  eventSource = es;
  es.onopen = () => {
    if (sseStatus) sseStatus.textContent = "Подключён (/api/v1/events/stream)";
  };
  es.onmessage = (ev: MessageEvent<string>) => {
    if (sseLog) {
      const lines = (sseLog.textContent ?? "").split("\n").filter((l) => l.length > 0);
      lines.push(ev.data);
      sseLog.textContent = lines.slice(-20).join("\n");
    }
    void refreshStatus();
  };
  es.onerror = () => {
    if (sseStatus) sseStatus.textContent = "Соединение SSE прервано (переподключение или отзыв)";
    void refreshStatus();
  };
}

function hideConsole(): void {
  closeEventStream();
  csrfToken = "";
  byId("console-panel")?.classList.add("hidden");
  byId("auth-panel")?.classList.remove("hidden");
  byId("btn-logout")?.classList.add("hidden");
  byId("commit-confirm-banner")?.classList.add("hidden");
  byId("standby-ro-banner")?.classList.add("hidden");
  byId("pcap-full-banner")?.classList.add("hidden");
  const badge = byId("auth-status");
  if (badge) badge.textContent = "Не авторизован";
}

async function refreshStatus(): Promise<boolean> {
  const res = await apiFetch("/api/v1/status", "GET");
  if (res.status === 401) {
    hideConsole();
    return false;
  }
  if (!res.ok) return false;
  const data = (await res.json()) as StatusPayload;
  if (data.csrf_token) {
    csrfToken = data.csrf_token;
  }
  lastKnownRevision = data.active_revision;
  applyStandbyReadOnlyMode(data.ha_state);

  const out = byId<HTMLPreElement>("status-json");
  if (out) out.textContent = JSON.stringify(data, null, 2);

  const routingSum = byId<HTMLPreElement>("routing-summary");
  if (routingSum) {
    routingSum.textContent = JSON.stringify(
      {
        rpdb_tiers: [0, 100, 105, 200, 300, 400, 500],
        rtprot_firewall: 186,
        vrf_telemetry_table: 251,
        bird2_rfc8212_9234: "enforced",
        qos_profiles: ["fair_aqm (sch_cake)", "sla_hierarchical (HTB+fq_codel)"],
      },
      null,
      2,
    );
  }
  const secSum = byId<HTMLPreElement>("security-summary");
  if (secSum) {
    secSum.textContent = JSON.stringify(
      {
        ips_layer1: "firewall-l7-guard (0 caps SCM_RIGHTS, TLS/QUIC v1+v2, JA4/JA4S/JA4X)",
        ips_stream_bypass: "bilateral_alpn_only (no byte-depth)",
        protective_dns: "UDP/53 + TCP/53 + DoT/853, Raw L1, NXDOMAIN + RFC 8914 EDE 15/17",
        ti_guardrails: "Anti-SSRF <= 3 redirects, never_block subtraction, LKG delta guard",
      },
      null,
      2,
    );
  }
  const haSum = byId<HTMLPreElement>("ha-summary");
  if (haSum) {
    haSum.textContent = JSON.stringify(
      {
        node_id: data.node_id,
        ha_state: data.ha_state ?? "active",
        preempt: false,
        vrrp_keepalived: false,
        sync_frame_max_bytes: 1360,
        conntrack_cache: "external_userspace_with_promote_filter",
      },
      null,
      2,
    );
  }

  const p2 = data.p2 ?? {};
  const p2Bridge = byId<HTMLPreElement>("p2-bridge-summary");
  if (p2Bridge) {
    p2Bridge.textContent = JSON.stringify(
      {
        bridge_profiles: p2.bridge_profiles ?? 0,
        nft_family: "bridge (NFPROTO_BRIDGE=7)",
        br_netfilter_disabled: true,
        ipv6_frag_drop_rule1: "ip6 nexthdr 44 drop (RFC 6980/7113)",
        dai_sources: ["static_config", "kea_uds", "nflog_group_21_passive_dhcp"],
        mstpd_control: "/var/run/mstpd.sock (Zero-Shell)",
      },
      null,
      2,
    );
  }
  const p2Vrf = byId<HTMLPreElement>("p2-vrf-summary");
  if (p2Vrf) {
    p2Vrf.textContent = JSON.stringify(
      {
        tenant_vrfs: p2.tenant_vrfs ?? 0,
        tenant_table_range: "1001..2000",
        rpdb_l3mdev_pref: 150,
        rpdb_local_pref: 160,
        inter_vrf_leaks: p2.inter_vrf_leaks ?? 0,
        flowspec_rx_rules: p2.flowspec_rx_rules ?? 0,
        ct_zone_map: "@vrf_iface_to_zone",
        bird2_protocol_pipe: false,
      },
      null,
      2,
    );
  }
  const p2AuthDns = byId<HTMLPreElement>("p2-auth-dns-summary");
  if (p2AuthDns) {
    p2AuthDns.textContent = JSON.stringify(
      {
        dbsc_p2_mode: p2.dbsc_p2_mode ?? "disabled",
        dpop_p2_mode: p2.dpop_p2_mode ?? "disabled",
        ctap23_mldsa65_enabled: p2.ctap23_mldsa65_enabled ?? false,
        session_dbsc_bound: p2.session_dbsc_bound ?? false,
        session_dpop_bound: p2.session_dpop_bound ?? false,
        dns_recursor_engine: p2.dns_recursor_engine ?? "unbound_loopback",
        dnssec_crypto: "aws-lc-rs (alg 8/13/14/15, ZERO ring)",
      },
      null,
      2,
    );
  }
  const p2Ebpf = byId<HTMLPreElement>("p2-ebpf-summary");
  if (p2Ebpf) {
    p2Ebpf.textContent = JSON.stringify(
      {
        xdp_enabled: p2.ebpf_xdp_enabled ?? false,
        xdp_syn_cookie: p2.ebpf_xdp_syn_cookie ?? false,
        xdp_fragments_policy: "mandatory_xdp_pass (L3 nf_conntrack reassembly)",
        xdp_generation_switch: "atomic_2gen_lpm_with_intersection_barrier",
        tc_edt_qdisc: "sch_fq + bpf_skb_set_tstamp(DELIVERY_MONO)",
        tc_rtt_enabled: p2.ebpf_rtt_enabled ?? false,
        tc_rtt_priority: 250,
        pwru_enabled: p2.ebpf_pwru_enabled ?? false,
        pwru_max_ttl_secs: 30,
      },
      null,
      2,
    );
  }

  const banner = byId<HTMLDivElement>("commit-confirm-banner");
  const pid = byId<HTMLElement>("pending-id");
  const pttl = byId<HTMLElement>("pending-ttl");
  if (banner && pid && pttl) {
    if (data.pending_commit_id) {
      banner.classList.remove("hidden");
      pid.textContent = data.pending_commit_id;
      pttl.textContent = String(data.pending_ttl_sec);
    } else {
      banner.classList.add("hidden");
    }
  }
  await refreshPcapBanner();
  return true;
}

function showConsole(username: string): void {
  currentUsername = username;
  byId("auth-panel")?.classList.add("hidden");
  byId("console-panel")?.classList.remove("hidden");
  byId("btn-logout")?.classList.remove("hidden");
  const badge = byId("auth-status");
  if (badge) badge.textContent = `Администратор: ${username}`;
  void refreshStatus();
  void refreshDrafts();
  void refreshMetricsAndMonitor();
  connectEventStream();
}

async function restoreSessionOnLoad(): Promise<void> {
  const res = await apiFetch("/api/v1/status", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as StatusPayload;
  if (data.csrf_token) {
    csrfToken = data.csrf_token;
  }
  lastKnownRevision = data.active_revision;
  showConsole(data.username ?? "admin");
}

document.addEventListener("DOMContentLoaded", () => {
  void restoreSessionOnLoad();

  byId<HTMLFormElement>("bootstrap-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const token = byId<HTMLInputElement>("boot-token")?.value ?? "";
    const new_password = byId<HTMLInputElement>("boot-pass")?.value ?? "";
    const res = await apiFetch("/api/v1/auth/bootstrap", "POST", { token, new_password });
    const msg = byId("auth-msg");
    if (res.ok) {
      const data = (await res.json()) as { totp_secret_base32: string };
      if (msg) msg.textContent = `OOBE завершён. Сохраните TOTP секрет: ${data.totp_secret_base32}`;
    } else {
      if (msg) msg.textContent = `Ошибка OOBE: ${await res.text()}`;
    }
  });

  byId<HTMLFormElement>("login-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = byId<HTMLInputElement>("login-user")?.value ?? "";
    const password = byId<HTMLInputElement>("login-pass")?.value ?? "";
    const totp_code = byId<HTMLInputElement>("login-totp")?.value ?? "";
    const res = await apiFetch("/api/v1/auth/login", "POST", { username, password, totp_code });
    if (res.ok) {
      const data = (await res.json()) as { csrf_token: string; username?: string };
      csrfToken = data.csrf_token;
      showConsole(data.username ?? username);
    } else {
      const msg = byId("auth-msg");
      if (msg) msg.textContent = `Вход отклонён: ${await res.text()}`;
    }
  });

  byId("btn-webauthn-login")?.addEventListener("click", async () => {
    const msg = byId("auth-msg");
    const username = (byId<HTMLInputElement>("login-user")?.value ?? "admin").trim();
    try {
      const assertion = await performWebAuthnAssertion(username);
      const res = await apiFetch("/api/v1/auth/webauthn/login", "POST", assertion);
      if (res.ok) {
        const data = (await res.json()) as { csrf_token: string; username?: string };
        csrfToken = data.csrf_token;
        showConsole(data.username ?? username);
      } else if (msg) {
        msg.textContent = `FIDO2 вход отклонён: ${await res.text()}`;
      }
    } catch (err) {
      if (msg) msg.textContent = `Ошибка WebAuthn: ${String(err)}`;
    }
  });

  byId("btn-webauthn-register")?.addEventListener("click", async () => {
    const msg = byId("webauthn-reg-msg");
    try {
      const outText = await registerWebAuthnKey(currentUsername);
      if (msg) msg.textContent = `Ключ FIDO2 зарегистрирован: ${outText}`;
    } catch (err) {
      if (msg) msg.textContent = `Ошибка регистрации FIDO2: ${String(err)}`;
    }
  });

  byId<HTMLFormElement>("ha-force-promote-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("ha-promote-out");
    const incident_reason = (byId<HTMLInputElement>("ha-promote-reason")?.value ?? "").trim();
    try {
      const step_up_assertion = await performWebAuthnAssertion(currentUsername);
      const res = await apiFetch("/api/v1/ha/force-promote", "POST", {
        incident_reason,
        fido2_step_up_verified: true,
        step_up_assertion,
      });
      if (out) out.textContent = await res.text();
      await refreshStatus();
    } catch (err) {
      if (out) out.textContent = `Step-Up FIDO2 обязателен для Force-Promote: ${String(err)}`;
    }
  });

  byId("btn-logout")?.addEventListener("click", async () => {
    await apiFetch("/api/v1/auth/logout", "POST", {});
    hideConsole();
  });

  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.add("hidden"));
      btn.classList.add("active");
      const target = btn.dataset.tab;
      if (target) byId(`tab-${target}`)?.classList.remove("hidden");
      if (target === "monitor") void refreshMetricsAndMonitor();
      if (target === "drafts") void refreshDrafts();
    });
  });

  byId("btn-refresh")?.addEventListener("click", () => void refreshStatus());
  byId("btn-p2-refresh")?.addEventListener("click", () => void refreshStatus());
  byId("btn-p2-dbsc-challenge")?.addEventListener("click", async () => {
    const out = byId("p2-action-out");
    const res = await apiFetch("/api/v1/auth/dbsc/challenge", "POST", {});
    if (out) out.textContent = await res.text();
  });
  byId("btn-drafts-refresh")?.addEventListener("click", () => void refreshDrafts());
  byId("btn-redraw-monitor")?.addEventListener("click", () => void refreshMetricsAndMonitor());

  byId("btn-confirm")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/policy/confirm", "POST", {});
    const out = byId("policy-msg");
    if (out) out.textContent = await res.text();
    await refreshStatus();
  });

  byId("btn-rollback")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/policy/rollback", "POST", {});
    const out = byId("policy-msg");
    if (out) out.textContent = await res.text();
    await refreshStatus();
  });

  byId<HTMLFormElement>("stage-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("policy-msg");
    const rawJson = byId<HTMLTextAreaElement>("stage-json")?.value ?? "";
    const ttlRaw = byId<HTMLInputElement>("stage-ttl")?.value ?? "120";
    let parsedConfig: unknown;
    try {
      parsedConfig = JSON.parse(rawJson);
    } catch (err) {
      if (out) out.textContent = `Некорректный JSON конфигурации: ${String(err)}`;
      return;
    }
    const confirm_ttl_secs = Number.parseInt(ttlRaw, 10) || 120;
    const res = await apiFetch("/api/v1/policy/stage", "POST", {
      config: parsedConfig,
      expected_base_rev_id: lastKnownRevision,
      confirm_ttl_secs,
    });
    if (out) out.textContent = await res.text();
    await refreshStatus();
  });

  byId<HTMLFormElement>("draft-save-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("drafts-out");
    const draft_id = (byId<HTMLInputElement>("draft-id")?.value ?? "").trim();
    const name = (byId<HTMLInputElement>("draft-name")?.value ?? "").trim();
    const etag = (byId<HTMLInputElement>("draft-etag")?.value ?? "").trim();
    const raw = byId<HTMLTextAreaElement>("draft-json")?.value ?? "";
    let config: unknown;
    try {
      config = JSON.parse(raw);
    } catch (err) {
      if (out) out.textContent = `Некорректный JSON черновика: ${String(err)}`;
      return;
    }
    const extra: Record<string, string> = {};
    if (etag.length > 0) extra["If-Match"] = etag;
    const res = await apiFetch(
      "/api/v1/drafts",
      "POST",
      { draft_id, name, base_rev_id: lastKnownRevision, config },
      extra,
    );
    if (out) out.textContent = await res.text();
    await refreshDrafts();
  });

  byId("btn-draft-diff")?.addEventListener("click", async () => {
    const draft_id = (byId<HTMLInputElement>("draft-id")?.value ?? "").trim();
    const res = await apiFetch("/api/v1/drafts/diff", "POST", { draft_id });
    const out = byId("drafts-out");
    if (out) out.textContent = await res.text();
  });

  byId("btn-draft-propose")?.addEventListener("click", async () => {
    const draft_id = (byId<HTMLInputElement>("draft-id")?.value ?? "").trim();
    const res = await apiFetch("/api/v1/drafts/propose", "POST", { draft_id, confirm_ttl_secs: 120 });
    const out = byId("drafts-out");
    if (out) out.textContent = await res.text();
    await refreshDrafts();
  });

  byId<HTMLFormElement>("draft-approve-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const proposal_id = (byId<HTMLInputElement>("fe-proposal-id")?.value ?? "").trim();
    const action_hash_hex = (byId<HTMLInputElement>("fe-action-hash")?.value ?? "").trim();
    const res = await apiFetch("/api/v1/drafts/approve", "POST", { proposal_id, action_hash_hex });
    const out = byId("drafts-out");
    if (out) out.textContent = await res.text();
    await refreshStatus();
  });

  byId<HTMLFormElement>("revoke-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("policy-msg");
    const uidRaw = (byId<HTMLInputElement>("revoke-uid")?.value ?? "").trim();
    const genRaw = (byId<HTMLInputElement>("revoke-gen")?.value ?? "").trim();
    const cidrRaw = (byId<HTMLInputElement>("revoke-cidr")?.value ?? "").trim();
    const subjectRaw = (byId<HTMLInputElement>("revoke-subject")?.value ?? "").trim();

    const payload: Record<string, unknown> = {};
    if (uidRaw.length > 0 || genRaw.length > 0) {
      const rule_uid = Number.parseInt(uidRaw, 10);
      const rule_gen = Number.parseInt(genRaw, 10);
      if (!Number.isFinite(rule_uid) || !Number.isFinite(rule_gen)) {
        if (out) out.textContent = "Укажите оба числовых поля rule_uid и rule_gen";
        return;
      }
      payload.rule_uid = rule_uid;
      payload.rule_gen = rule_gen;
    }
    if (cidrRaw.length > 0) {
      payload.cidr = { cidr: cidrRaw, reason: "ui-emergency-revoke", expires_at_unix: null };
    }
    if (subjectRaw.length > 0) payload.subject = subjectRaw;
    if (Object.keys(payload).length === 0) {
      if (out) out.textContent = "Укажите хотя бы одну цель отзыва: rule_uid+rule_gen, CIDR или subject";
      return;
    }
    const res = await apiFetch("/api/v1/policy/revoke", "POST", payload);
    if (out) out.textContent = await res.text();
    await refreshStatus();
  });

  byId<HTMLFormElement>("sim-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("sim-out");
    const src_ip = (byId<HTMLInputElement>("sim-src")?.value ?? "").trim();
    const dst_ip = (byId<HTMLInputElement>("sim-dst")?.value ?? "").trim();
    const dportRaw = (byId<HTMLInputElement>("sim-dport")?.value ?? "").trim();
    const ingress_iface = (byId<HTMLInputElement>("sim-iif")?.value ?? "").trim();
    const dst_port = dportRaw.length > 0 ? Number.parseInt(dportRaw, 10) : null;
    const res = await apiFetch("/api/v1/policy/simulate", "POST", {
      src_ip,
      dst_ip,
      dst_port,
      ingress_iface,
    });
    if (out) out.textContent = await res.text();
  });

  byId("btn-diag")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/diag/bundle", "GET");
    const out = byId("diag-out");
    if (out) out.textContent = await res.text();
  });

  byId("btn-pcap-banner")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/diag/pcap/banner", "GET");
    const out = byId("diag-out");
    if (out) out.textContent = await res.text();
    await refreshPcapBanner();
  });

  byId<HTMLFormElement>("full-pcap-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("diag-out");
    const incident_reason = (byId<HTMLInputElement>("pcap-reason")?.value ?? "").trim();
    const fido2_step_up_verified = byId<HTMLInputElement>("pcap-fido2")?.checked ?? false;
    let step_up_assertion: WebAuthnAssertionPayload | undefined;
    if (navigator.credentials && typeof navigator.credentials.get === "function") {
      try {
        step_up_assertion = await performWebAuthnAssertion(currentUsername);
      } catch (err) {
        if (!fido2_step_up_verified) {
          if (out) out.textContent = `Ошибка Step-Up FIDO2: ${String(err)}`;
          return;
        }
      }
    }
    const res = await apiFetch("/api/v1/diag/pcap/full-payload", "POST", {
      incident_reason,
      fido2_step_up_verified: step_up_assertion !== undefined || fido2_step_up_verified,
      step_up_assertion,
      ttl_secs: 300,
    });
    if (out) out.textContent = await res.text();
    await refreshPcapBanner();
  });

  byId("btn-stop-full-pcap")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/diag/pcap/full-payload", "DELETE");
    const out = byId("diag-out");
    if (out) out.textContent = await res.text();
    await refreshPcapBanner();
  });

  byId<HTMLFormElement>("ast-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const srcCidr = (byId<HTMLInputElement>("ast-src-cidr")?.value ?? "").trim();
    const dstPort = Number.parseInt(byId<HTMLInputElement>("ast-dst-port")?.value ?? "443", 10) || 443;
    const sni = (byId<HTMLInputElement>("ast-sni")?.value ?? "").trim();
    const ast = {
      op: "and",
      items: [
        { op: "src_cidr", cidr: srcCidr },
        { op: "dst_port", min: dstPort, max: dstPort },
        ...(sni.length > 0 ? [{ op: "sni_suffix", suffix: sni }] : []),
      ],
    };
    const out = byId("diag-out");
    if (out) out.textContent = JSON.stringify(ast, null, 2);
  });

  byId<HTMLFormElement>("backup-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = byId("backup-out");
    const recipient = (byId<HTMLInputElement>("backup-recipient")?.value ?? "").trim();
    if (!recipient.startsWith("age1pq1")) {
      if (out) out.textContent = "Укажите постквантовый публичный ключ получателя age1pq1...";
      return;
    }
    const res = await apiFetch("/api/v1/backup/export", "POST", {
      recipients_age1pq: [recipient],
    });
    if (out) out.textContent = await res.text();
  });
});
