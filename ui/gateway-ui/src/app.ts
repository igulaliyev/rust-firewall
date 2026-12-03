interface StatusPayload {
  active_revision: number;
  pending_commit_id: string | null;
  pending_ttl_sec: number;
  node_id: string;
}

let csrfToken = "";

async function apiFetch(path: string, method: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (method !== "GET" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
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

async function refreshStatus(): Promise<void> {
  const res = await apiFetch("/api/v1/status", "GET");
  if (!res.ok) return;
  const data = (await res.json()) as StatusPayload;
  const out = byId<HTMLPreElement>("status-json");
  if (out) out.textContent = JSON.stringify(data, null, 2);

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
}

function showConsole(username: string): void {
  byId("auth-panel")?.classList.add("hidden");
  byId("console-panel")?.classList.remove("hidden");
  const badge = byId("auth-status");
  if (badge) badge.textContent = `Администратор: ${username}`;
  void refreshStatus();
}

document.addEventListener("DOMContentLoaded", () => {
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
      const data = (await res.json()) as { csrf_token: string };
      csrfToken = data.csrf_token;
      showConsole(username);
    } else {
      const msg = byId("auth-msg");
      if (msg) msg.textContent = `Вход отклонён: ${await res.text()}`;
    }
  });

  document.querySelectorAll<HTMLButtonElement>(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.add("hidden"));
      btn.classList.add("active");
      const target = btn.dataset.tab;
      if (target) byId(`tab-${target}`)?.classList.remove("hidden");
    });
  });

  byId("btn-refresh")?.addEventListener("click", () => void refreshStatus());
  byId("btn-confirm")?.addEventListener("click", async () => {
    await apiFetch("/api/v1/policy/confirm", "POST", {});
    await refreshStatus();
  });
  byId("btn-rollback")?.addEventListener("click", async () => {
    await apiFetch("/api/v1/policy/rollback", "POST", {});
    await refreshStatus();
  });
  byId("btn-diag")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/v1/diag/bundle", "GET");
    const out = byId("diag-out");
    if (out) out.textContent = await res.text();
  });
});
