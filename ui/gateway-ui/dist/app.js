"use strict";
let csrfToken = "";
let eventSource = null;
let lastKnownRevision = 0;
async function apiFetch(path, method, body) {
    const headers = {};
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
function byId(id) {
    return document.getElementById(id);
}
function closeEventStream() {
    if (eventSource) {
        eventSource.close();
        eventSource = null;
    }
    const sseStatus = byId("sse-status");
    if (sseStatus)
        sseStatus.textContent = "Отключён";
}
function connectEventStream() {
    closeEventStream();
    const sseStatus = byId("sse-status");
    const sseLog = byId("sse-log");
    if (typeof EventSource === "undefined") {
        return;
    }
    const es = new EventSource("/api/v1/events/stream", { withCredentials: true });
    eventSource = es;
    es.onopen = () => {
        if (sseStatus)
            sseStatus.textContent = "Подключён (/api/v1/events/stream)";
    };
    es.onmessage = (ev) => {
        if (sseLog) {
            const lines = (sseLog.textContent ?? "").split("\n").filter((l) => l.length > 0);
            lines.push(ev.data);
            sseLog.textContent = lines.slice(-20).join("\n");
        }
        void refreshStatus();
    };
    es.onerror = () => {
        if (sseStatus)
            sseStatus.textContent = "Соединение SSE прервано (переподключение или отзыв)";
        void refreshStatus();
    };
}
function hideConsole() {
    closeEventStream();
    csrfToken = "";
    byId("console-panel")?.classList.add("hidden");
    byId("auth-panel")?.classList.remove("hidden");
    byId("btn-logout")?.classList.add("hidden");
    byId("commit-confirm-banner")?.classList.add("hidden");
    const badge = byId("auth-status");
    if (badge)
        badge.textContent = "Не авторизован";
}
async function refreshStatus() {
    const res = await apiFetch("/api/v1/status", "GET");
    if (res.status === 401) {
        hideConsole();
        return false;
    }
    if (!res.ok)
        return false;
    const data = (await res.json());
    if (data.csrf_token) {
        csrfToken = data.csrf_token;
    }
    lastKnownRevision = data.active_revision;
    const out = byId("status-json");
    if (out)
        out.textContent = JSON.stringify(data, null, 2);
    const banner = byId("commit-confirm-banner");
    const pid = byId("pending-id");
    const pttl = byId("pending-ttl");
    if (banner && pid && pttl) {
        if (data.pending_commit_id) {
            banner.classList.remove("hidden");
            pid.textContent = data.pending_commit_id;
            pttl.textContent = String(data.pending_ttl_sec);
        }
        else {
            banner.classList.add("hidden");
        }
    }
    return true;
}
function showConsole(username) {
    byId("auth-panel")?.classList.add("hidden");
    byId("console-panel")?.classList.remove("hidden");
    byId("btn-logout")?.classList.remove("hidden");
    const badge = byId("auth-status");
    if (badge)
        badge.textContent = `Администратор: ${username}`;
    void refreshStatus();
    connectEventStream();
}
async function restoreSessionOnLoad() {
    const res = await apiFetch("/api/v1/status", "GET");
    if (!res.ok)
        return;
    const data = (await res.json());
    if (data.csrf_token) {
        csrfToken = data.csrf_token;
    }
    lastKnownRevision = data.active_revision;
    showConsole(data.username ?? "admin");
}
document.addEventListener("DOMContentLoaded", () => {
    void restoreSessionOnLoad();
    byId("bootstrap-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const token = byId("boot-token")?.value ?? "";
        const new_password = byId("boot-pass")?.value ?? "";
        const res = await apiFetch("/api/v1/auth/bootstrap", "POST", { token, new_password });
        const msg = byId("auth-msg");
        if (res.ok) {
            const data = (await res.json());
            if (msg)
                msg.textContent = `OOBE завершён. Сохраните TOTP секрет: ${data.totp_secret_base32}`;
        }
        else {
            if (msg)
                msg.textContent = `Ошибка OOBE: ${await res.text()}`;
        }
    });
    byId("login-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const username = byId("login-user")?.value ?? "";
        const password = byId("login-pass")?.value ?? "";
        const totp_code = byId("login-totp")?.value ?? "";
        const res = await apiFetch("/api/v1/auth/login", "POST", { username, password, totp_code });
        if (res.ok) {
            const data = (await res.json());
            csrfToken = data.csrf_token;
            showConsole(data.username ?? username);
        }
        else {
            const msg = byId("auth-msg");
            if (msg)
                msg.textContent = `Вход отклонён: ${await res.text()}`;
        }
    });
    byId("btn-logout")?.addEventListener("click", async () => {
        await apiFetch("/api/v1/auth/logout", "POST", {});
        hideConsole();
    });
    document.querySelectorAll(".tab").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
            document.querySelectorAll(".tab-content").forEach((c) => c.classList.add("hidden"));
            btn.classList.add("active");
            const target = btn.dataset.tab;
            if (target)
                byId(`tab-${target}`)?.classList.remove("hidden");
        });
    });
    byId("btn-refresh")?.addEventListener("click", () => void refreshStatus());
    byId("btn-confirm")?.addEventListener("click", async () => {
        const res = await apiFetch("/api/v1/policy/confirm", "POST", {});
        const out = byId("policy-msg");
        if (out)
            out.textContent = await res.text();
        await refreshStatus();
    });
    byId("btn-rollback")?.addEventListener("click", async () => {
        const res = await apiFetch("/api/v1/policy/rollback", "POST", {});
        const out = byId("policy-msg");
        if (out)
            out.textContent = await res.text();
        await refreshStatus();
    });
    byId("stage-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = byId("policy-msg");
        const rawJson = byId("stage-json")?.value ?? "";
        const ttlRaw = byId("stage-ttl")?.value ?? "120";
        let parsedConfig;
        try {
            parsedConfig = JSON.parse(rawJson);
        }
        catch (err) {
            if (out)
                out.textContent = `Некорректный JSON конфигурации: ${String(err)}`;
            return;
        }
        const confirm_ttl_secs = Number.parseInt(ttlRaw, 10) || 120;
        const res = await apiFetch("/api/v1/policy/stage", "POST", {
            config: parsedConfig,
            expected_base_rev_id: lastKnownRevision,
            confirm_ttl_secs,
        });
        if (out)
            out.textContent = await res.text();
        await refreshStatus();
    });
    byId("revoke-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = byId("policy-msg");
        const uidRaw = (byId("revoke-uid")?.value ?? "").trim();
        const genRaw = (byId("revoke-gen")?.value ?? "").trim();
        const cidrRaw = (byId("revoke-cidr")?.value ?? "").trim();
        const subjectRaw = (byId("revoke-subject")?.value ?? "").trim();
        const payload = {};
        if (uidRaw.length > 0 || genRaw.length > 0) {
            const rule_uid = Number.parseInt(uidRaw, 10);
            const rule_gen = Number.parseInt(genRaw, 10);
            if (!Number.isFinite(rule_uid) || !Number.isFinite(rule_gen)) {
                if (out)
                    out.textContent = "Укажите оба числовых поля rule_uid и rule_gen";
                return;
            }
            payload.rule_uid = rule_uid;
            payload.rule_gen = rule_gen;
        }
        if (cidrRaw.length > 0) {
            payload.cidr = {
                cidr: cidrRaw,
                reason: "ui-emergency-revoke",
                expires_at_unix: null,
            };
        }
        if (subjectRaw.length > 0) {
            payload.subject = subjectRaw;
        }
        if (Object.keys(payload).length === 0) {
            if (out)
                out.textContent = "Укажите хотя бы одну цель отзыва: rule_uid+rule_gen, CIDR или subject";
            return;
        }
        const res = await apiFetch("/api/v1/policy/revoke", "POST", payload);
        if (out)
            out.textContent = await res.text();
        await refreshStatus();
    });
    byId("sim-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = byId("sim-out");
        const src_ip = (byId("sim-src")?.value ?? "").trim();
        const dst_ip = (byId("sim-dst")?.value ?? "").trim();
        const dportRaw = (byId("sim-dport")?.value ?? "").trim();
        const ingress_iface = (byId("sim-iif")?.value ?? "").trim();
        const dst_port = dportRaw.length > 0 ? Number.parseInt(dportRaw, 10) : null;
        const res = await apiFetch("/api/v1/policy/simulate", "POST", {
            src_ip,
            dst_ip,
            dst_port,
            ingress_iface,
        });
        if (out)
            out.textContent = await res.text();
    });
    byId("btn-diag")?.addEventListener("click", async () => {
        const res = await apiFetch("/api/v1/diag/bundle", "GET");
        const out = byId("diag-out");
        if (out)
            out.textContent = await res.text();
    });
    byId("backup-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = byId("backup-out");
        const recipient = (byId("backup-recipient")?.value ?? "").trim();
        if (!recipient.startsWith("age1pq1")) {
            if (out)
                out.textContent = "Укажите постквантовый публичный ключ получателя age1pq1...";
            return;
        }
        const res = await apiFetch("/api/v1/backup/export", "POST", {
            recipients_age1pq: [recipient],
        });
        if (out)
            out.textContent = await res.text();
    });
});
