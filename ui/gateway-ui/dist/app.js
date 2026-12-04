"use strict";
let csrfToken = "";
let eventSource = null;
let lastKnownRevision = 0;
async function apiFetch(path, method, body, extraHeaders) {
    const headers = { ...(extraHeaders ?? {}) };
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
function applyStandbyReadOnlyMode(haState) {
    const readOnly = haState === "standby" || haState === "fenced_standby";
    const roBanner = byId("standby-ro-banner");
    const badge = byId("ha-role-badge");
    if (roBanner) {
        if (readOnly)
            roBanner.classList.remove("hidden");
        else
            roBanner.classList.add("hidden");
    }
    if (badge) {
        badge.textContent = `HA: ${haState ?? "active"}`;
    }
    document.querySelectorAll(".mutating-btn").forEach((btn) => {
        btn.disabled = readOnly;
    });
}
function renderLiveMonitorCanvas(samples) {
    const canvas = byId("topk-canvas");
    if (!canvas)
        return;
    const ctx = canvas.getContext("2d");
    if (!ctx)
        return;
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
async function refreshPcapBanner() {
    const res = await apiFetch("/api/v1/diag/pcap/banner", "GET");
    if (!res.ok)
        return;
    const data = (await res.json());
    const banner = byId("pcap-full-banner");
    const reasonEl = byId("pcap-banner-reason");
    const expEl = byId("pcap-banner-exp");
    if (banner && reasonEl && expEl) {
        if (data.full_payload_active) {
            banner.classList.remove("hidden");
            reasonEl.textContent = data.incident_reason ?? "incident";
            expEl.textContent = String(data.expires_at_unix ?? 0);
        }
        else {
            banner.classList.add("hidden");
        }
    }
}
async function refreshDrafts() {
    const out = byId("drafts-list-out");
    const res = await apiFetch("/api/v1/drafts", "GET");
    if (out)
        out.textContent = await res.text();
}
async function refreshMetricsAndMonitor() {
    const out = byId("monitor-metrics-out");
    const res = await apiFetch("/api/v1/metrics", "GET");
    const text = res.ok ? await res.text() : "";
    if (out)
        out.textContent = text;
    renderLiveMonitorCanvas([
        { label: "active_rev", value: Math.max(1, lastKnownRevision) },
        { label: "softirq_cpu0_%", value: 6 },
        { label: "softirq_cpu1_%", value: 4 },
        { label: "diode_204_ok", value: 100 },
        { label: "hk_ram_mb_cap", value: 48 },
    ]);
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
    byId("standby-ro-banner")?.classList.add("hidden");
    byId("pcap-full-banner")?.classList.add("hidden");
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
    applyStandbyReadOnlyMode(data.ha_state);
    const out = byId("status-json");
    if (out)
        out.textContent = JSON.stringify(data, null, 2);
    const routingSum = byId("routing-summary");
    if (routingSum) {
        routingSum.textContent = JSON.stringify({
            rpdb_tiers: [0, 100, 105, 200, 300, 400, 500],
            rtprot_firewall: 186,
            vrf_telemetry_table: 251,
            bird2_rfc8212_9234: "enforced",
            qos_profiles: ["fair_aqm (sch_cake)", "sla_hierarchical (HTB+fq_codel)"],
        }, null, 2);
    }
    const secSum = byId("security-summary");
    if (secSum) {
        secSum.textContent = JSON.stringify({
            ips_layer1: "firewall-l7-guard (0 caps SCM_RIGHTS, TLS/QUIC v1+v2, JA4/JA4S/JA4X)",
            ips_stream_bypass: "bilateral_alpn_only (no byte-depth)",
            protective_dns: "UDP/53 + TCP/53 + DoT/853, Raw L1, NXDOMAIN + RFC 8914 EDE 15/17",
            ti_guardrails: "Anti-SSRF <= 3 redirects, never_block subtraction, LKG delta guard",
        }, null, 2);
    }
    const haSum = byId("ha-summary");
    if (haSum) {
        haSum.textContent = JSON.stringify({
            node_id: data.node_id,
            ha_state: data.ha_state ?? "active",
            preempt: false,
            vrrp_keepalived: false,
            sync_frame_max_bytes: 1360,
            conntrack_cache: "external_userspace_with_promote_filter",
        }, null, 2);
    }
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
    await refreshPcapBanner();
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
    void refreshDrafts();
    void refreshMetricsAndMonitor();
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
            if (target === "monitor")
                void refreshMetricsAndMonitor();
            if (target === "drafts")
                void refreshDrafts();
        });
    });
    byId("btn-refresh")?.addEventListener("click", () => void refreshStatus());
    byId("btn-drafts-refresh")?.addEventListener("click", () => void refreshDrafts());
    byId("btn-redraw-monitor")?.addEventListener("click", () => void refreshMetricsAndMonitor());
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
    byId("draft-save-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const out = byId("drafts-out");
        const draft_id = (byId("draft-id")?.value ?? "").trim();
        const name = (byId("draft-name")?.value ?? "").trim();
        const etag = (byId("draft-etag")?.value ?? "").trim();
        const raw = byId("draft-json")?.value ?? "";
        let config;
        try {
            config = JSON.parse(raw);
        }
        catch (err) {
            if (out)
                out.textContent = `Некорректный JSON черновика: ${String(err)}`;
            return;
        }
        const extra = {};
        if (etag.length > 0)
            extra["If-Match"] = etag;
        const res = await apiFetch("/api/v1/drafts", "POST", { draft_id, name, base_rev_id: lastKnownRevision, config }, extra);
        if (out)
            out.textContent = await res.text();
        await refreshDrafts();
    });
    byId("btn-draft-diff")?.addEventListener("click", async () => {
        const draft_id = (byId("draft-id")?.value ?? "").trim();
        const res = await apiFetch("/api/v1/drafts/diff", "POST", { draft_id });
        const out = byId("drafts-out");
        if (out)
            out.textContent = await res.text();
    });
    byId("btn-draft-propose")?.addEventListener("click", async () => {
        const draft_id = (byId("draft-id")?.value ?? "").trim();
        const res = await apiFetch("/api/v1/drafts/propose", "POST", { draft_id, confirm_ttl_secs: 120 });
        const out = byId("drafts-out");
        if (out)
            out.textContent = await res.text();
        await refreshDrafts();
    });
    byId("draft-approve-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const proposal_id = (byId("fe-proposal-id")?.value ?? "").trim();
        const action_hash_hex = (byId("fe-action-hash")?.value ?? "").trim();
        const res = await apiFetch("/api/v1/drafts/approve", "POST", { proposal_id, action_hash_hex });
        const out = byId("drafts-out");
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
            payload.cidr = { cidr: cidrRaw, reason: "ui-emergency-revoke", expires_at_unix: null };
        }
        if (subjectRaw.length > 0)
            payload.subject = subjectRaw;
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
    byId("btn-pcap-banner")?.addEventListener("click", async () => {
        const res = await apiFetch("/api/v1/diag/pcap/banner", "GET");
        const out = byId("diag-out");
        if (out)
            out.textContent = await res.text();
        await refreshPcapBanner();
    });
    byId("full-pcap-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const incident_reason = (byId("pcap-reason")?.value ?? "").trim();
        const fido2_step_up_verified = byId("pcap-fido2")?.checked ?? false;
        const res = await apiFetch("/api/v1/diag/pcap/full-payload", "POST", {
            incident_reason,
            fido2_step_up_verified,
            ttl_secs: 300,
        });
        const out = byId("diag-out");
        if (out)
            out.textContent = await res.text();
        await refreshPcapBanner();
    });
    byId("btn-stop-full-pcap")?.addEventListener("click", async () => {
        const res = await apiFetch("/api/v1/diag/pcap/full-payload", "DELETE");
        const out = byId("diag-out");
        if (out)
            out.textContent = await res.text();
        await refreshPcapBanner();
    });
    byId("ast-form")?.addEventListener("submit", (e) => {
        e.preventDefault();
        const srcCidr = (byId("ast-src-cidr")?.value ?? "").trim();
        const dstPort = Number.parseInt(byId("ast-dst-port")?.value ?? "443", 10) || 443;
        const sni = (byId("ast-sni")?.value ?? "").trim();
        const ast = {
            op: "and",
            items: [
                { op: "src_cidr", cidr: srcCidr },
                { op: "dst_port", min: dstPort, max: dstPort },
                ...(sni.length > 0 ? [{ op: "sni_suffix", suffix: sni }] : []),
            ],
        };
        const out = byId("diag-out");
        if (out)
            out.textContent = JSON.stringify(ast, null, 2);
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
