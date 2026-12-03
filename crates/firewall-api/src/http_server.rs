//! HTTP/1.1 REST Control Plane и раздача локального SPA (`ui/gateway-ui/dist`).

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use firewall_agent::{DataplaneExecutor, PolicyOrchestrator, current_unix_sec};
use firewall_config::FirewallConfig;
use firewall_crypto::{
    HardwareSecurityModule, HybridKeyPair, RestoreBundleHeader, RestoreBundlePayload,
    seal_dr_backup,
};
use firewall_diag::{HeadersOnlyPcapRing, redact_diagnostic_value};
use firewall_telemetry::{AuditRing, TelemetryMetricsSnapshot};
use firewall_update::{BootSlotState, SlotManager};
use packet_core::{FlowDirection, PROTO_TCP, SimulatedConnState, SimulatedPacket, TcpFlags};
use policy_core::{RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::{CompileContext, CtRuleLabel, compile_policy};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::auth::AuthManager;
use crate::csrf_and_ratelimit::{SubnetRateLimiter, validate_double_csrf};

pub const STRICT_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

pub struct ApiServerState<E: DataplaneExecutor, H: HardwareSecurityModule> {
    pub orchestrator: PolicyOrchestrator,
    pub executor: E,
    pub hsm: H,
    pub signer: HybridKeyPair,
    pub auth: AuthManager,
    pub rate_limiter: SubnetRateLimiter,
    pub audit: AuditRing,
    pub pcap_ring: HeadersOnlyPcapRing,
    pub slot_manager: SlotManager,
    pub ui_dist_dir: PathBuf,
    pub bootstrap_token_file: Option<PathBuf>,
    pub dropped_events_total: u64,
}

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, val: &impl Serialize) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn text(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Кодирует HTTP/1.1 ответ с обязательными security-заголовками (`UI-01`, `AUTH-03`).
    #[must_use]
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            429 => "Too Many Requests",
            _ => "Internal Server Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
             X-Frame-Options: DENY\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

#[derive(Deserialize)]
struct BootstrapReq {
    token: String,
    new_password: String,
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    totp_code: String,
}

#[derive(Deserialize)]
struct SimulateReq {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    dst_port: Option<u16>,
    ingress_iface: String,
}

#[derive(Deserialize)]
struct RevokeReq {
    rule_uid: u32,
    rule_gen: u32,
}

#[derive(Deserialize)]
struct BackupExportReq {
    recipients_age1pq: Vec<String>,
    security_epoch: u64,
}

#[derive(Deserialize)]
struct StageReq {
    config: FirewallConfig,
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
}

const fn default_ttl() -> u64 {
    120
}

pub fn handle_http_request<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    client_ip: IpAddr,
    now_unix: u64,
) -> HttpResponse {
    // 1. Статический SPA (`GET /`, `/app.js`, `/styles.css`) без внешних CDN (`UI-01`)
    if req.method.eq_ignore_ascii_case("GET") {
        if req.path == "/" || req.path == "/index.html" {
            return serve_static(
                &st.ui_dist_dir.join("index.html"),
                "text/html; charset=utf-8",
            );
        }
        if req.path == "/app.js" {
            return serve_static(
                &st.ui_dist_dir.join("app.js"),
                "application/javascript; charset=utf-8",
            );
        }
        if req.path == "/styles.css" {
            return serve_static(
                &st.ui_dist_dir.join("styles.css"),
                "text/css; charset=utf-8",
            );
        }
    }

    // 2. OOBE Bootstrap (`AUTH-01/02`)
    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/auth/bootstrap" {
        let Ok(body) = serde_json::from_slice::<BootstrapReq>(&req.body) else {
            return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
        };
        let token_path = st.bootstrap_token_file.clone();
        return match st.auth.complete_bootstrap(
            &body.token,
            &body.new_password,
            token_path.as_deref(),
        ) {
            Ok(totp_b32) => {
                let _ = st.audit.append_event(
                    now_unix.saturating_mul(1000),
                    st.dropped_events_total,
                    "oobe_bootstrap",
                    "admin",
                    &serde_json::json!({"status": "completed"}),
                );
                HttpResponse::json(200, &serde_json::json!({"totp_secret_base32": totp_b32}))
            }
            Err(e) => HttpResponse::json(403, &serde_json::json!({"error": e})),
        };
    }

    // 3. Login + MFA + /32 /64 Rate-Limit (`AUTH-04`)
    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/auth/login" {
        if st.rate_limiter.is_blocked(client_ip, now_unix) {
            return HttpResponse::json(
                429,
                &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
            );
        }
        let Ok(body) = serde_json::from_slice::<LoginReq>(&req.body) else {
            return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
        };
        match st
            .auth
            .login_mfa(&body.username, &body.password, &body.totp_code, now_unix)
        {
            Ok(sess) => {
                st.rate_limiter.clear_bucket(client_ip);
                let mut resp = HttpResponse::json(
                    200,
                    &serde_json::json!({"csrf_token": sess.csrf_token, "username": sess.username}),
                );
                resp.extra_headers.push((
                    "Set-Cookie".to_owned(),
                    format!(
                        "__Host-fw_session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
                        sess.session_id
                    ),
                ));
                return resp;
            }
            Err(e) => {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(401, &serde_json::json!({"error": e}));
            }
        }
    }

    // 4. Авторизованная зона + двойной CSRF-барьер (`AUTH-03`)
    let Some(sid) = extract_session_cookie(&req.headers) else {
        return HttpResponse::json(
            401,
            &serde_json::json!({"error": "session cookie required"}),
        );
    };
    let Some(sess) = st.auth.get_session(&sid, now_unix).cloned() else {
        return HttpResponse::json(
            401,
            &serde_json::json!({"error": "invalid or expired session"}),
        );
    };

    let sec_fetch = header_ci(&req.headers, "sec-fetch-site");
    let csrf_hdr = header_ci(&req.headers, "x-csrf-token");
    if !validate_double_csrf(&req.method, sec_fetch, csrf_hdr, &sess.csrf_token) {
        return HttpResponse::json(403, &serde_json::json!({"error": "csrf validation failed"}));
    }

    match (req.method.to_ascii_uppercase().as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => {
            let pending_id = st
                .orchestrator
                .pending
                .as_ref()
                .map(|p| p.barrier.pending_commit_id.clone());
            let pending_ttl = st.orchestrator.pending.as_ref().map_or(0, |p| {
                p.barrier.expires_at_unix_sec.saturating_sub(now_unix)
            });
            let node_id = st.orchestrator.active_config.as_ref().map_or_else(
                || "unconfigured".to_owned(),
                |c| c.node_local.node_id.clone(),
            );
            let slot_state: BootSlotState = st.slot_manager.load().unwrap_or_default();
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "active_revision": st.orchestrator.active_rev_id.unwrap_or(0),
                    "pending_commit_id": pending_id,
                    "pending_ttl_sec": pending_ttl,
                    "node_id": node_id,
                    "slot_state": slot_state,
                }),
            )
        }
        ("GET", "/api/v1/metrics") => {
            let snap = TelemetryMetricsSnapshot {
                active_revision: st.orchestrator.active_rev_id.unwrap_or(0),
                dropped_events_total: st.dropped_events_total,
                audit_entries_total: u64::try_from(st.audit.entries().len()).unwrap_or(0),
                revoked_rules_total: u64::try_from(st.orchestrator.revoked_ct_labels.len())
                    .unwrap_or(0),
                commit_confirm_pending: st.orchestrator.pending.is_some(),
                nftrace_active: false,
            };
            HttpResponse::text(200, "text/plain; version=0.0.4", snap.render_prometheus())
        }
        ("GET", "/api/v1/diag/bundle") => {
            let pcap_len = st.pcap_ring.export_pcapng_bytes(now_unix).len();
            let raw_bundle = serde_json::json!({
                "node_id": st.orchestrator.active_config.as_ref().map(|c| c.node_local.node_id.clone()),
                "active_revision": st.orchestrator.active_rev_id,
                "pcapng_headers_only_bytes": pcap_len,
                "bootstrap_token": "MUST_BE_REDACTED",
                "totp_secret": "MUST_BE_REDACTED",
            });
            let clean = redact_diagnostic_value(&raw_bundle);
            HttpResponse::json(200, &clean)
        }
        ("POST", "/api/v1/policy/simulate") => {
            let Ok(sim) = serde_json::from_slice::<SimulateReq>(&req.body) else {
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            let Some(ir) = &st.orchestrator.active_ir else {
                return HttpResponse::json(400, &serde_json::json!({"error": "no active policy"}));
            };
            let pkt = SimulatedPacket {
                ingress_iface: sim.ingress_iface,
                vrf_name: None,
                src_ip: sim.src_ip,
                dst_ip: sim.dst_ip,
                proto: PROTO_TCP,
                src_port: Some(45000),
                dst_port: sim.dst_port,
                tcp_flags: Some(TcpFlags(TcpFlags::SYN)),
                tcp_mss: Some(1460),
                icmp_type: None,
                icmp_code: None,
                icmp_payload_len: 0,
                pmtud_mtu: None,
                hoplimit_or_ttl: 64,
                is_fragment: false,
                conn_state: SimulatedConnState::New,
                direction: FlowDirection::Original,
                is_dnat_marked: false,
                ct_rule_uid: None,
                ct_rule_gen: None,
            };
            let env = RuntimeEvaluationEnv {
                revocation_overlay: st.orchestrator.revocation_overlay.clone(),
                revoked_ct_labels: st.orchestrator.revoked_ct_labels.clone(),
                ..Default::default()
            };
            let trace = evaluate_packet(ir, &env, &pkt);
            HttpResponse::json(200, &trace)
        }
        ("POST", "/api/v1/policy/stage") => {
            let Ok(stage) = serde_json::from_slice::<StageReq>(&req.body) else {
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            match st.orchestrator.stage_commit_confirm(
                &stage.config,
                Some(client_ip),
                stage.confirm_ttl_secs,
                &[],
                &st.signer,
                &mut st.executor,
            ) {
                Ok(outcome) => HttpResponse::json(200, &outcome),
                Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
            }
        }
        ("POST", "/api/v1/policy/confirm") => {
            match st.orchestrator.confirm_pending(
                &st.signer,
                &mut st.hsm,
                0x0180_0001,
                &mut st.executor,
                false,
            ) {
                Ok(rev) => HttpResponse::json(200, &serde_json::json!({"confirmed_revision": rev})),
                Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
            }
        }
        ("POST", "/api/v1/policy/rollback") => {
            match st.orchestrator.rollback_pending(&mut st.executor) {
                Ok(()) => HttpResponse::json(200, &serde_json::json!({"rolled_back": true})),
                Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
            }
        }
        ("POST", "/api/v1/policy/revoke") => {
            let Ok(rev) = serde_json::from_slice::<RevokeReq>(&req.body) else {
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            let lbl = CtRuleLabel::new(rev.rule_uid, rev.rule_gen);
            match st.orchestrator.emergency_revoke_cidr_and_label(
                None,
                Some(lbl),
                &st.signer,
                &mut st.executor,
            ) {
                Ok(()) => HttpResponse::json(200, &serde_json::json!({"revoked": lbl})),
                Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
            }
        }
        ("POST", "/api/v1/backup/export") => {
            let Ok(breq) = serde_json::from_slice::<BackupExportReq>(&req.body) else {
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            let Some(cfg) = &st.orchestrator.active_config else {
                return HttpResponse::json(400, &serde_json::json!({"error": "no active config"}));
            };
            let hdr = RestoreBundleHeader {
                cluster_id: cfg.cluster_shared.cluster_id.clone(),
                node_id: cfg.node_local.node_id.clone(),
                security_epoch: breq.security_epoch,
                backup_generation: breq.security_epoch,
                schema_version: cfg.version,
                created_at_utc: format!("unix:{now_unix}"),
            };
            let payload = RestoreBundlePayload {
                core_config_json: serde_json::to_value(cfg).unwrap_or_default(),
                secrets_bundle: None,
            };
            match seal_dr_backup(&st.signer, &hdr, &payload, &breq.recipients_age1pq) {
                Ok(ciphertext) => {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(ciphertext);
                    HttpResponse::json(
                        200,
                        &serde_json::json!({"age_pq_ciphertext_b64": b64, "epoch": breq.security_epoch}),
                    )
                }
                Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
            }
        }
        _ => HttpResponse::json(404, &serde_json::json!({"error": "not found"})),
    }
}

fn serve_static(path: &PathBuf, content_type: &'static str) -> HttpResponse {
    match fs::read(path) {
        Ok(bytes) => HttpResponse::text(200, content_type, bytes),
        Err(_) => HttpResponse::text(
            404,
            "text/plain; charset=utf-8",
            b"asset not built".to_vec(),
        ),
    }
}

fn header_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    let target = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == target)
        .map(|(_, v)| v.as_str())
}

fn extract_session_cookie(headers: &BTreeMap<String, String>) -> Option<String> {
    let raw = header_ci(headers, "cookie")?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("__Host-fw_session=") {
            return Some(val.to_owned());
        }
    }
    None
}

/// Запускает асинхронный HTTP/1.1 сервер управления (на loopback / VRF mgmt за TLS терминатором).
pub async fn serve_http<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    listen_addr: &str,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    loop {
        let (mut stream, peer) = listener.accept().await?;
        let st_clone = Arc::clone(&state);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            if let Some(req) = parse_http1_request(&buf[..n]) {
                let resp = {
                    let mut guard = st_clone.lock().await;
                    handle_http_request(&mut guard, &req, peer.ip(), current_unix_sec())
                };
                let _ = stream.write_all(&resp.to_http_bytes()).await;
            }
        });
    }
}

#[must_use]
pub fn parse_http1_request(raw: &[u8]) -> Option<HttpRequest> {
    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&raw[..split_pos]).ok()?;
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.split('?').next()?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    let body = raw[split_pos + 4..].to_vec();
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

#[allow(dead_code)]
fn _compile_smoke(cfg: &FirewallConfig) -> Result<(), String> {
    let _ = compile_policy(cfg, &CompileContext::default());
    Ok(())
}
