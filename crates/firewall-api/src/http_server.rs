//! HTTP/1.1 REST Control Plane, потоковый разбор запросов, аутентифицированный mTLS UDS,
//! SSE `/api/v1/events/stream` с мгновенным обрывом при отзыве, `DualBindListenerManager` и SPA (`ui/gateway-ui/dist`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use firewall_agent::{
    AgentError, AgentRequest, AgentResponse, AgentSnapshot, DataplaneExecutor, PolicyOrchestrator,
    SimPacketSpec, current_unix_sec, send_agent_rpc_async, send_agent_rpc_blocking,
};
use firewall_config::{
    AdminRole, FirewallConfig, P2EnforcementMode, RevocationOverlayV1, RevokedCidrEntry,
    WebAuthProfile, parse_strict_json,
};
use firewall_crypto::{
    CryptoError, CryptoPan, HardwareSecurityModule, HybridKeyPair, ManagementClientCa,
    NV_INDEX_BACKUP_GENERATION, NV_INDEX_REVISION_EPOCH, RESTORE_SCHEMA_VERSION_V1,
    RestoreBundleHeader, RestoreBundlePayload, SealedBlob, generate_self_signed_tls_server_cert,
    seal_dr_backup,
};
use firewall_diag::{FullPayloadCaptureGrant, HeadersOnlyPcapRing, build_sanitized_support_bundle};
use firewall_ha::{ForcePromoteRequest, HaNodeState, HaStateMachine};
use firewall_netlink::NftCompileEnv;
use firewall_telemetry::{AuditRing, TelemetryMetricsSnapshot};
use firewall_update::{BootSlotState, SlotManager};
use packet_core::{FlowDirection, PROTO_TCP, SimulatedConnState, SimulatedPacket, TcpFlags};
use policy_core::{RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::{CompileContext, CtRuleLabel, PolicyIr, compile_policy};
use rustix::net::sockopt::socket_peercred;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, oneshot};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::auth::{
    ActiveSession, AuthManager, Permission, WebAuthnAssertionInput, WebAuthnCredential,
    check_rbac_and_access,
};
use crate::csrf_and_ratelimit::{
    SubnetRateLimiter, validate_double_csrf, validate_preauth_same_origin, validate_read_sec_fetch,
};
use crate::p2_auth::P2AuthState;

/// Строгий CSP Edition 33 (включая `default-src 'none'`, `form-action 'none'` и Trusted Types `'none'`).
pub const STRICT_CSP_HEADER: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const HTTP_IO_TIMEOUT_SECS: u64 = 10;
pub const SSE_WRITE_TIMEOUT_SECS: u64 = 5;
pub const MAX_CONCURRENT_HTTP_CONNS: usize = 128;
pub const MAX_CONCURRENT_SSE_CONNS: usize = 16;

/// Fail-closed заглушка исполнителя датаплейна для боевого режима `ControlPlaneBackend::AgentRpc`,
/// в котором `firewall-api` не имеет доступа ни к `privileged.sock`, ни к Netlink.
#[derive(Default)]
pub struct NoopDataplaneExecutor;

impl DataplaneExecutor for NoopDataplaneExecutor {
    fn apply_policy(&mut self, _ir: &PolicyIr, _env: &NftCompileEnv) -> Result<(), AgentError> {
        Err(AgentError::Broker(
            "NoopDataplaneExecutor недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn revoke_immediate(&mut self, _labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        Err(AgentError::Broker(
            "NoopDataplaneExecutor недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
        Err(AgentError::Broker(
            "NoopDataplaneExecutor недоступен в режиме AgentRpc".to_owned(),
        ))
    }
}

/// Fail-closed заглушка HSM для боевого режима `ControlPlaneBackend::AgentRpc`,
/// гарантирующая, что `firewall-api` никогда не обращается к `/dev/tpmrm0` и компилируется в `appliance-release`.
#[derive(Default)]
pub struct UnreachableHsm;

impl HardwareSecurityModule for UnreachableHsm {
    fn read_or_init_nv_counter(&mut self, _nv_index: u32) -> Result<u64, CryptoError> {
        Err(CryptoError::HsmError(
            "UnreachableHsm недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn increment_nv_counter(&mut self, _nv_index: u32) -> Result<u64, CryptoError> {
        Err(CryptoError::HsmError(
            "UnreachableHsm недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn seal_secret(&mut self, _label: &str, _secret: &[u8]) -> Result<SealedBlob, CryptoError> {
        Err(CryptoError::HsmError(
            "UnreachableHsm недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn unseal_secret(&mut self, _blob: &SealedBlob) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        Err(CryptoError::HsmError(
            "UnreachableHsm недоступен в режиме AgentRpc".to_owned(),
        ))
    }

    fn crypto_shred_object(&mut self, _blob: &mut SealedBlob) -> Result<(), CryptoError> {
        Err(CryptoError::HsmError(
            "UnreachableHsm недоступен в режиме AgentRpc".to_owned(),
        ))
    }
}

/// Бэкенд оркестрации для `firewall-api`:
/// - `AgentRpc`: боевой режим (`firewall-api` изолирован от TPM, Keystore и `privileged.sock`,
///   все операции идут по `agent.sock` к единому владельцу `firewall-agent`);
/// - `InProcess`: локальный режим для unit-тестов.
pub enum ControlPlaneBackend<
    E: DataplaneExecutor = NoopDataplaneExecutor,
    H: HardwareSecurityModule = UnreachableHsm,
> {
    InProcess {
        orchestrator: Box<PolicyOrchestrator>,
        executor: E,
        hsm: H,
        signer: Box<HybridKeyPair>,
        client_ca: Option<Box<ManagementClientCa>>,
    },
    AgentRpc {
        agent_sock: PathBuf,
    },
}

/// Подтверждённая личность клиента по X.509 v3 mTLS сертификату (передаётся только по доверенному mTLS UDS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentedMtlsIdentity {
    pub common_name: Option<String>,
    pub x5t_s256: String,
}

/// Реестр активных SSE-потоков для мгновенного принудительного обрыва при logout или отзыве пользователя.
#[derive(Default)]
pub struct StreamRevocationRegistry {
    by_session: BTreeMap<String, Vec<oneshot::Sender<()>>>,
    by_user: BTreeMap<String, Vec<String>>,
}

impl StreamRevocationRegistry {
    pub fn register(&mut self, username: &str, session_id: &str) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let entry = self.by_session.entry(session_id.to_owned()).or_default();
        // Очищаем уже закрытые приёмники, чтобы реестр не рос бесконечно при переподключениях SSE
        entry.retain(|s| !s.is_closed());
        entry.push(tx);
        let user_sessions = self.by_user.entry(username.to_owned()).or_default();
        if !user_sessions.iter().any(|s| s == session_id) {
            user_sessions.push(session_id.to_owned());
        }
        rx
    }

    pub fn terminate_session(&mut self, session_id: &str) -> usize {
        let Some(senders) = self.by_session.remove(session_id) else {
            return 0;
        };
        let count = senders.len();
        for tx in senders {
            let _ = tx.send(());
        }
        count
    }

    pub fn terminate_user(&mut self, username: &str) -> usize {
        let Some(sids) = self.by_user.remove(username) else {
            return 0;
        };
        let mut total = 0usize;
        for sid in sids {
            total += self.terminate_session(&sid);
        }
        total
    }
}

/// Управляет дополнительным временным слушателем Web Portal во время `Dual-Bind Commit-Confirm`.
pub struct DualBindListenerManager {
    primary_bind_ip: IpAddr,
    secondary_port: Option<u16>,
    secondary_task: Option<tokio::task::JoinHandle<()>>,
}

impl Default for DualBindListenerManager {
    fn default() -> Self {
        Self::new(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }
}

impl DualBindListenerManager {
    #[must_use]
    pub const fn new(primary_bind_ip: IpAddr) -> Self {
        Self {
            primary_bind_ip,
            secondary_port: None,
            secondary_task: None,
        }
    }

    #[must_use]
    pub const fn primary_bind_ip(&self) -> IpAddr {
        self.primary_bind_ip
    }

    pub fn ensure_secondary<
        E: DataplaneExecutor + Send + 'static,
        H: HardwareSecurityModule + Send + 'static,
    >(
        &mut self,
        bind_ip: IpAddr,
        port: u16,
        state: Arc<Mutex<ApiServerState<E, H>>>,
    ) {
        if self.secondary_port == Some(port) && self.secondary_task.is_some() {
            return;
        }
        self.stop_secondary();
        let addr = SocketAddr::new(bind_ip, port).to_string();
        self.secondary_port = Some(port);
        self.secondary_task = Some(tokio::spawn(async move {
            let _ = serve_http(&addr, state).await;
        }));
    }

    pub fn stop_secondary(&mut self) {
        if let Some(handle) = self.secondary_task.take() {
            handle.abort();
        }
        self.secondary_port = None;
    }

    #[must_use]
    pub fn active_secondary_port(&self) -> Option<u16> {
        self.secondary_port
    }
}

pub struct ApiServerState<
    E: DataplaneExecutor = NoopDataplaneExecutor,
    H: HardwareSecurityModule = UnreachableHsm,
> {
    pub backend: ControlPlaneBackend<E, H>,
    pub auth: AuthManager,
    pub auth_store_path: Option<PathBuf>,
    pub rate_limiter: SubnetRateLimiter,
    pub audit: AuditRing,
    pub pcap_ring: HeadersOnlyPcapRing,
    pub crypto_pan: Option<CryptoPan>,
    pub slot_manager: SlotManager,
    pub ui_dist_dir: PathBuf,
    pub bootstrap_token_file: Option<PathBuf>,
    pub dropped_events_total: u64,
    pub stream_registry: StreamRevocationRegistry,
    pub sse_tx: broadcast::Sender<String>,
    pub dual_bind: DualBindListenerManager,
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

    /// Кодирует HTTP/1.1 ответ с полным набором обязательных security-заголовков Edition 33 (`UI-01`, `AUTH-03`).
    #[must_use]
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            412 => "Precondition Failed",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            _ => "Internal Server Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
             Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\
             Cross-Origin-Opener-Policy: same-origin\r\n\
             Cross-Origin-Embedder-Policy: require-corp\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n\
             Referrer-Policy: no-referrer\r\n\
             Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\r\n\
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
#[serde(deny_unknown_fields)]
struct BootstrapReq {
    token: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginReq {
    username: String,
    password: String,
    totp_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnChallengeReq {
    username: String,
    #[serde(default)]
    action_digest_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAuthnRegisterReq {
    #[serde(default)]
    username: Option<String>,
    credential: WebAuthnCredential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DbscProofReq {
    #[serde(default)]
    proof_jwt: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulateReq {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    #[serde(default)]
    dst_port: Option<u16>,
    ingress_iface: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeReq {
    #[serde(default)]
    rule_uid: Option<u32>,
    #[serde(default)]
    rule_gen: Option<u32>,
    #[serde(default)]
    cidr: Option<RevokedCidrEntry>,
    #[serde(default)]
    subject: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupExportReq {
    recipients_age1pq: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageReq {
    config: FirewallConfig,
    #[serde(default)]
    expected_base_rev_id: Option<u64>,
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FourEyesProposeReq {
    config: FirewallConfig,
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FourEyesApproveReq {
    proposal_id: String,
    action_digest_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftUpsertReq {
    draft_id: String,
    name: String,
    base_rev_id: u64,
    config: FirewallConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftIdReq {
    draft_id: String,
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftApproveReq {
    proposal_id: String,
    action_hash_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullPayloadEnableReq {
    incident_reason: String,
    #[serde(default)]
    fido2_step_up_verified: bool,
    #[serde(default)]
    step_up_assertion: Option<WebAuthnAssertionInput>,
    #[serde(default = "default_full_pcap_ttl")]
    ttl_secs: u64,
    #[serde(default = "default_full_pcap_bytes")]
    max_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HaForcePromoteReq {
    incident_reason: String,
    #[serde(default)]
    fido2_step_up_verified: bool,
    #[serde(default)]
    step_up_assertion: Option<WebAuthnAssertionInput>,
}

#[derive(Deserialize)]
struct HaStatusSnapshotFile {
    state: HaNodeState,
    #[serde(default)]
    read_only: bool,
}

const fn default_full_pcap_ttl() -> u64 {
    300
}

const fn default_full_pcap_bytes() -> usize {
    64 * 1024 * 1024
}

const fn default_ttl() -> u64 {
    120
}

struct PolicyView {
    active_rev_id: Option<u64>,
    pending_commit_id: Option<String>,
    pending_expires_at_unix: Option<u64>,
    active_config: Option<FirewallConfig>,
    revocation_overlay: RevocationOverlayV1,
    revoked_ct_labels_len: usize,
}

impl PolicyView {
    fn from_snapshot(snap: AgentSnapshot) -> Self {
        Self {
            active_rev_id: snap.active_rev_id,
            pending_commit_id: snap.pending_commit_id,
            pending_expires_at_unix: snap.pending_expires_at_unix,
            active_config: snap.active_config,
            revocation_overlay: snap.revocation_overlay,
            revoked_ct_labels_len: snap.revoked_ct_labels.len(),
        }
    }

    fn from_orchestrator(orch: &PolicyOrchestrator) -> Self {
        Self {
            active_rev_id: orch.active_rev_id,
            pending_commit_id: orch
                .pending
                .as_ref()
                .map(|p| p.barrier.pending_commit_id.clone()),
            pending_expires_at_unix: orch.pending.as_ref().map(|p| p.barrier.expires_at_unix_sec),
            active_config: orch.active_config.clone(),
            revocation_overlay: orch.revocation_overlay.clone(),
            revoked_ct_labels_len: orch.revoked_ct_labels.len(),
        }
    }
}

fn check_preauth_origin(req: &HttpRequest) -> bool {
    validate_preauth_same_origin(
        header_ci(&req.headers, "sec-fetch-site"),
        header_ci(&req.headers, "origin"),
        header_ci(&req.headers, "host"),
    )
}

fn password_login_blocked_after_oobe(
    active_cfg: Option<&FirewallConfig>,
    auth: &AuthManager,
    username: &str,
) -> bool {
    let Some(cfg) = active_cfg else {
        return false;
    };
    let mgmt = &cfg.cluster_shared.management_auth;
    if !mgmt.zero_password_after_oobe
        || mgmt.web_portal.auth_profile != WebAuthProfile::StrictMtlsFido2
    {
        return false;
    }
    if auth.user_role(username) == Some(AdminRole::BreakGlass) {
        return false;
    }
    auth.user_has_webauthn(username)
}

fn requires_four_eyes_for_stage(
    active_cfg: Option<&FirewallConfig>,
    auth: &AuthManager,
    role: AdminRole,
) -> bool {
    if role == AdminRole::BreakGlass {
        return false;
    }
    let cfg_admins = active_cfg.map_or(0, |c| {
        c.cluster_shared
            .management_auth
            .users
            .iter()
            .filter(|u| u.enabled)
            .count()
    });
    auth.enabled_admin_count().max(cfg_admins) >= 2
}

fn compute_dual_bind_port(
    prev_cfg: Option<&FirewallConfig>,
    candidate_cfg: &FirewallConfig,
) -> Option<u16> {
    let mgmt = &candidate_cfg.cluster_shared.management_auth;
    if !mgmt.dual_port_during_commit_confirm {
        return None;
    }
    let prev_port = prev_cfg.map_or(8443, |c| c.cluster_shared.management_auth.web_portal.port);
    let cand_port = mgmt.web_portal.port;
    (cand_port != prev_port && cand_port != 0).then_some(cand_port)
}

fn check_mtls_cn_match(mtls: Option<&PresentedMtlsIdentity>, username: &str) -> bool {
    match mtls.and_then(|m| m.common_name.as_deref()) {
        Some(cn) => cn == username,
        None => true,
    }
}

fn check_strict_mtls_policy(
    active_cfg: Option<&FirewallConfig>,
    role: AdminRole,
    mtls: Option<&PresentedMtlsIdentity>,
) -> Result<(), HttpResponse> {
    if role == AdminRole::BreakGlass {
        return Ok(());
    }
    if let Some(cfg) = active_cfg
        && cfg.cluster_shared.management_auth.web_portal.auth_profile
            == WebAuthProfile::StrictMtlsFido2
        && mtls.is_none()
    {
        return Err(HttpResponse::json(
            403,
            &serde_json::json!({"error": "StrictMtlsFido2 требует клиентский mTLS-сертификат"}),
        ));
    }
    Ok(())
}

fn attach_dbsc_registration_headers_if_enabled(
    auth: &mut AuthManager,
    active_cfg: Option<&FirewallConfig>,
    session_id: &str,
    resp: &mut HttpResponse,
    now_unix: u64,
) {
    let mode = active_cfg.map_or(P2EnforcementMode::Disabled, |c| {
        c.cluster_shared.management_auth.dbsc_p2_mode
    });
    if mode == P2EnforcementMode::Disabled {
        return;
    }
    if let Ok(challenge) = auth.p2_auth.issue_dbsc_challenge(session_id, now_unix) {
        resp.extra_headers.push((
            "Sec-Session-Registration".to_owned(),
            P2AuthState::build_registration_header(&challenge),
        ));
        resp.extra_headers.push((
            "Sec-Session-Challenge".to_owned(),
            format!("\"{challenge}\""),
        ));
    }
}

fn enforce_p2_dbsc_and_dpop(
    auth: &mut AuthManager,
    req: &HttpRequest,
    sess: &mut ActiveSession,
    mtls: Option<&PresentedMtlsIdentity>,
    active_cfg: Option<&FirewallConfig>,
    now_unix: u64,
) -> Result<(), HttpResponse> {
    let Some(cfg) = active_cfg else {
        return Ok(());
    };
    let dbsc_mode = cfg.cluster_shared.management_auth.dbsc_p2_mode;
    let dpop_mode = cfg.cluster_shared.management_auth.dpop_p2_mode;
    let presented_x5t = mtls.map(|m| m.x5t_s256.as_str());

    // 1. W3C DBSC (`Disabled | Opportunistic | Required`) поверх `x5t#S256`
    let is_dbsc_exempt = matches!(
        req.path.as_str(),
        "/api/v1/auth/dbsc/challenge"
            | "/api/v1/auth/dbsc/register"
            | "/api/v1/auth/dbsc/refresh"
            | "/api/v1/auth/logout"
    );
    if !is_dbsc_exempt {
        match dbsc_mode {
            P2EnforcementMode::Disabled => {}
            P2EnforcementMode::Opportunistic => {
                if sess.bound_dbsc_session_id.is_some()
                    && auth
                        .p2_auth
                        .get_bound_dbsc(&sess.session_id, presented_x5t)
                        .is_none()
                {
                    return Err(HttpResponse::json(
                        401,
                        &serde_json::json!({"error": "DBSC/mTLS binding mismatch"}),
                    ));
                }
            }
            P2EnforcementMode::Required => {
                let bound_ok = sess.bound_dbsc_session_id.is_some()
                    && auth
                        .p2_auth
                        .get_bound_dbsc(&sess.session_id, presented_x5t)
                        .is_some();
                if !bound_ok {
                    let mut resp = HttpResponse::json(
                        401,
                        &serde_json::json!({"error": "W3C DBSC device-bound session registration required"}),
                    );
                    if let Ok(ch) = auth
                        .p2_auth
                        .issue_dbsc_challenge(&sess.session_id, now_unix)
                    {
                        resp.extra_headers
                            .push(("Sec-Session-Challenge".to_owned(), format!("\"{ch}\"")));
                        resp.extra_headers.push((
                            "Sec-Session-Registration".to_owned(),
                            P2AuthState::build_registration_header(&ch),
                        ));
                    }
                    return Err(resp);
                }
            }
        }
    }

    // 2. RFC 9449 DPoP (`Disabled | Opportunistic | Required`) поверх `x5t#S256`
    if dpop_mode != P2EnforcementMode::Disabled {
        let dpop_hdr = header_ci(&req.headers, "dpop");
        let must_verify = dpop_mode == P2EnforcementMode::Required
            || dpop_hdr.is_some()
            || sess.bound_dpop_jkt.is_some();
        if must_verify {
            let Some(proof) = dpop_hdr else {
                return Err(HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "RFC 9449 DPoP proof header required"}),
                ));
            };
            let host = header_ci(&req.headers, "host").unwrap_or("firewall.local");
            let expected_htu = format!("https://{host}{}", req.path);
            let token_for_ath = header_ci(&req.headers, "authorization")
                .and_then(|v| v.strip_prefix("DPoP ").or_else(|| v.strip_prefix("dpop ")))
                .unwrap_or(sess.session_id.as_str());

            match auth.p2_auth.verify_dpop_proof(
                proof,
                &req.method,
                &expected_htu,
                Some(token_for_ath),
                sess.bound_dpop_jkt.as_deref(),
                now_unix,
            ) {
                Ok(verified) => {
                    if sess.bound_dpop_jkt.is_none() {
                        auth.attach_dpop_jkt_to_session(&sess.session_id, verified.jkt.clone());
                        sess.bound_dpop_jkt = Some(verified.jkt);
                    }
                }
                Err(reason) => {
                    return Err(HttpResponse::json(
                        401,
                        &serde_json::json!({"error": reason}),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn handle_dbsc_endpoint<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    sess: &ActiveSession,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> Option<HttpResponse> {
    if !req.method.eq_ignore_ascii_case("POST") {
        return None;
    }
    match req.path.as_str() {
        "/api/v1/auth/dbsc/challenge" => {
            match st
                .auth
                .p2_auth
                .issue_dbsc_challenge(&sess.session_id, now_unix)
            {
                Ok(ch) => {
                    let mut resp = HttpResponse::json(200, &serde_json::json!({"challenge": ch}));
                    resp.extra_headers
                        .push(("Sec-Session-Challenge".to_owned(), format!("\"{ch}\"")));
                    Some(resp)
                }
                Err(e) => Some(HttpResponse::json(500, &serde_json::json!({"error": e}))),
            }
        }
        "/api/v1/auth/dbsc/register" => {
            let proof = header_ci(&req.headers, "sec-session-response")
                .map(ToOwned::to_owned)
                .or_else(|| {
                    serde_json::from_slice::<DbscProofReq>(&req.body)
                        .ok()
                        .and_then(|r| r.proof_jwt)
                });
            let Some(proof_jws) = proof else {
                return Some(HttpResponse::json(
                    400,
                    &serde_json::json!({"error": "missing DBSC proof_jwt or Sec-Session-Response"}),
                ));
            };
            let bound_x5t = mtls
                .map(|m| m.x5t_s256.clone())
                .or_else(|| sess.bound_x5t_s256.clone());
            match st.auth.p2_auth.register_dbsc_session(
                &sess.session_id,
                &sess.username,
                bound_x5t,
                &proof_jws,
                now_unix,
            ) {
                Ok(bound) => {
                    st.auth.attach_dbsc_to_session(
                        &sess.session_id,
                        bound.dbsc_session_id.clone(),
                        bound.key_thumbprint.clone(),
                    );
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "dbsc_session_registered",
                        &sess.username,
                        &serde_json::json!({
                            "dbsc_session_id": bound.dbsc_session_id,
                            "alg": bound.algorithm,
                        }),
                    );
                    Some(HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "registered": true,
                            "dbsc_session_id": bound.dbsc_session_id,
                            "key_thumbprint": bound.key_thumbprint,
                        }),
                    ))
                }
                Err(e) => Some(HttpResponse::json(401, &serde_json::json!({"error": e}))),
            }
        }
        "/api/v1/auth/dbsc/refresh" => {
            let proof = header_ci(&req.headers, "sec-session-response")
                .map(ToOwned::to_owned)
                .or_else(|| {
                    serde_json::from_slice::<DbscProofReq>(&req.body)
                        .ok()
                        .and_then(|r| r.proof_jwt)
                });
            let Some(proof_jws) = proof else {
                return Some(HttpResponse::json(
                    400,
                    &serde_json::json!({"error": "missing DBSC refresh proof_jwt"}),
                ));
            };
            let presented_x5t = mtls.map(|m| m.x5t_s256.as_str());
            match st.auth.p2_auth.refresh_dbsc_session(
                &sess.session_id,
                presented_x5t,
                &proof_jws,
                now_unix,
            ) {
                Ok(refreshed) => {
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "refreshed": true,
                            "dbsc_session_id": refreshed.dbsc_session_id,
                            "last_refreshed_unix": refreshed.last_refreshed_unix,
                        }),
                    );
                    resp.extra_headers.push((
                        "Set-Cookie".to_owned(),
                        format!(
                            "__Host-session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
                            sess.session_id
                        ),
                    ));
                    Some(resp)
                }
                Err(e) => Some(HttpResponse::json(401, &serde_json::json!({"error": e}))),
            }
        }
        _ => None,
    }
}

fn read_ha_status_file() -> Option<(HaNodeState, bool)> {
    let path = std::env::var_os("FIREWALL_HA_STATUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/ha-status.json"));
    let raw = fs::read(path).ok()?;
    let parsed: HaStatusSnapshotFile = serde_json::from_slice(&raw).ok()?;
    Some((parsed.state, parsed.read_only))
}

fn is_mutating_config_route(method_upper: &str, path: &str) -> bool {
    if method_upper != "POST" {
        return false;
    }
    matches!(
        path,
        "/api/v1/policy/stage"
            | "/api/v1/policy/four-eyes/propose"
            | "/api/v1/policy/four-eyes/approve"
            | "/api/v1/policy/confirm"
            | "/api/v1/policy/rollback"
            | "/api/v1/policy/revoke"
            | "/api/v1/drafts"
            | "/api/v1/drafts/propose"
            | "/api/v1/drafts/approve"
    )
}

fn extract_rp_and_origin_from_host(req: &HttpRequest) -> Option<(String, String)> {
    let raw_host = header_ci(&req.headers, "host")?.trim();
    if raw_host.is_empty()
        || raw_host.len() > 253
        || raw_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b'\\')
    {
        return None;
    }
    let rp_id = if raw_host.starts_with('[') {
        raw_host
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or(raw_host)
    } else {
        raw_host.split(':').next().unwrap_or(raw_host)
    };
    if rp_id.is_empty() {
        return None;
    }
    Some((rp_id.to_ascii_lowercase(), format!("https://{raw_host}")))
}

fn verify_step_up_fido2<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    username: &str,
    active_cfg: Option<&FirewallConfig>,
    fallback_flag: bool,
    assertion: Option<&WebAuthnAssertionInput>,
    now_unix: u64,
) -> Result<(), String> {
    let strict_profile = active_cfg.is_some_and(|c| {
        c.cluster_shared.management_auth.web_portal.auth_profile == WebAuthProfile::StrictMtlsFido2
    });
    let must_crypto = st.auth.user_has_webauthn(username) || strict_profile;
    let rp_dyn = extract_rp_and_origin_from_host(req);
    let rp_ref = rp_dyn.as_ref().map(|(r, o)| (r.as_str(), o.as_str()));
    if let Some(inp) = assertion {
        st.auth
            .verify_webauthn_step_up(username, inp, None, rp_ref, now_unix)?;
        if let Some(p) = &st.auth_store_path {
            let _ = st.auth.save_to_disk(p);
        }
        return Ok(());
    }
    if must_crypto {
        return Err(
            "требуется криптографическое подтверждение WebAuthn step_up_assertion (FIDO2)"
                .to_owned(),
        );
    }
    if !fallback_flag {
        return Err("требуется подтверждение Step-Up FIDO2/WebAuthn".to_owned());
    }
    Ok(())
}

fn map_agent_draft_error(message: String) -> HttpResponse {
    if message.contains("409 Conflict") || message.contains("Base Revision Advanced") {
        HttpResponse::json(409, &serde_json::json!({"error": message}))
    } else if message.contains("412 Precondition Failed") || message.contains("ETag") {
        HttpResponse::json(412, &serde_json::json!({"error": message}))
    } else if message.contains("403 Forbidden") || message.contains("sub_2 == sub_1") {
        HttpResponse::json(403, &serde_json::json!({"error": message}))
    } else {
        HttpResponse::json(400, &serde_json::json!({"error": message}))
    }
}

pub fn handle_http_request<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    client_ip: IpAddr,
    now_unix: u64,
) -> HttpResponse {
    handle_http_request_with_mtls(st, req, client_ip, None, now_unix)
}

pub fn handle_http_request_with_mtls<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    client_ip: IpAddr,
    presented_x5t_s256: Option<&str>,
    now_unix: u64,
) -> HttpResponse {
    let mtls = presented_x5t_s256.map(|x| PresentedMtlsIdentity {
        common_name: None,
        x5t_s256: x.to_owned(),
    });
    handle_http_request_sync_inner(st, req, client_ip, mtls.as_ref(), now_unix).0
}

fn handle_http_request_sync_inner<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> (HttpResponse, Option<u16>) {
    // 1. Статический SPA (`GET /`, `/app.js`, `/styles.css`) без внешних CDN (`UI-01`)
    if req.method.eq_ignore_ascii_case("GET") {
        if let Some(static_resp) = try_serve_static_route(&st.ui_dist_dir, &req.path) {
            return (static_resp, None);
        }
    }

    // 2. Pre-auth маршруты (проверка same-origin ДО rate-limiter!)
    if req.method.eq_ignore_ascii_case("POST")
        && matches!(
            req.path.as_str(),
            "/api/v1/auth/bootstrap"
                | "/api/v1/auth/login"
                | "/api/v1/auth/webauthn/challenge"
                | "/api/v1/auth/webauthn/login"
        )
    {
        if !check_preauth_origin(req) {
            return (
                HttpResponse::json(403, &serde_json::json!({"error": "cross-site auth denied"})),
                None,
            );
        }
        let active_cfg = match &st.backend {
            ControlPlaneBackend::InProcess { orchestrator, .. } => {
                orchestrator.active_config.clone()
            }
            ControlPlaneBackend::AgentRpc { agent_sock } => {
                if req.path == "/api/v1/auth/login" || req.path == "/api/v1/auth/webauthn/login" {
                    fetch_snapshot_blocking(agent_sock)
                        .ok()
                        .and_then(|s| s.active_config)
                } else {
                    None
                }
            }
        };
        return (
            handle_preauth_post(st, req, client_ip, mtls, active_cfg.as_ref(), now_unix),
            None,
        );
    }

    // 3. Авторизованная зона: `__Host-session` + Double CSRF
    let mut sess = match authenticate_and_check_csrf(st, req, mtls, now_unix) {
        Ok(s) => s,
        Err(resp) => return (resp, None),
    };

    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/auth/logout" {
        return (handle_logout(st, &sess.session_id), None);
    }

    let view = match &st.backend {
        ControlPlaneBackend::InProcess { orchestrator, .. } => {
            PolicyView::from_orchestrator(orchestrator)
        }
        ControlPlaneBackend::AgentRpc { agent_sock } => match fetch_snapshot_blocking(agent_sock) {
            Ok(snap) => PolicyView::from_snapshot(snap),
            Err(e) => {
                return (
                    HttpResponse::json(503, &serde_json::json!({"error": e})),
                    None,
                );
            }
        },
    };

    if let Some(cfg) = view.active_config.as_ref() {
        st.auth.sync_from_firewall_config(cfg);
    }
    if let Err(resp) = check_strict_mtls_policy(view.active_config.as_ref(), sess.role, mtls) {
        return (resp, None);
    }
    if let Err(resp) = enforce_p2_dbsc_and_dpop(
        &mut st.auth,
        req,
        &mut sess,
        mtls,
        view.active_config.as_ref(),
        now_unix,
    ) {
        return (resp, None);
    }
    if let Some(dbsc_resp) = handle_dbsc_endpoint(st, req, &sess, mtls, now_unix) {
        return (dbsc_resp, None);
    }

    let method_upper = req.method.to_ascii_uppercase();
    if is_mutating_config_route(&method_upper, &req.path)
        && read_ha_status_file().is_some_and(|(_, ro)| ro)
    {
        return (
            HttpResponse::json(
                409,
                &serde_json::json!({"error": "HA Standby Read-Only: изменения заблокированы на пассивном узле"}),
            ),
            None,
        );
    }
    if let Err(resp) = check_endpoint_rbac(
        &method_upper,
        &req.path,
        &sess,
        client_ip,
        view.active_config.as_ref(),
        &view.revocation_overlay,
    ) {
        return (resp, None);
    }

    if method_upper == "POST" && req.path == "/api/v1/auth/webauthn/register" {
        return (
            handle_webauthn_register(st, req, &sess.username, now_unix),
            None,
        );
    }

    match (method_upper.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => (build_status_response(st, &sess, &view, now_unix), None),
        ("GET", "/api/v1/metrics") => (build_metrics_response(st, &view), None),
        ("GET", "/api/v1/diag/bundle") => (build_diag_response(st, &view, now_unix), None),
        ("GET", "/api/v1/diag/pcap/banner") => {
            let banner = st.pcap_ring.banner_status(now_unix);
            (HttpResponse::json(200, &banner), None)
        }
        ("POST", "/api/v1/diag/pcap/full-payload") => {
            let Ok(fp) = serde_json::from_slice::<FullPayloadEnableReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if let Err(msg) = verify_step_up_fido2(
                st,
                req,
                &sess.username,
                view.active_config.as_ref(),
                fp.fido2_step_up_verified,
                fp.step_up_assertion.as_ref(),
                now_unix,
            ) {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            match st.pcap_ring.enable_full_payload_capture(
                FullPayloadCaptureGrant {
                    incident_reason: fp.incident_reason.clone(),
                    fido2_step_up_verified: true,
                    authorized_by: sess.username.clone(),
                    ttl_secs: fp.ttl_secs,
                    max_bytes: fp.max_bytes,
                },
                now_unix,
            ) {
                Ok(banner) => {
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "diag_full_payload_pcap_enabled",
                        &sess.username,
                        &serde_json::json!({
                            "incident_reason": fp.incident_reason,
                            "expires_at_unix": banner.expires_at_unix,
                            "max_bytes": banner.max_bytes,
                        }),
                    );
                    (HttpResponse::json(200, &banner), None)
                }
                Err(msg) => (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                ),
            }
        }
        ("DELETE", "/api/v1/diag/pcap/full-payload") => {
            st.pcap_ring.disable_full_payload_capture();
            let banner = st.pcap_ring.banner_status(now_unix);
            (HttpResponse::json(200, &banner), None)
        }
        ("POST", "/api/v1/ha/force-promote") => {
            let Ok(fp) = serde_json::from_slice::<HaForcePromoteReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if let Err(msg) = verify_step_up_fido2(
                st,
                req,
                &sess.username,
                view.active_config.as_ref(),
                fp.fido2_step_up_verified,
                fp.step_up_assertion.as_ref(),
                now_unix,
            ) {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            let node_id = view
                .active_config
                .as_ref()
                .map_or_else(|| "fw-node".to_owned(), |c| c.node_local.node_id.clone());
            let mut sm = HaStateMachine::new(node_id, false, 3);
            match sm.emergency_force_promote(&ForcePromoteRequest {
                actor: sess.username.clone(),
                role: sess.role,
                fido2_step_up_verified: true,
                incident_reason: fp.incident_reason.clone(),
            }) {
                Ok(action) => {
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "ha_emergency_force_promote",
                        &sess.username,
                        &serde_json::json!({ "incident_reason": fp.incident_reason }),
                    );
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "promoted": true,
                                "state": sm.state,
                                "action": action,
                            }),
                        ),
                        None,
                    )
                }
                Err(msg) => (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                ),
            }
        }
        ("GET", "/api/v1/drafts") => match &st.backend {
            ControlPlaneBackend::InProcess { orchestrator, .. } => (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "drafts": orchestrator.drafts.list_drafts(),
                        "proposals": orchestrator.drafts.list_proposals(),
                        "active_rev_id": view.active_rev_id.unwrap_or(0),
                    }),
                ),
                None,
            ),
            ControlPlaneBackend::AgentRpc { agent_sock } => {
                match send_agent_rpc_blocking(agent_sock, &AgentRequest::ListDrafts) {
                    Ok(AgentResponse::Ok {
                        drafts, proposals, ..
                    }) => (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "drafts": drafts.unwrap_or_default(),
                                "proposals": proposals.unwrap_or_default(),
                                "active_rev_id": view.active_rev_id.unwrap_or(0),
                            }),
                        ),
                        None,
                    ),
                    Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                    Err(e) => (
                        HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                }
            }
        },
        ("POST", "/api/v1/drafts") => {
            let Ok(dreq) = parse_strict_json::<DraftUpsertReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let if_match = header_ci(&req.headers, "if-match");
            let cur_rev = view.active_rev_id.unwrap_or(0);
            match &mut st.backend {
                ControlPlaneBackend::InProcess { orchestrator, .. } => match orchestrator
                    .drafts
                    .upsert_draft(
                        &dreq.draft_id,
                        &dreq.name,
                        &sess.username,
                        dreq.base_rev_id,
                        if_match,
                        dreq.config,
                        cur_rev,
                        now_unix,
                    ) {
                    Ok(summary) => {
                        let mut resp = HttpResponse::json(200, &summary);
                        resp.extra_headers.push(("ETag".to_owned(), summary.etag));
                        (resp, None)
                    }
                    Err(firewall_agent::DraftError::ConflictBaseRevisionAdvanced { .. }) => (
                        HttpResponse::json(
                            409,
                            &serde_json::json!({"error": "Base Revision Advanced"}),
                        ),
                        None,
                    ),
                    Err(firewall_agent::DraftError::PreconditionFailedEtag { .. }) => (
                        HttpResponse::json(
                            412,
                            &serde_json::json!({"error": "If-Match ETag mismatch"}),
                        ),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::UpsertDraft {
                        draft_id: dreq.draft_id,
                        name: dreq.name,
                        author: sess.username.clone(),
                        base_rev_id: dreq.base_rev_id,
                        if_match_etag: if_match.map(str::to_owned),
                        config: Box::new(dreq.config),
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok {
                            drafts: Some(mut list),
                            ..
                        }) if !list.is_empty() => {
                            let summary = list.remove(0);
                            let mut resp = HttpResponse::json(200, &summary);
                            resp.extra_headers.push(("ETag".to_owned(), summary.etag));
                            (resp, None)
                        }
                        Ok(AgentResponse::Error { message }) => {
                            (map_agent_draft_error(message), None)
                        }
                        Ok(_) => (
                            HttpResponse::json(500, &serde_json::json!({"error": "missing draft"})),
                            None,
                        ),
                        Err(e) => (
                            HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                            None,
                        ),
                    }
                }
            }
        }
        ("POST", "/api/v1/drafts/diff") => {
            let Ok(dreq) = serde_json::from_slice::<DraftIdReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            match &st.backend {
                ControlPlaneBackend::InProcess { orchestrator, .. } => match orchestrator
                    .drafts
                    .semantic_diff_and_canary(
                        &dreq.draft_id,
                        orchestrator.active_config.as_ref(),
                        cur_rev,
                    ) {
                    Ok(rep) => (HttpResponse::json(200, &rep), None),
                    Err(firewall_agent::DraftError::ConflictBaseRevisionAdvanced { .. }) => (
                        HttpResponse::json(
                            409,
                            &serde_json::json!({"error": "Base Revision Advanced"}),
                        ),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
                ControlPlaneBackend::AgentRpc { agent_sock } => match send_agent_rpc_blocking(
                    agent_sock,
                    &AgentRequest::DiffDraft {
                        draft_id: dreq.draft_id,
                    },
                ) {
                    Ok(AgentResponse::Ok {
                        diff_report: Some(rep),
                        ..
                    }) => (HttpResponse::json(200, &*rep), None),
                    Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                    Ok(_) => (
                        HttpResponse::json(500, &serde_json::json!({"error": "missing diff"})),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
            }
        }
        ("POST", "/api/v1/drafts/propose") => {
            let Ok(dreq) = serde_json::from_slice::<DraftIdReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            match &mut st.backend {
                ControlPlaneBackend::InProcess { orchestrator, .. } => match orchestrator
                    .drafts
                    .propose_async_four_eyes(
                        &dreq.draft_id,
                        &sess.username,
                        dreq.confirm_ttl_secs,
                        cur_rev,
                        now_unix,
                    ) {
                    Ok(prop) => (HttpResponse::json(200, &prop), None),
                    Err(firewall_agent::DraftError::ConflictBaseRevisionAdvanced { .. }) => (
                        HttpResponse::json(
                            409,
                            &serde_json::json!({"error": "Base Revision Advanced"}),
                        ),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
                ControlPlaneBackend::AgentRpc { agent_sock } => match send_agent_rpc_blocking(
                    agent_sock,
                    &AgentRequest::ProposeDraft {
                        draft_id: dreq.draft_id,
                        proposer: sess.username.clone(),
                        confirm_ttl_secs: dreq.confirm_ttl_secs,
                    },
                ) {
                    Ok(AgentResponse::Ok {
                        proposal: Some(prop),
                        ..
                    }) => (HttpResponse::json(200, &*prop), None),
                    Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                    Ok(_) => (
                        HttpResponse::json(500, &serde_json::json!({"error": "missing proposal"})),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
            }
        }
        ("POST", "/api/v1/drafts/approve") => {
            let Ok(areq) = serde_json::from_slice::<DraftApproveReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    signer,
                    ..
                } => match orchestrator.drafts.approve_async_four_eyes(
                    &areq.proposal_id,
                    &sess.username,
                    &areq.action_hash_hex,
                    cur_rev,
                    now_unix,
                ) {
                    Ok((prop, cfg)) => {
                        let dual_port = compute_dual_bind_port(view.active_config.as_ref(), &cfg);
                        match orchestrator.stage_commit_confirm(
                            &cfg,
                            Some(prop.base_rev_id),
                            Some(client_ip),
                            prop.confirm_ttl_secs,
                            &[],
                            signer,
                            executor,
                        ) {
                            Ok(outcome) => (HttpResponse::json(200, &outcome), dual_port),
                            Err(e) => (
                                HttpResponse::json(
                                    400,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            ),
                        }
                    }
                    Err(firewall_agent::DraftError::ConflictBaseRevisionAdvanced { .. }) => (
                        HttpResponse::json(
                            409,
                            &serde_json::json!({"error": "Base Revision Advanced"}),
                        ),
                        None,
                    ),
                    Err(
                        e @ (firewall_agent::DraftError::SelfApprovalForbidden
                        | firewall_agent::DraftError::ActionHashMismatch),
                    ) => (
                        HttpResponse::json(403, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
                ControlPlaneBackend::AgentRpc { agent_sock } => match send_agent_rpc_blocking(
                    agent_sock,
                    &AgentRequest::ApproveDraft {
                        proposal_id: areq.proposal_id,
                        approver: sess.username.clone(),
                        action_hash_hex: areq.action_hash_hex,
                        admin_source_ip: Some(client_ip),
                    },
                ) {
                    Ok(AgentResponse::Ok {
                        commit_outcome: Some(outcome),
                        ..
                    }) => (
                        HttpResponse::json(200, &*outcome),
                        outcome.dual_bind_web_ports.first().copied(),
                    ),
                    Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                    Ok(_) => (
                        HttpResponse::json(500, &serde_json::json!({"error": "missing outcome"})),
                        None,
                    ),
                    Err(e) => (
                        HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                        None,
                    ),
                },
            }
        }
        ("POST", "/api/v1/policy/simulate") => {
            let Ok(sim) = serde_json::from_slice::<SimulateReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match &st.backend {
                ControlPlaneBackend::InProcess { orchestrator, .. } => {
                    let Some(ir) = &orchestrator.active_ir else {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({"error": "no active policy"}),
                            ),
                            None,
                        );
                    };
                    let pkt = build_sim_packet(sim);
                    let env = RuntimeEvaluationEnv {
                        revocation_overlay: orchestrator.revocation_overlay.clone(),
                        revoked_ct_labels: orchestrator.revoked_ct_labels.clone(),
                        now_unix: Some(now_unix),
                        ..Default::default()
                    };
                    let trace = evaluate_packet(ir, &env, &pkt);
                    (HttpResponse::json(200, &trace), None)
                }
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::SimulatePacket {
                        packet: sim_req_to_spec(sim),
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok {
                            trace: Some(tr), ..
                        }) => (HttpResponse::json(200, &*tr), None),
                        Ok(AgentResponse::Error { message }) => (
                            HttpResponse::json(400, &serde_json::json!({"error": message})),
                            None,
                        ),
                        Ok(_) => (
                            HttpResponse::json(
                                500,
                                &serde_json::json!({"error": "missing trace in agent response"}),
                            ),
                            None,
                        ),
                        Err(e) => (
                            HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                            None,
                        ),
                    }
                }
            }
        }
        ("POST", "/api/v1/policy/stage") => {
            if requires_four_eyes_for_stage(view.active_config.as_ref(), &st.auth, sess.role) {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "four-eyes approval required: use /api/v1/policy/four-eyes/propose and /approve"}),
                    ),
                    None,
                );
            }
            let Ok(stage) = parse_strict_json::<StageReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let dual_port = compute_dual_bind_port(view.active_config.as_ref(), &stage.config);
            let res = match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    signer,
                    ..
                } => orchestrator
                    .stage_commit_confirm(
                        &stage.config,
                        stage.expected_base_rev_id,
                        Some(client_ip),
                        stage.confirm_ttl_secs,
                        &[],
                        signer,
                        executor,
                    )
                    .map_err(|e| e.to_string()),
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::StageCommitConfirm {
                        config: Box::new(stage.config),
                        expected_base_rev_id: stage.expected_base_rev_id,
                        admin_source_ip: Some(client_ip),
                        confirm_ttl_secs: stage.confirm_ttl_secs,
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok {
                            commit_outcome: Some(outcome),
                            ..
                        }) => Ok(*outcome),
                        Ok(AgentResponse::Error { message }) => Err(message),
                        Ok(_) => Err("agent response missing commit_outcome".to_owned()),
                        Err(e) => Err(e.to_string()),
                    }
                }
            };
            match res {
                Ok(outcome) => {
                    let _ = st.sse_tx.send(
                        serde_json::json!({
                            "event": "policy_staged",
                            "candidate_rev_id": outcome.candidate_rev_id,
                        })
                        .to_string(),
                    );
                    (HttpResponse::json(200, &outcome), dual_port)
                }
                Err(msg) => {
                    let status = if msg.contains("конфликт базовой ревизии") {
                        409
                    } else {
                        400
                    };
                    (
                        HttpResponse::json(status, &serde_json::json!({"error": msg})),
                        None,
                    )
                }
            }
        }
        ("POST", "/api/v1/policy/four-eyes/propose") => {
            let Ok(prop_req) = parse_strict_json::<FourEyesProposeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let base_rev = view.active_rev_id.unwrap_or(0);
            match st.auth.propose_four_eyes(
                &sess.username,
                base_rev,
                prop_req.config,
                prop_req.confirm_ttl_secs,
                now_unix,
            ) {
                Ok(prop) => (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "proposal_id": prop.proposal_id,
                            "base_rev_id": prop.base_rev_id,
                            "action_digest_hex": prop.action_digest_hex,
                            "expires_at_unix": prop.expires_at_unix,
                        }),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(400, &serde_json::json!({"error": e})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/four-eyes/approve") => {
            let Ok(app_req) = serde_json::from_slice::<FourEyesApproveReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            let approved = match st.auth.approve_four_eyes(
                &app_req.proposal_id,
                &sess.username,
                cur_rev,
                &app_req.action_digest_hex,
                now_unix,
            ) {
                Ok(p) => p,
                Err(e) if e.starts_with("CONFLICT:") => {
                    return (
                        HttpResponse::json(409, &serde_json::json!({"error": e})),
                        None,
                    );
                }
                Err(e) => {
                    return (
                        HttpResponse::json(403, &serde_json::json!({"error": e})),
                        None,
                    );
                }
            };
            let dual_port = compute_dual_bind_port(view.active_config.as_ref(), &approved.config);
            let res = match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    signer,
                    ..
                } => orchestrator
                    .stage_commit_confirm(
                        &approved.config,
                        Some(approved.base_rev_id),
                        Some(client_ip),
                        approved.confirm_ttl_secs,
                        &[],
                        signer,
                        executor,
                    )
                    .map_err(|e| e.to_string()),
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::StageCommitConfirm {
                        config: Box::new(approved.config.clone()),
                        expected_base_rev_id: Some(approved.base_rev_id),
                        admin_source_ip: Some(client_ip),
                        confirm_ttl_secs: approved.confirm_ttl_secs,
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok {
                            commit_outcome: Some(outcome),
                            ..
                        }) => Ok(*outcome),
                        Ok(AgentResponse::Error { message }) => Err(message),
                        Ok(_) => Err("agent response missing commit_outcome".to_owned()),
                        Err(e) => Err(e.to_string()),
                    }
                }
            };
            match res {
                Ok(outcome) => {
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "four_eyes_staged",
                        &sess.username,
                        &serde_json::json!({
                            "proposal_id": approved.proposal_id,
                            "proposer": approved.proposer,
                            "approver": sess.username,
                            "action_digest_hex": approved.action_digest_hex,
                        }),
                    );
                    let _ = st.sse_tx.send(
                        serde_json::json!({
                            "event": "policy_staged",
                            "candidate_rev_id": outcome.candidate_rev_id,
                        })
                        .to_string(),
                    );
                    (HttpResponse::json(200, &outcome), dual_port)
                }
                Err(e) => (
                    HttpResponse::json(400, &serde_json::json!({"error": e})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/confirm") => {
            let res = match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    hsm,
                    signer,
                    ..
                } => orchestrator
                    .confirm_pending(signer, hsm, executor, false)
                    .map_err(|e| e.to_string()),
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    match send_agent_rpc_blocking(
                        agent_sock,
                        &AgentRequest::ConfirmPending {
                            mark_as_golden: false,
                        },
                    ) {
                        Ok(AgentResponse::Ok { active_rev_id, .. }) => {
                            Ok(active_rev_id.unwrap_or(0))
                        }
                        Ok(AgentResponse::Error { message }) => Err(message),
                        Err(e) => Err(e.to_string()),
                    }
                }
            };
            match res {
                Ok(rev) => {
                    st.dual_bind.stop_secondary();
                    let _ = st.sse_tx.send(
                        serde_json::json!({"event": "policy_confirmed", "revision": rev})
                            .to_string(),
                    );
                    (
                        HttpResponse::json(200, &serde_json::json!({"confirmed_revision": rev})),
                        None,
                    )
                }
                Err(e) => (
                    HttpResponse::json(400, &serde_json::json!({"error": e})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/rollback") => {
            let res = match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    hsm,
                    signer,
                    ..
                } => orchestrator
                    .rollback_pending(signer, hsm, executor)
                    .map_err(|e| e.to_string()),
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    match send_agent_rpc_blocking(agent_sock, &AgentRequest::RollbackPending) {
                        Ok(AgentResponse::Ok { .. }) => Ok(()),
                        Ok(AgentResponse::Error { message }) => Err(message),
                        Err(e) => Err(e.to_string()),
                    }
                }
            };
            match res {
                Ok(()) => {
                    st.dual_bind.stop_secondary();
                    let _ = st
                        .sse_tx
                        .send(serde_json::json!({"event": "policy_rolled_back"}).to_string());
                    (
                        HttpResponse::json(200, &serde_json::json!({"rolled_back": true})),
                        None,
                    )
                }
                Err(e) => (
                    HttpResponse::json(400, &serde_json::json!({"error": e})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/revoke") => {
            let Ok(rev) = serde_json::from_slice::<RevokeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let lbl = match (rev.rule_uid, rev.rule_gen) {
                (Some(uid), Some(rgen)) => Some(CtRuleLabel::new(uid, rgen)),
                (None, None) => None,
                _ => {
                    return (
                        HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "specify both rule_uid and rule_gen"}),
                        ),
                        None,
                    );
                }
            };
            match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    executor,
                    hsm,
                    signer,
                    ..
                } => {
                    if let Some(sub) = &rev.subject {
                        if let Err(e) = orchestrator.emergency_revoke_subject(sub, signer, hsm) {
                            return (
                                HttpResponse::json(
                                    400,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            );
                        }
                    }
                    if rev.cidr.is_some() || lbl.is_some() {
                        if let Err(e) = orchestrator.emergency_revoke_cidr_and_label(
                            rev.cidr.clone(),
                            lbl,
                            signer,
                            hsm,
                            executor,
                        ) {
                            return (
                                HttpResponse::json(
                                    400,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            );
                        }
                    }
                }
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::EmergencyRevoke {
                        cidr: rev.cidr.clone(),
                        label: lbl,
                        subject: rev.subject.clone(),
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok { .. }) => {}
                        Ok(AgentResponse::Error { message }) => {
                            return (
                                HttpResponse::json(400, &serde_json::json!({"error": message})),
                                None,
                            );
                        }
                        Err(e) => {
                            return (
                                HttpResponse::json(
                                    503,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            );
                        }
                    }
                }
            }
            if let Some(sub) = &rev.subject {
                let _ = st.auth.revoke_user_sessions(sub);
                let _ = st.stream_registry.terminate_user(sub);
            }
            let _ = st
                .sse_tx
                .send(serde_json::json!({"event": "emergency_revocation"}).to_string());
            (
                HttpResponse::json(
                    200,
                    &serde_json::json!({"revoked_label": lbl, "revoked_subject": rev.subject}),
                ),
                None,
            )
        }
        ("POST", "/api/v1/backup/export") => {
            let Ok(breq) = serde_json::from_slice::<BackupExportReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match &mut st.backend {
                ControlPlaneBackend::InProcess {
                    orchestrator,
                    hsm,
                    signer,
                    ..
                } => {
                    let Some(cfg) = &orchestrator.active_config else {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({"error": "no active config"}),
                            ),
                            None,
                        );
                    };
                    // Авторитетные эпоха и поколение бэкапа читаются СТРОГО из TPM NV!
                    let security_epoch = match hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                    {
                        Ok(e) => e,
                        Err(e) => {
                            return (
                                HttpResponse::json(
                                    500,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            );
                        }
                    };
                    let backup_gen = match hsm.increment_nv_counter(NV_INDEX_BACKUP_GENERATION) {
                        Ok(g) => g,
                        Err(e) => {
                            return (
                                HttpResponse::json(
                                    500,
                                    &serde_json::json!({"error": e.to_string()}),
                                ),
                                None,
                            );
                        }
                    };
                    let hdr = RestoreBundleHeader {
                        cluster_id: cfg.cluster_shared.cluster_id.clone(),
                        node_id: cfg.node_local.node_id.clone(),
                        security_epoch,
                        backup_generation: backup_gen,
                        schema_version: RESTORE_SCHEMA_VERSION_V1,
                        created_at_utc: format!("unix:{now_unix}"),
                    };
                    let payload = RestoreBundlePayload {
                        core_config_json: serde_json::to_value(cfg).unwrap_or_default(),
                        secrets_bundle: None,
                    };
                    match seal_dr_backup(signer, &hdr, &payload, &breq.recipients_age1pq) {
                        Ok(ciphertext) => {
                            let b64 = base64::engine::general_purpose::STANDARD.encode(ciphertext);
                            (
                                HttpResponse::json(
                                    200,
                                    &serde_json::json!({
                                        "age_pq_ciphertext_b64": b64,
                                        "epoch": security_epoch,
                                        "backup_generation": backup_gen,
                                    }),
                                ),
                                None,
                            )
                        }
                        Err(e) => (
                            HttpResponse::json(400, &serde_json::json!({"error": e.to_string()})),
                            None,
                        ),
                    }
                }
                ControlPlaneBackend::AgentRpc { agent_sock } => {
                    let rpc = AgentRequest::ExportDrBackup {
                        sanitized: false,
                        recipients: breq.recipients_age1pq,
                    };
                    match send_agent_rpc_blocking(agent_sock, &rpc) {
                        Ok(AgentResponse::Ok {
                            backup_b64: Some(b64),
                            backup_generation,
                            ..
                        }) => {
                            let bgen = backup_generation.unwrap_or(1);
                            (
                                HttpResponse::json(
                                    200,
                                    &serde_json::json!({
                                        "age_pq_ciphertext_b64": b64,
                                        "epoch": bgen,
                                        "backup_generation": bgen,
                                    }),
                                ),
                                None,
                            )
                        }
                        Ok(AgentResponse::Error { message }) => (
                            HttpResponse::json(400, &serde_json::json!({"error": message})),
                            None,
                        ),
                        Ok(_) => (
                            HttpResponse::json(
                                500,
                                &serde_json::json!({"error": "missing backup payload in agent response"}),
                            ),
                            None,
                        ),
                        Err(e) => (
                            HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                            None,
                        ),
                    }
                }
            }
        }
        _ => (
            HttpResponse::json(404, &serde_json::json!({"error": "not found"})),
            None,
        ),
    }
}

/// Асинхронный обработчик запросов, использующий неблокирующий `send_agent_rpc_async` в режиме `AgentRpc`
/// (без удержания `Mutex` через `.await` и без блокировки Tokio-потоков).
async fn handle_http_request_async<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    state: Arc<Mutex<ApiServerState<E, H>>>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> (HttpResponse, Option<u16>) {
    let agent_sock_opt: Option<PathBuf> = {
        let guard = state.lock().await;
        match &guard.backend {
            ControlPlaneBackend::InProcess { .. } => None,
            ControlPlaneBackend::AgentRpc { agent_sock } => Some(agent_sock.clone()),
        }
    };

    let Some(agent_sock) = agent_sock_opt else {
        let mut guard = state.lock().await;
        return handle_http_request_sync_inner(&mut guard, req, client_ip, mtls, now_unix);
    };

    // Режим AgentRpc: все RPC-обращения к firewall-agent идут строго через async UDS без удержания lock
    if req.method.eq_ignore_ascii_case("GET") {
        let ui_dir = { state.lock().await.ui_dist_dir.clone() };
        if let Some(static_resp) = try_serve_static_route(&ui_dir, &req.path) {
            return (static_resp, None);
        }
    }

    if req.method.eq_ignore_ascii_case("POST")
        && matches!(
            req.path.as_str(),
            "/api/v1/auth/bootstrap"
                | "/api/v1/auth/login"
                | "/api/v1/auth/webauthn/challenge"
                | "/api/v1/auth/webauthn/login"
        )
    {
        if !check_preauth_origin(req) {
            return (
                HttpResponse::json(403, &serde_json::json!({"error": "cross-site auth denied"})),
                None,
            );
        }
        // Выносим ресурсоёмкий PBKDF2 (210_000 итераций) в spawn_blocking без удержания `state.lock()`!
        if req.path == "/api/v1/auth/bootstrap" {
            {
                let guard = state.lock().await;
                if guard.rate_limiter.is_blocked(client_ip, now_unix) {
                    return (
                        HttpResponse::json(
                            429,
                            &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                        ),
                        None,
                    );
                }
            }
            let Ok(body) = serde_json::from_slice::<BootstrapReq>(&req.body) else {
                let mut guard = state.lock().await;
                guard.rate_limiter.record_failure(client_ip, now_unix);
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            {
                let mut guard = state.lock().await;
                if guard.auth.verify_bootstrap_token_only(&body.token).is_err() {
                    guard.rate_limiter.record_failure(client_ip, now_unix);
                    return (
                        HttpResponse::json(
                            403,
                            &serde_json::json!({"error": "bootstrap rejected"}),
                        ),
                        None,
                    );
                }
            }
            let pass_owned = body.new_password.clone();
            let derived =
                tokio::task::spawn_blocking(move || AuthManager::derive_password_hash(&pass_owned))
                    .await;
            let Ok(Ok((salt, hash))) = derived else {
                let mut guard = state.lock().await;
                guard.rate_limiter.record_failure(client_ip, now_unix);
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": "bootstrap rejected"})),
                    None,
                );
            };
            let mut guard = state.lock().await;
            let token_path = guard.bootstrap_token_file.clone();
            match guard.auth.complete_bootstrap_prehashed(
                &body.token,
                salt,
                hash,
                token_path.as_deref(),
            ) {
                Ok(totp_b32) => {
                    if let Some(p) = &guard.auth_store_path
                        && let Err(e) = guard.auth.save_to_disk(p)
                    {
                        return (
                            HttpResponse::json(
                                500,
                                &serde_json::json!({"error": format!("failed to persist auth store: {e}")}),
                            ),
                            None,
                        );
                    }
                    guard.rate_limiter.clear_bucket(client_ip);
                    let _ = guard.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "oobe_bootstrap",
                        "admin",
                        &serde_json::json!({"status": "completed"}),
                    );
                    let otpauth_uri = format!(
                        "otpauth://totp/RustFirewall:admin?secret={totp_b32}&issuer=RustFirewall&algorithm=SHA256&digits=6&period=30"
                    );
                    return (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "totp_secret_base32": totp_b32,
                                "otpauth_uri": otpauth_uri,
                            }),
                        ),
                        None,
                    );
                }
                Err(_) => {
                    guard.rate_limiter.record_failure(client_ip, now_unix);
                    return (
                        HttpResponse::json(
                            403,
                            &serde_json::json!({"error": "bootstrap rejected"}),
                        ),
                        None,
                    );
                }
            }
        }
        if req.path == "/api/v1/auth/login" {
            let active_cfg = fetch_snapshot_async(&agent_sock)
                .await
                .ok()
                .and_then(|s| s.active_config);
            let Ok(body) = serde_json::from_slice::<LoginReq>(&req.body) else {
                let mut guard = state.lock().await;
                guard.rate_limiter.record_failure(client_ip, now_unix);
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let (salt, expected_hash, account_exists) = {
                let mut guard = state.lock().await;
                if guard.rate_limiter.is_blocked(client_ip, now_unix) {
                    return (
                        HttpResponse::json(
                            429,
                            &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                        ),
                        None,
                    );
                }
                if !check_mtls_cn_match(mtls, &body.username) {
                    guard.rate_limiter.record_failure(client_ip, now_unix);
                    return (
                        HttpResponse::json(
                            401,
                            &serde_json::json!({"error": "authentication failed"}),
                        ),
                        None,
                    );
                }
                if password_login_blocked_after_oobe(
                    active_cfg.as_ref(),
                    &guard.auth,
                    &body.username,
                ) {
                    return (
                        HttpResponse::json(
                            403,
                            &serde_json::json!({"error": "password login disabled after FIDO2 enrollment under StrictMtlsFido2"}),
                        ),
                        None,
                    );
                }
                guard.auth.prepare_pbkdf2_verify(&body.username)
            };
            let pass_owned = body.password.clone();
            let pbkdf_ok = tokio::task::spawn_blocking(move || {
                AuthManager::verify_pbkdf2_raw(&salt, &expected_hash, &pass_owned)
            })
            .await
            .unwrap_or(false)
                && account_exists;

            let mut guard = state.lock().await;
            let presented_x5t = mtls.map(|m| m.x5t_s256.clone());
            match guard.auth.finish_login_mfa_preverified(
                &body.username,
                pbkdf_ok,
                &body.totp_code,
                presented_x5t,
                now_unix,
            ) {
                Ok(sess) => {
                    guard.rate_limiter.clear_bucket(client_ip);
                    if let Some(p) = &guard.auth_store_path {
                        let _ = guard.auth.save_to_disk(p);
                    }
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({"csrf_token": sess.csrf_token, "username": sess.username}),
                    );
                    resp.extra_headers.push((
                        "Set-Cookie".to_owned(),
                        format!(
                            "__Host-session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
                            sess.session_id
                        ),
                    ));
                    attach_dbsc_registration_headers_if_enabled(
                        &mut guard.auth,
                        active_cfg.as_ref(),
                        &sess.session_id,
                        &mut resp,
                        now_unix,
                    );
                    return (resp, None);
                }
                Err(_) => {
                    guard.rate_limiter.record_failure(client_ip, now_unix);
                    return (
                        HttpResponse::json(
                            401,
                            &serde_json::json!({"error": "authentication failed"}),
                        ),
                        None,
                    );
                }
            }
        }
        let active_cfg = if req.path == "/api/v1/auth/webauthn/login" {
            fetch_snapshot_async(&agent_sock)
                .await
                .ok()
                .and_then(|s| s.active_config)
        } else {
            None
        };
        let mut guard = state.lock().await;
        return (
            handle_preauth_post(
                &mut guard,
                req,
                client_ip,
                mtls,
                active_cfg.as_ref(),
                now_unix,
            ),
            None,
        );
    }

    let mut sess = {
        let mut guard = state.lock().await;
        match authenticate_and_check_csrf(&mut guard, req, mtls, now_unix) {
            Ok(s) => s,
            Err(resp) => return (resp, None),
        }
    };

    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/auth/logout" {
        let mut guard = state.lock().await;
        return (handle_logout(&mut guard, &sess.session_id), None);
    }

    let view = match fetch_snapshot_async(&agent_sock).await {
        Ok(snap) => PolicyView::from_snapshot(snap),
        Err(e) => {
            return (
                HttpResponse::json(503, &serde_json::json!({"error": e})),
                None,
            );
        }
    };

    if let Some(cfg) = view.active_config.as_ref() {
        let mut guard = state.lock().await;
        guard.auth.sync_from_firewall_config(cfg);
    }
    if let Err(resp) = check_strict_mtls_policy(view.active_config.as_ref(), sess.role, mtls) {
        return (resp, None);
    }
    {
        let mut guard = state.lock().await;
        if let Err(resp) = enforce_p2_dbsc_and_dpop(
            &mut guard.auth,
            req,
            &mut sess,
            mtls,
            view.active_config.as_ref(),
            now_unix,
        ) {
            return (resp, None);
        }
        if let Some(dbsc_resp) = handle_dbsc_endpoint(&mut guard, req, &sess, mtls, now_unix) {
            return (dbsc_resp, None);
        }
    }

    let method_upper = req.method.to_ascii_uppercase();
    if is_mutating_config_route(&method_upper, &req.path)
        && read_ha_status_file().is_some_and(|(_, ro)| ro)
    {
        return (
            HttpResponse::json(
                409,
                &serde_json::json!({"error": "HA Standby Read-Only: изменения заблокированы на пассивном узле"}),
            ),
            None,
        );
    }
    if let Err(resp) = check_endpoint_rbac(
        &method_upper,
        &req.path,
        &sess,
        client_ip,
        view.active_config.as_ref(),
        &view.revocation_overlay,
    ) {
        return (resp, None);
    }

    if method_upper == "POST" && req.path == "/api/v1/auth/webauthn/register" {
        let mut guard = state.lock().await;
        return (
            handle_webauthn_register(&mut guard, req, &sess.username, now_unix),
            None,
        );
    }

    match (method_upper.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/status") => {
            let guard = state.lock().await;
            (build_status_response(&guard, &sess, &view, now_unix), None)
        }
        ("GET", "/api/v1/metrics") => {
            let guard = state.lock().await;
            (build_metrics_response(&guard, &view), None)
        }
        ("GET", "/api/v1/diag/bundle") => {
            let mut guard = state.lock().await;
            (build_diag_response(&mut guard, &view, now_unix), None)
        }
        ("GET", "/api/v1/diag/pcap/banner") => {
            let mut guard = state.lock().await;
            let banner = guard.pcap_ring.banner_status(now_unix);
            (HttpResponse::json(200, &banner), None)
        }
        ("POST", "/api/v1/diag/pcap/full-payload") => {
            let Ok(fp) = serde_json::from_slice::<FullPayloadEnableReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let mut guard = state.lock().await;
            if let Err(msg) = verify_step_up_fido2(
                &mut guard,
                req,
                &sess.username,
                view.active_config.as_ref(),
                fp.fido2_step_up_verified,
                fp.step_up_assertion.as_ref(),
                now_unix,
            ) {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            match guard.pcap_ring.enable_full_payload_capture(
                FullPayloadCaptureGrant {
                    incident_reason: fp.incident_reason.clone(),
                    fido2_step_up_verified: true,
                    authorized_by: sess.username.clone(),
                    ttl_secs: fp.ttl_secs,
                    max_bytes: fp.max_bytes,
                },
                now_unix,
            ) {
                Ok(banner) => {
                    let _ = guard.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "diag_full_payload_pcap_enabled",
                        &sess.username,
                        &serde_json::json!({
                            "incident_reason": fp.incident_reason,
                            "expires_at_unix": banner.expires_at_unix,
                            "max_bytes": banner.max_bytes,
                        }),
                    );
                    (HttpResponse::json(200, &banner), None)
                }
                Err(msg) => (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                ),
            }
        }
        ("DELETE", "/api/v1/diag/pcap/full-payload") => {
            let mut guard = state.lock().await;
            guard.pcap_ring.disable_full_payload_capture();
            let banner = guard.pcap_ring.banner_status(now_unix);
            (HttpResponse::json(200, &banner), None)
        }
        ("POST", "/api/v1/ha/force-promote") => {
            let Ok(fp) = serde_json::from_slice::<HaForcePromoteReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let mut guard = state.lock().await;
            if let Err(msg) = verify_step_up_fido2(
                &mut guard,
                req,
                &sess.username,
                view.active_config.as_ref(),
                fp.fido2_step_up_verified,
                fp.step_up_assertion.as_ref(),
                now_unix,
            ) {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            let node_id = view
                .active_config
                .as_ref()
                .map_or_else(|| "fw-node".to_owned(), |c| c.node_local.node_id.clone());
            let mut sm = HaStateMachine::new(node_id, false, 3);
            match sm.emergency_force_promote(&ForcePromoteRequest {
                actor: sess.username.clone(),
                role: sess.role,
                fido2_step_up_verified: true,
                incident_reason: fp.incident_reason.clone(),
            }) {
                Ok(action) => {
                    let _ = guard.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "ha_emergency_force_promote",
                        &sess.username,
                        &serde_json::json!({ "incident_reason": fp.incident_reason }),
                    );
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "promoted": true,
                                "state": sm.state,
                                "action": action,
                            }),
                        ),
                        None,
                    )
                }
                Err(msg) => (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                ),
            }
        }
        ("GET", "/api/v1/drafts") => {
            match send_agent_rpc_async(&agent_sock, &AgentRequest::ListDrafts).await {
                Ok(AgentResponse::Ok {
                    drafts, proposals, ..
                }) => (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "drafts": drafts.unwrap_or_default(),
                            "proposals": proposals.unwrap_or_default(),
                            "active_rev_id": view.active_rev_id.unwrap_or(0),
                        }),
                    ),
                    None,
                ),
                Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/drafts") => {
            let Ok(dreq) = parse_strict_json::<DraftUpsertReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let if_match = header_ci(&req.headers, "if-match").map(str::to_owned);
            let rpc = AgentRequest::UpsertDraft {
                draft_id: dreq.draft_id,
                name: dreq.name,
                author: sess.username.clone(),
                base_rev_id: dreq.base_rev_id,
                if_match_etag: if_match,
                config: Box::new(dreq.config),
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok {
                    drafts: Some(mut list),
                    ..
                }) if !list.is_empty() => {
                    let summary = list.remove(0);
                    let mut resp = HttpResponse::json(200, &summary);
                    resp.extra_headers.push(("ETag".to_owned(), summary.etag));
                    (resp, None)
                }
                Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                Ok(_) => (
                    HttpResponse::json(500, &serde_json::json!({"error": "missing draft"})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/drafts/diff") => {
            let Ok(dreq) = serde_json::from_slice::<DraftIdReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match send_agent_rpc_async(
                &agent_sock,
                &AgentRequest::DiffDraft {
                    draft_id: dreq.draft_id,
                },
            )
            .await
            {
                Ok(AgentResponse::Ok {
                    diff_report: Some(rep),
                    ..
                }) => (HttpResponse::json(200, &*rep), None),
                Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                Ok(_) => (
                    HttpResponse::json(500, &serde_json::json!({"error": "missing diff"})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/drafts/propose") => {
            let Ok(dreq) = serde_json::from_slice::<DraftIdReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match send_agent_rpc_async(
                &agent_sock,
                &AgentRequest::ProposeDraft {
                    draft_id: dreq.draft_id,
                    proposer: sess.username.clone(),
                    confirm_ttl_secs: dreq.confirm_ttl_secs,
                },
            )
            .await
            {
                Ok(AgentResponse::Ok {
                    proposal: Some(prop),
                    ..
                }) => (HttpResponse::json(200, &*prop), None),
                Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                Ok(_) => (
                    HttpResponse::json(500, &serde_json::json!({"error": "missing proposal"})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/drafts/approve") => {
            let Ok(areq) = serde_json::from_slice::<DraftApproveReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match send_agent_rpc_async(
                &agent_sock,
                &AgentRequest::ApproveDraft {
                    proposal_id: areq.proposal_id,
                    approver: sess.username.clone(),
                    action_hash_hex: areq.action_hash_hex,
                    admin_source_ip: Some(client_ip),
                },
            )
            .await
            {
                Ok(AgentResponse::Ok {
                    commit_outcome: Some(outcome),
                    ..
                }) => (
                    HttpResponse::json(200, &*outcome),
                    outcome.dual_bind_web_ports.first().copied(),
                ),
                Ok(AgentResponse::Error { message }) => (map_agent_draft_error(message), None),
                Ok(_) => (
                    HttpResponse::json(500, &serde_json::json!({"error": "missing outcome"})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/simulate") => {
            let Ok(sim) = serde_json::from_slice::<SimulateReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let rpc = AgentRequest::SimulatePacket {
                packet: sim_req_to_spec(sim),
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok {
                    trace: Some(tr), ..
                }) => (HttpResponse::json(200, &*tr), None),
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Ok(_) => (
                    HttpResponse::json(
                        500,
                        &serde_json::json!({"error": "missing trace in agent response"}),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/stage") => {
            {
                let guard = state.lock().await;
                if requires_four_eyes_for_stage(view.active_config.as_ref(), &guard.auth, sess.role)
                {
                    return (
                        HttpResponse::json(
                            403,
                            &serde_json::json!({"error": "four-eyes approval required: use /api/v1/policy/four-eyes/propose and /approve"}),
                        ),
                        None,
                    );
                }
            }
            let Ok(stage) = parse_strict_json::<StageReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let dual_port = compute_dual_bind_port(view.active_config.as_ref(), &stage.config);
            let rpc = AgentRequest::StageCommitConfirm {
                config: Box::new(stage.config),
                expected_base_rev_id: stage.expected_base_rev_id,
                admin_source_ip: Some(client_ip),
                confirm_ttl_secs: stage.confirm_ttl_secs,
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok {
                    commit_outcome: Some(outcome),
                    ..
                }) => {
                    let guard = state.lock().await;
                    let _ = guard.sse_tx.send(
                        serde_json::json!({
                            "event": "policy_staged",
                            "candidate_rev_id": outcome.candidate_rev_id,
                        })
                        .to_string(),
                    );
                    (HttpResponse::json(200, &*outcome), dual_port)
                }
                Ok(AgentResponse::Error { message }) => {
                    let status = if message.contains("конфликт базовой ревизии")
                    {
                        409
                    } else {
                        400
                    };
                    (
                        HttpResponse::json(status, &serde_json::json!({"error": message})),
                        None,
                    )
                }
                Ok(_) => (
                    HttpResponse::json(
                        500,
                        &serde_json::json!({"error": "missing commit_outcome in agent response"}),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/four-eyes/propose") => {
            let Ok(prop_req) = parse_strict_json::<FourEyesProposeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let base_rev = view.active_rev_id.unwrap_or(0);
            let mut guard = state.lock().await;
            match guard.auth.propose_four_eyes(
                &sess.username,
                base_rev,
                prop_req.config,
                prop_req.confirm_ttl_secs,
                now_unix,
            ) {
                Ok(prop) => (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "proposal_id": prop.proposal_id,
                            "base_rev_id": prop.base_rev_id,
                            "action_digest_hex": prop.action_digest_hex,
                            "expires_at_unix": prop.expires_at_unix,
                        }),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(400, &serde_json::json!({"error": e})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/four-eyes/approve") => {
            let Ok(app_req) = serde_json::from_slice::<FourEyesApproveReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            let approved = {
                let mut guard = state.lock().await;
                match guard.auth.approve_four_eyes(
                    &app_req.proposal_id,
                    &sess.username,
                    cur_rev,
                    &app_req.action_digest_hex,
                    now_unix,
                ) {
                    Ok(p) => p,
                    Err(e) if e.starts_with("CONFLICT:") => {
                        return (
                            HttpResponse::json(409, &serde_json::json!({"error": e})),
                            None,
                        );
                    }
                    Err(e) => {
                        return (
                            HttpResponse::json(403, &serde_json::json!({"error": e})),
                            None,
                        );
                    }
                }
            };
            let dual_port = compute_dual_bind_port(view.active_config.as_ref(), &approved.config);
            let rpc = AgentRequest::StageCommitConfirm {
                config: Box::new(approved.config),
                expected_base_rev_id: Some(approved.base_rev_id),
                admin_source_ip: Some(client_ip),
                confirm_ttl_secs: approved.confirm_ttl_secs,
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok {
                    commit_outcome: Some(outcome),
                    ..
                }) => {
                    let mut guard = state.lock().await;
                    let _ = guard.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "four_eyes_staged",
                        &sess.username,
                        &serde_json::json!({
                            "proposal_id": approved.proposal_id,
                            "proposer": approved.proposer,
                            "approver": sess.username,
                            "action_digest_hex": approved.action_digest_hex,
                        }),
                    );
                    let _ = guard.sse_tx.send(
                        serde_json::json!({
                            "event": "policy_staged",
                            "candidate_rev_id": outcome.candidate_rev_id,
                        })
                        .to_string(),
                    );
                    (HttpResponse::json(200, &*outcome), dual_port)
                }
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Ok(_) => (
                    HttpResponse::json(
                        500,
                        &serde_json::json!({"error": "missing commit_outcome in agent response"}),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/confirm") => {
            match send_agent_rpc_async(
                &agent_sock,
                &AgentRequest::ConfirmPending {
                    mark_as_golden: false,
                },
            )
            .await
            {
                Ok(AgentResponse::Ok { active_rev_id, .. }) => {
                    let rev = active_rev_id.unwrap_or(0);
                    let mut guard = state.lock().await;
                    guard.dual_bind.stop_secondary();
                    let _ = guard.sse_tx.send(
                        serde_json::json!({"event": "policy_confirmed", "revision": rev})
                            .to_string(),
                    );
                    (
                        HttpResponse::json(200, &serde_json::json!({"confirmed_revision": rev})),
                        None,
                    )
                }
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/rollback") => {
            match send_agent_rpc_async(&agent_sock, &AgentRequest::RollbackPending).await {
                Ok(AgentResponse::Ok { .. }) => {
                    let mut guard = state.lock().await;
                    guard.dual_bind.stop_secondary();
                    let _ = guard
                        .sse_tx
                        .send(serde_json::json!({"event": "policy_rolled_back"}).to_string());
                    (
                        HttpResponse::json(200, &serde_json::json!({"rolled_back": true})),
                        None,
                    )
                }
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/policy/revoke") => {
            let Ok(rev) = serde_json::from_slice::<RevokeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let lbl = match (rev.rule_uid, rev.rule_gen) {
                (Some(uid), Some(rgen)) => Some(CtRuleLabel::new(uid, rgen)),
                (None, None) => None,
                _ => {
                    return (
                        HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "specify both rule_uid and rule_gen"}),
                        ),
                        None,
                    );
                }
            };
            let rpc = AgentRequest::EmergencyRevoke {
                cidr: rev.cidr,
                label: lbl,
                subject: rev.subject.clone(),
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok { .. }) => {
                    let mut guard = state.lock().await;
                    if let Some(sub) = &rev.subject {
                        let _ = guard.auth.revoke_user_sessions(sub);
                        let _ = guard.stream_registry.terminate_user(sub);
                    }
                    let _ = guard
                        .sse_tx
                        .send(serde_json::json!({"event": "emergency_revocation"}).to_string());
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({"revoked_label": lbl, "revoked_subject": rev.subject}),
                        ),
                        None,
                    )
                }
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        ("POST", "/api/v1/backup/export") => {
            let Ok(breq) = serde_json::from_slice::<BackupExportReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let rpc = AgentRequest::ExportDrBackup {
                sanitized: false,
                recipients: breq.recipients_age1pq,
            };
            match send_agent_rpc_async(&agent_sock, &rpc).await {
                Ok(AgentResponse::Ok {
                    backup_b64: Some(b64),
                    backup_generation,
                    ..
                }) => {
                    let bgen = backup_generation.unwrap_or(1);
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "age_pq_ciphertext_b64": b64,
                                "epoch": bgen,
                                "backup_generation": bgen,
                            }),
                        ),
                        None,
                    )
                }
                Ok(AgentResponse::Error { message }) => (
                    HttpResponse::json(400, &serde_json::json!({"error": message})),
                    None,
                ),
                Ok(_) => (
                    HttpResponse::json(
                        500,
                        &serde_json::json!({"error": "missing backup payload in agent response"}),
                    ),
                    None,
                ),
                Err(e) => (
                    HttpResponse::json(503, &serde_json::json!({"error": e.to_string()})),
                    None,
                ),
            }
        }
        _ => (
            HttpResponse::json(404, &serde_json::json!({"error": "not found"})),
            None,
        ),
    }
}

fn try_serve_static_route(ui_dist_dir: &Path, path: &str) -> Option<HttpResponse> {
    match path {
        "/" | "/index.html" => Some(serve_static(
            &ui_dist_dir.join("index.html"),
            "text/html; charset=utf-8",
        )),
        "/app.js" => Some(serve_static(
            &ui_dist_dir.join("app.js"),
            "application/javascript; charset=utf-8",
        )),
        "/styles.css" => Some(serve_static(
            &ui_dist_dir.join("styles.css"),
            "text/css; charset=utf-8",
        )),
        _ => None,
    }
}

fn handle_preauth_post<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    active_cfg: Option<&FirewallConfig>,
    now_unix: u64,
) -> HttpResponse {
    let presented_x5t = mtls.map(|m| m.x5t_s256.as_str());
    match req.path.as_str() {
        "/api/v1/auth/bootstrap" => {
            if st.rate_limiter.is_blocked(client_ip, now_unix) {
                return HttpResponse::json(
                    429,
                    &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                );
            }
            let Ok(body) = serde_json::from_slice::<BootstrapReq>(&req.body) else {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            let token_path = st.bootstrap_token_file.clone();
            match st
                .auth
                .complete_bootstrap(&body.token, &body.new_password, token_path.as_deref())
            {
                Ok(totp_b32) => {
                    if let Some(p) = &st.auth_store_path
                        && let Err(e) = st.auth.save_to_disk(p)
                    {
                        return HttpResponse::json(
                            500,
                            &serde_json::json!({"error": format!("failed to persist auth store: {e}")}),
                        );
                    }
                    st.rate_limiter.clear_bucket(client_ip);
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "oobe_bootstrap",
                        "admin",
                        &serde_json::json!({"status": "completed"}),
                    );
                    let otpauth_uri = format!(
                        "otpauth://totp/RustFirewall:admin?secret={totp_b32}&issuer=RustFirewall&algorithm=SHA256&digits=6&period=30"
                    );
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "totp_secret_base32": totp_b32,
                            "otpauth_uri": otpauth_uri,
                        }),
                    )
                }
                Err(_) => {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    HttpResponse::json(403, &serde_json::json!({"error": "bootstrap rejected"}))
                }
            }
        }
        "/api/v1/auth/login" => {
            if st.rate_limiter.is_blocked(client_ip, now_unix) {
                return HttpResponse::json(
                    429,
                    &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                );
            }
            let Ok(body) = serde_json::from_slice::<LoginReq>(&req.body) else {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            if !check_mtls_cn_match(mtls, &body.username) {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "authentication failed"}),
                );
            }
            if password_login_blocked_after_oobe(active_cfg, &st.auth, &body.username) {
                return HttpResponse::json(
                    403,
                    &serde_json::json!({"error": "password login disabled after FIDO2 enrollment under StrictMtlsFido2"}),
                );
            }
            match st.auth.login_mfa(
                &body.username,
                &body.password,
                &body.totp_code,
                presented_x5t.map(str::to_owned),
                now_unix,
            ) {
                Ok(sess) => {
                    st.rate_limiter.clear_bucket(client_ip);
                    if let Some(p) = &st.auth_store_path {
                        let _ = st.auth.save_to_disk(p);
                    }
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({"csrf_token": sess.csrf_token, "username": sess.username}),
                    );
                    resp.extra_headers.push((
                        "Set-Cookie".to_owned(),
                        format!(
                            "__Host-session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
                            sess.session_id
                        ),
                    ));
                    attach_dbsc_registration_headers_if_enabled(
                        &mut st.auth,
                        active_cfg,
                        &sess.session_id,
                        &mut resp,
                        now_unix,
                    );
                    resp
                }
                Err(_) => {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    HttpResponse::json(401, &serde_json::json!({"error": "authentication failed"}))
                }
            }
        }
        "/api/v1/auth/webauthn/challenge" => {
            if st.rate_limiter.is_blocked(client_ip, now_unix) {
                return HttpResponse::json(
                    429,
                    &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                );
            }
            let Ok(body) = serde_json::from_slice::<WebAuthnChallengeReq>(&req.body) else {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            if body.username.trim().is_empty() {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(400, &serde_json::json!({"error": "empty username"}));
            }
            let dyn_rp_id = extract_rp_and_origin_from_host(req)
                .map_or_else(|| st.auth.webauthn_policy.rp_id.clone(), |(r, _)| r);
            match st
                .auth
                .issue_webauthn_challenge(&body.username, body.action_digest_hex, now_unix)
            {
                Ok(challenge) => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "challenge": challenge,
                        "rp_id": dyn_rp_id,
                        "timeout_ms": 120_000,
                    }),
                ),
                Err(e) => HttpResponse::json(500, &serde_json::json!({"error": e})),
            }
        }
        "/api/v1/auth/webauthn/login" => {
            if st.rate_limiter.is_blocked(client_ip, now_unix) {
                return HttpResponse::json(
                    429,
                    &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                );
            }
            let Ok(body) = serde_json::from_slice::<WebAuthnAssertionInput>(&req.body) else {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
            };
            if !check_mtls_cn_match(mtls, &body.username) {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "authentication failed"}),
                );
            }
            let rp_dyn = extract_rp_and_origin_from_host(req);
            let rp_ref = rp_dyn.as_ref().map(|(r, o)| (r.as_str(), o.as_str()));
            match st.auth.verify_webauthn_assertion_with_rp(
                &body,
                None,
                rp_ref,
                presented_x5t.map(str::to_owned),
                now_unix,
            ) {
                Ok(sess) => {
                    st.rate_limiter.clear_bucket(client_ip);
                    if let Some(p) = &st.auth_store_path {
                        let _ = st.auth.save_to_disk(p);
                    }
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({"csrf_token": sess.csrf_token, "username": sess.username}),
                    );
                    resp.extra_headers.push((
                        "Set-Cookie".to_owned(),
                        format!(
                            "__Host-session={}; HttpOnly; Secure; SameSite=Strict; Path=/",
                            sess.session_id
                        ),
                    ));
                    attach_dbsc_registration_headers_if_enabled(
                        &mut st.auth,
                        active_cfg,
                        &sess.session_id,
                        &mut resp,
                        now_unix,
                    );
                    resp
                }
                Err(_) => {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    HttpResponse::json(401, &serde_json::json!({"error": "authentication failed"}))
                }
            }
        }
        _ => HttpResponse::json(404, &serde_json::json!({"error": "not found"})),
    }
}

fn authenticate_and_check_csrf<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> Result<crate::auth::ActiveSession, HttpResponse> {
    let Some(sid) = extract_session_cookie(&req.headers) else {
        return Err(HttpResponse::json(
            401,
            &serde_json::json!({"error": "session cookie required"}),
        ));
    };
    let presented_x5t = mtls.map(|m| m.x5t_s256.as_str());
    let Some(sess) = st.auth.get_and_touch_session(&sid, presented_x5t, now_unix) else {
        return Err(HttpResponse::json(
            401,
            &serde_json::json!({"error": "invalid or expired session"}),
        ));
    };
    let sec_fetch = header_ci(&req.headers, "sec-fetch-site");
    let origin = header_ci(&req.headers, "origin");
    let host = header_ci(&req.headers, "host");
    let csrf_hdr = header_ci(&req.headers, "x-firewall-csrf");
    if !validate_double_csrf(
        &req.method,
        sec_fetch,
        origin,
        host,
        csrf_hdr,
        &sess.csrf_token,
    ) {
        return Err(HttpResponse::json(
            403,
            &serde_json::json!({"error": "csrf validation failed"}),
        ));
    }
    Ok(sess)
}

fn handle_logout<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    session_id: &str,
) -> HttpResponse {
    let _ = st.auth.revoke_session(session_id);
    st.stream_registry.terminate_session(session_id);
    let mut resp = HttpResponse::json(200, &serde_json::json!({"logged_out": true}));
    resp.extra_headers.push((
        "Set-Cookie".to_owned(),
        "__Host-session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0".to_owned(),
    ));
    resp
}

fn handle_webauthn_register<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    req: &HttpRequest,
    actor: &str,
    now_unix: u64,
) -> HttpResponse {
    let Ok(body) = serde_json::from_slice::<WebAuthnRegisterReq>(&req.body) else {
        return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
    };
    let target_user = body.username.as_deref().unwrap_or(actor);
    if let Err(e) = st
        .auth
        .register_webauthn_credential(target_user, body.credential)
    {
        return HttpResponse::json(400, &serde_json::json!({"error": e}));
    }
    if let Some(p) = &st.auth_store_path
        && let Err(e) = st.auth.save_to_disk(p)
    {
        return HttpResponse::json(
            500,
            &serde_json::json!({"error": format!("failed to persist auth store: {e}")}),
        );
    }
    let _ = st.audit.append_event(
        now_unix.saturating_mul(1000),
        0,
        "webauthn_register",
        actor,
        &serde_json::json!({"target_user": target_user}),
    );
    HttpResponse::json(
        200,
        &serde_json::json!({"registered": true, "username": target_user}),
    )
}

fn check_endpoint_rbac(
    method_upper: &str,
    path: &str,
    sess: &crate::auth::ActiveSession,
    client_ip: IpAddr,
    active_cfg: Option<&FirewallConfig>,
    overlay: &RevocationOverlayV1,
) -> Result<(), HttpResponse> {
    let required_perm = match (method_upper, path) {
        ("GET", "/api/v1/status") => Some(Permission::ReadStatus),
        ("GET", "/api/v1/metrics") => Some(Permission::ReadMetrics),
        ("GET", "/api/v1/diag/bundle") | ("GET", "/api/v1/diag/pcap/banner") => {
            Some(Permission::ReadDiag)
        }
        ("POST", "/api/v1/diag/pcap/full-payload")
        | ("DELETE", "/api/v1/diag/pcap/full-payload") => Some(Permission::ManageAuth),
        ("GET", "/api/v1/drafts") | ("POST", "/api/v1/drafts/diff") => Some(Permission::ReadStatus),
        ("POST", "/api/v1/policy/simulate") => Some(Permission::Simulate),
        ("POST", "/api/v1/policy/stage")
        | ("POST", "/api/v1/policy/four-eyes/propose")
        | ("POST", "/api/v1/drafts")
        | ("POST", "/api/v1/drafts/propose") => Some(Permission::StagePolicy),
        ("POST", "/api/v1/policy/four-eyes/approve") | ("POST", "/api/v1/drafts/approve") => {
            Some(Permission::ApproveFourEyes)
        }
        ("POST", "/api/v1/policy/confirm") | ("POST", "/api/v1/policy/rollback") => {
            Some(Permission::ConfirmRollback)
        }
        ("POST", "/api/v1/policy/revoke") | ("POST", "/api/v1/ha/force-promote") => {
            Some(Permission::EmergencyRevoke)
        }
        ("POST", "/api/v1/backup/export") => Some(Permission::BackupExport),
        ("POST", "/api/v1/auth/webauthn/register") => Some(Permission::ManageAuth),
        _ => None,
    };
    if let Some(perm) = required_perm {
        let user_cfg = active_cfg.and_then(|c| {
            c.cluster_shared
                .management_auth
                .users
                .iter()
                .find(|u| u.id == sess.username)
        });
        if let Err(reason) = check_rbac_and_access(
            &sess.username,
            sess.role,
            perm,
            sess.channel,
            client_ip,
            user_cfg,
            overlay,
        ) {
            return Err(HttpResponse::json(
                403,
                &serde_json::json!({"error": reason}),
            ));
        }
    }
    Ok(())
}

fn build_status_response<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &ApiServerState<E, H>,
    sess: &crate::auth::ActiveSession,
    view: &PolicyView,
    now_unix: u64,
) -> HttpResponse {
    let pending_ttl = view
        .pending_expires_at_unix
        .map_or(0, |exp| exp.saturating_sub(now_unix));
    let node_id = view.active_config.as_ref().map_or_else(
        || "unconfigured".to_owned(),
        |c| c.node_local.node_id.clone(),
    );
    let slot_state: BootSlotState = st.slot_manager.load().unwrap_or_default();
    let ha_state = read_ha_status_file().map_or(HaNodeState::Active, |(s, _)| s);
    let p2_summary = view.active_config.as_ref().map(|c| {
        serde_json::json!({
            "bridge_profiles": c.cluster_shared.bridge_profiles.len(),
            "tenant_vrfs": c.cluster_shared.tenant_vrfs.len(),
            "inter_vrf_leaks": c.cluster_shared.inter_vrf_leaks.len(),
            "flowspec_rx_rules": c.cluster_shared.flowspec_rx_rules.len(),
            "dbsc_p2_mode": c.cluster_shared.management_auth.dbsc_p2_mode,
            "dpop_p2_mode": c.cluster_shared.management_auth.dpop_p2_mode,
            "ctap23_mldsa65_enabled": c.cluster_shared.management_auth.ctap23_mldsa65_enabled,
            "dns_recursor_engine": c.cluster_shared.ti_and_dns.dns_proxy.recursor_engine,
            "ebpf_xdp_enabled": c.cluster_shared.ebpf.xdp_enabled,
            "ebpf_xdp_syn_cookie": c.cluster_shared.ebpf.xdp_syn_cookie,
            "ebpf_rtt_enabled": c.cluster_shared.ebpf.tc_rtt_telemetry_enabled,
            "ebpf_pwru_enabled": c.cluster_shared.ebpf.pwru_tracer_enabled,
            "session_dbsc_bound": sess.bound_dbsc_session_id.is_some(),
            "session_dpop_bound": sess.bound_dpop_jkt.is_some(),
        })
    });
    HttpResponse::json(
        200,
        &serde_json::json!({
            "username": sess.username,
            "csrf_token": sess.csrf_token,
            "active_revision": view.active_rev_id.unwrap_or(0),
            "pending_commit_id": view.pending_commit_id,
            "pending_ttl_sec": pending_ttl,
            "node_id": node_id,
            "slot_state": slot_state,
            "ha_state": ha_state,
            "p2": p2_summary,
        }),
    )
}

fn build_metrics_response<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &ApiServerState<E, H>,
    view: &PolicyView,
) -> HttpResponse {
    let snap = TelemetryMetricsSnapshot {
        active_revision: view.active_rev_id.unwrap_or(0),
        dropped_events_total: st.dropped_events_total,
        audit_entries_total: st.audit.total_appended(),
        revoked_rules_total: u64::try_from(view.revoked_ct_labels_len).unwrap_or(0),
        commit_confirm_pending: view.pending_commit_id.is_some(),
        nftrace_active: false,
    };
    HttpResponse::text(200, "text/plain; version=0.0.4", snap.render_prometheus())
}

fn build_diag_response<E: DataplaneExecutor, H: HardwareSecurityModule>(
    st: &mut ApiServerState<E, H>,
    view: &PolicyView,
    now_unix: u64,
) -> HttpResponse {
    let pcap_len = st.pcap_ring.export_pcapng_bytes(now_unix).len();
    let status_doc = serde_json::json!({
        "node_id": view.active_config.as_ref().map(|c| c.node_local.node_id.clone()),
        "active_revision": view.active_rev_id,
        "pcapng_headers_only_bytes": pcap_len,
        "revocation_epoch": view.revocation_overlay.security_epoch,
    });
    let bundle = build_sanitized_support_bundle(
        &format!("unix:{now_unix}"),
        &[("status.json", &status_doc)],
        &[],
        st.crypto_pan.as_ref(),
    );
    HttpResponse::json(200, &bundle)
}

fn build_sim_packet(sim: SimulateReq) -> SimulatedPacket {
    SimulatedPacket {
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
    }
}

fn sim_req_to_spec(sim: SimulateReq) -> SimPacketSpec {
    SimPacketSpec {
        ingress_iface: sim.ingress_iface,
        vrf_name: None,
        src_ip: sim.src_ip,
        dst_ip: sim.dst_ip,
        proto: PROTO_TCP,
        src_port: Some(45000),
        dst_port: sim.dst_port,
    }
}

fn fetch_snapshot_blocking(agent_sock: &Path) -> Result<AgentSnapshot, String> {
    match send_agent_rpc_blocking(agent_sock, &AgentRequest::GetSnapshot) {
        Ok(AgentResponse::Ok {
            snapshot: Some(snap),
            ..
        }) => Ok(*snap),
        Ok(AgentResponse::Error { message }) => Err(message),
        Ok(_) => Err("missing snapshot in firewall-agent response".to_owned()),
        Err(e) => Err(format!("firewall-agent RPC failed: {e}")),
    }
}

async fn fetch_snapshot_async(agent_sock: &Path) -> Result<AgentSnapshot, String> {
    match send_agent_rpc_async(agent_sock, &AgentRequest::GetSnapshot).await {
        Ok(AgentResponse::Ok {
            snapshot: Some(snap),
            ..
        }) => Ok(*snap),
        Ok(AgentResponse::Error { message }) => Err(message),
        Ok(_) => Err("missing snapshot in firewall-agent response".to_owned()),
        Err(e) => Err(format!("firewall-agent RPC failed: {e}")),
    }
}

fn serve_static(path: &Path, content_type: &'static str) -> HttpResponse {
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
        .get(&target)
        .or_else(|| {
            headers
                .iter()
                .find(|(k, _)| k.to_ascii_lowercase() == target)
                .map(|(_, v)| v)
        })
        .map(String::as_str)
}

fn extract_session_cookie(headers: &BTreeMap<String, String>) -> Option<String> {
    let raw = header_ci(headers, "cookie")?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("__Host-session=") {
            return Some(val.to_owned());
        }
    }
    None
}

/// Загружает DER-сертификат и PKCS#8 ключ сервера TLS 1.3 с диска либо генерирует самоподписанный ECDSA P-256
/// при первом запуске (сохраняя ключ строго `0o600`, без симлинков).
pub fn load_or_generate_tls_identity(
    cert_path: &Path,
    key_path: &Path,
    now_unix: u64,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), std::io::Error> {
    if cert_path.exists() && key_path.exists() {
        for p in [cert_path, key_path] {
            if fs::symlink_metadata(p)?.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("запрещено чтение TLS-файла по симлинку {}", p.display()),
                ));
            }
        }
        let cert = fs::read(cert_path)?;
        let key = Zeroizing::new(fs::read(key_path)?);
        if !cert.is_empty() && !key.is_empty() {
            return Ok((cert, key));
        }
    }
    let (cert_der, key_der) = generate_self_signed_tls_server_cert(
        "firewall.local",
        &["firewall.local", "localhost"],
        now_unix,
        365 * 86_400,
    )
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    for (path, data, mode) in [
        (cert_path, cert_der.as_slice(), 0o644u32),
        (key_path, key_der.as_slice(), 0o600u32),
    ] {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "запрещена запись TLS-файла поверх симлинка {}",
                    path.display()
                ),
            ));
        }
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, path)?;
    }
    Ok((cert_der, key_der))
}

/// Создаёт `tokio_rustls::TlsAcceptor` строго с TLS 1.3 (`aws_lc_rs`) и опциональной mTLS-проверкой клиентских сертификатов.
pub fn build_api_tls_acceptor(
    cert_der: Vec<u8>,
    key_pkcs8_der: &[u8],
    client_ca_der: Option<&[u8]>,
) -> Result<TlsAcceptor, std::io::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der.to_vec()));
    let certs = vec![CertificateDer::from(cert_der)];

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| std::io::Error::other(format!("rustls TLS 1.3 versions: {e}")))?;

    let server_cfg = if let Some(ca_der) = client_ca_der.filter(|d| !d.is_empty()) {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|e| std::io::Error::other(format!("rustls client CA root: {e}")))?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .allow_unauthenticated()
            .build()
            .map_err(|e| std::io::Error::other(format!("rustls client verifier: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| std::io::Error::other(format!("rustls single cert: {e}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| std::io::Error::other(format!("rustls single cert: {e}")))?
    };

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Запускает нативный TLS 1.3 / mTLS сервер управления поверх уже связанного `TcpListener`
/// с раздельными семафорами для HTTP (`128`) и SSE (`16`).
pub async fn serve_tls_with_listener<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
    let sse_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_CONNS));
    loop {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let (tcp_stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let acc = acceptor.clone();
        let st_clone = Arc::clone(&state);
        let sse_clone = Arc::clone(&sse_sem);
        tokio::spawn(async move {
            let Ok(Ok(tls_stream)) = tokio::time::timeout(
                Duration::from_secs(HTTP_IO_TIMEOUT_SECS),
                acc.accept(tcp_stream),
            )
            .await
            else {
                return;
            };
            let tls_peer_cert_der = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            let _ = handle_connection_ext(
                tls_stream,
                peer.ip(),
                false,
                tls_peer_cert_der,
                Some(permit),
                sse_clone,
                st_clone,
            )
            .await;
        });
    }
    Ok(())
}

/// Запускает асинхронный HTTP/1.1 сервер управления поверх уже связанного `TcpListener`
/// с лимитом 128 соединений, отдельным пулом SSE (16), таймаутом 10 с и устойчивостью к `accept()`.
pub async fn serve_http_with_listener<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    listener: TcpListener,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
    let sse_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_CONNS));
    loop {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let st_clone = Arc::clone(&state);
        let sse_clone = Arc::clone(&sse_sem);
        tokio::spawn(async move {
            let _ = handle_connection_ext(
                stream,
                peer.ip(),
                false,
                None,
                Some(permit),
                sse_clone,
                st_clone,
            )
            .await;
        });
    }
    Ok(())
}

/// Запускает асинхронный HTTP/1.1 сервер управления (на loopback / VRF mgmt).
pub async fn serve_http<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    listen_addr: &str,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(listen_addr).await?;
    serve_http_with_listener(listener, state).await
}

/// Создаёт и связывает защищённый UDS-сокет (`0o660`, без симлинков) для mTLS-границы.
pub fn bind_mtls_uds(sock_path: &Path) -> Result<UnixListener, std::io::Error> {
    if let Some(parent) = sock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "запрещено связывать api-mtls.sock поверх симлинка",
            ));
        }
        let _ = fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660))?;
    }
    Ok(listener)
}

/// Обслуживает уже связанный mTLS UDS-сокет (`/run/firewall/api-mtls.sock`)
/// с проверкой `SO_PEERCRED` и криптографической валидацией клиентского X.509 v3 сертификата.
pub async fn serve_mtls_uds_with_listener<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    listener: UnixListener,
    allowed_uids: Vec<u32>,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
    let sse_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_CONNS));
    let uids = Arc::new(allowed_uids);

    loop {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let (stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let Ok(ucred) = socket_peercred(&stream) else {
            continue;
        };
        if !uids.contains(&ucred.uid.as_raw()) {
            continue;
        }
        let st_clone = Arc::clone(&state);
        let sse_clone = Arc::clone(&sse_sem);
        tokio::spawn(async move {
            let _ = handle_connection_ext(
                stream,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                true,
                None,
                Some(permit),
                sse_clone,
                st_clone,
            )
            .await;
        });
    }
    Ok(())
}

/// Запускает аутентифицированный mTLS UDS-сервер (`/run/firewall/api-mtls.sock`).
pub async fn serve_mtls_uds<
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    sock_path: &Path,
    allowed_uids: Vec<u32>,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let listener = bind_mtls_uds(sock_path)?;
    serve_mtls_uds_with_listener(listener, allowed_uids, state).await
}

async fn handle_connection_ext<
    S: AsyncRead + AsyncWrite + Unpin,
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
>(
    mut stream: S,
    peer_ip: IpAddr,
    require_mtls_cert_header: bool,
    tls_peer_cert_der: Option<Vec<u8>>,
    mut req_permit: Option<OwnedSemaphorePermit>,
    sse_sem: Arc<Semaphore>,
    state: Arc<Mutex<ApiServerState<E, H>>>,
) -> Result<(), std::io::Error> {
    let io_timeout = Duration::from_secs(HTTP_IO_TIMEOUT_SECS);
    let req = match tokio::time::timeout(io_timeout, read_http1_request(&mut stream)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(code)) => {
            let resp = HttpResponse::json(code, &serde_json::json!({"error": "malformed request"}));
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    let now = current_unix_sec();

    // На обычном TCP/TLS-слушателе заголовок `X-Client-Cert-Der-B64` строго запрещён (защита от подделки mTLS!)
    if !require_mtls_cert_header && header_ci(&req.headers, "x-client-cert-der-b64").is_some() {
        let resp = HttpResponse::json(
            400,
            &serde_json::json!({"error": "x-client-cert-der-b64 forbidden on plain TCP listener"}),
        );
        let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
        return Ok(());
    }

    // Определяем DER клиентского сертификата: либо из нативного TLS 1.3 handshake, либо с доверенной mTLS UDS-границы
    let cert_b64_to_verify: Option<String> = if let Some(der) = tls_peer_cert_der {
        Some(base64::engine::general_purpose::STANDARD.encode(der))
    } else if require_mtls_cert_header {
        header_ci(&req.headers, "x-client-cert-der-b64").map(str::to_owned)
    } else {
        None
    };

    let verified_mtls: Option<PresentedMtlsIdentity> = if let Some(b64_cert) = cert_b64_to_verify {
        let agent_sock_opt = {
            let guard = state.lock().await;
            match &guard.backend {
                ControlPlaneBackend::AgentRpc { agent_sock } => Some(agent_sock.clone()),
                ControlPlaneBackend::InProcess { .. } => None,
            }
        };
        if let Some(agent_sock) = agent_sock_opt {
            match send_agent_rpc_async(
                &agent_sock,
                &AgentRequest::VerifyClientCert {
                    cert_der_b64: b64_cert,
                    now_unix: now,
                },
            )
            .await
            {
                Ok(AgentResponse::Ok {
                    verified_cert: Some(vc),
                    ..
                }) => Some(PresentedMtlsIdentity {
                    common_name: Some(vc.common_name),
                    x5t_s256: vc.x5t_s256,
                }),
                _ => {
                    let resp = HttpResponse::json(
                        401,
                        &serde_json::json!({"error": "client cert verification failed"}),
                    );
                    let _ =
                        tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes()))
                            .await;
                    return Ok(());
                }
            }
        } else {
            let der = match base64::engine::general_purpose::STANDARD.decode(b64_cert.as_bytes()) {
                Ok(d) => d,
                Err(_) => {
                    let resp = HttpResponse::json(
                        401,
                        &serde_json::json!({"error": "invalid client cert"}),
                    );
                    let _ =
                        tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes()))
                            .await;
                    return Ok(());
                }
            };
            let guard = state.lock().await;
            if let ControlPlaneBackend::InProcess {
                client_ca: Some(ca),
                orchestrator,
                ..
            } = &guard.backend
            {
                match ca.verify_client_cert_der(&der, now) {
                    Ok(v)
                        if !orchestrator.revocation_overlay.is_cert_revoked(&v.x5t_s256)
                            && !orchestrator
                                .revocation_overlay
                                .is_subject_revoked(&v.common_name) =>
                    {
                        Some(PresentedMtlsIdentity {
                            common_name: Some(v.common_name),
                            x5t_s256: v.x5t_s256,
                        })
                    }
                    _ => {
                        let resp = HttpResponse::json(
                            401,
                            &serde_json::json!({"error": "client cert verification failed"}),
                        );
                        let _ = tokio::time::timeout(
                            io_timeout,
                            stream.write_all(&resp.to_http_bytes()),
                        )
                        .await;
                        return Ok(());
                    }
                }
            } else {
                None
            }
        }
    } else if require_mtls_cert_header {
        let require_cert = {
            let guard = state.lock().await;
            match &guard.backend {
                ControlPlaneBackend::AgentRpc { .. } => true,
                ControlPlaneBackend::InProcess { client_ca, .. } => client_ca.is_some(),
            }
        };
        if require_cert {
            let resp = HttpResponse::json(
                401,
                &serde_json::json!({"error": "mTLS client cert required"}),
            );
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        }
        None
    } else {
        None
    };

    // Потоковый эндпоинт SSE `/api/v1/events/stream` с отдельным пулом `sse_sem` (`MAX_CONCURRENT_SSE_CONNS`),
    // чтобы долгоживущие потоки SSE не могли исчерпать пул обычных HTTP-запросов!
    if req.method.eq_ignore_ascii_case("GET") && req.path == "/api/v1/events/stream" {
        let Ok(_sse_permit) = sse_sem.try_acquire_owned() else {
            let resp = HttpResponse::json(
                429,
                &serde_json::json!({"error": "too many concurrent SSE streams"}),
            );
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        };
        // Освобождаем слот обычного HTTP-запроса ДО перехода в долгоживущий цикл SSE!
        drop(req_permit.take());
        let sfs = header_ci(&req.headers, "sec-fetch-site");
        if !validate_read_sec_fetch(sfs) {
            let resp =
                HttpResponse::json(403, &serde_json::json!({"error": "cross-site SSE denied"}));
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        }
        let Some(sid) = extract_session_cookie(&req.headers) else {
            let resp = HttpResponse::json(401, &serde_json::json!({"error": "session required"}));
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        };

        let (agent_sock_opt, sess_opt) = {
            let mut guard = state.lock().await;
            let sock = match &guard.backend {
                ControlPlaneBackend::AgentRpc { agent_sock } => Some(agent_sock.clone()),
                ControlPlaneBackend::InProcess { .. } => None,
            };
            let s = guard.auth.get_and_touch_session(
                &sid,
                verified_mtls.as_ref().map(|m| m.x5t_s256.as_str()),
                now,
            );
            (sock, s)
        };
        let Some(sess) = sess_opt else {
            let resp = HttpResponse::json(401, &serde_json::json!({"error": "invalid session"}));
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        };

        // Проверка RBAC + RevocationOverlayV1 + allowed_source_cidrs ДО открытия SSE потока!
        let (active_cfg, overlay) = if let Some(agent_sock) = agent_sock_opt {
            match fetch_snapshot_async(&agent_sock).await {
                Ok(snap) => (snap.active_config, snap.revocation_overlay),
                Err(e) => {
                    let resp = HttpResponse::json(503, &serde_json::json!({"error": e}));
                    let _ =
                        tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes()))
                            .await;
                    return Ok(());
                }
            }
        } else {
            let guard = state.lock().await;
            match &guard.backend {
                ControlPlaneBackend::InProcess { orchestrator, .. } => (
                    orchestrator.active_config.clone(),
                    orchestrator.revocation_overlay.clone(),
                ),
                ControlPlaneBackend::AgentRpc { .. } => (None, RevocationOverlayV1::default()),
            }
        };

        let user_cfg = active_cfg.as_ref().and_then(|c| {
            c.cluster_shared
                .management_auth
                .users
                .iter()
                .find(|u| u.id == sess.username)
        });
        if let Err(reason) = check_rbac_and_access(
            &sess.username,
            sess.role,
            Permission::ReadStatus,
            sess.channel,
            peer_ip,
            user_cfg,
            &overlay,
        ) {
            let resp = HttpResponse::json(403, &serde_json::json!({"error": reason}));
            let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
            return Ok(());
        }

        let (mut revoke_rx, mut event_rx) = {
            let mut guard = state.lock().await;
            let rx_rev = guard
                .stream_registry
                .register(&sess.username, &sess.session_id);
            let rx_ev = guard.sse_tx.subscribe();
            (rx_rev, rx_ev)
        };

        let sse_head = format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream; charset=utf-8\r\n\
             Cache-Control: no-store\r\n\
             Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
             Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\
             Cross-Origin-Opener-Policy: same-origin\r\n\
             Cross-Origin-Embedder-Policy: require-corp\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n\
             Referrer-Policy: no-referrer\r\n\
             Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\r\n\
             X-Frame-Options: DENY\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Connection: keep-alive\r\n\r\n\
             data: {{\"event\":\"connected\"}}\n\n"
        );
        let write_timeout = Duration::from_secs(SSE_WRITE_TIMEOUT_SECS);
        if tokio::time::timeout(write_timeout, async {
            stream.write_all(sse_head.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .is_err()
        {
            return Ok(());
        }

        let abs_ttl_remaining = sess.abs_expires_at_unix.saturating_sub(now);
        let session_deadline = tokio::time::sleep(Duration::from_secs(abs_ttl_remaining));
        tokio::pin!(session_deadline);
        let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = &mut revoke_rx => {
                    // Мгновенно обрываем SSE поток при отзыве пользователя или logout!
                    break;
                }
                _ = &mut session_deadline => {
                    // Жёсткий обрыв SSE при достижении абсолютного TTL сессии (`abs_expires_at_unix`)
                    break;
                }
                msg = event_rx.recv() => {
                    match msg {
                        Ok(payload) => {
                            let frame = format!("data: {payload}\n\n");
                            let write_res = tokio::time::timeout(write_timeout, async {
                                stream.write_all(frame.as_bytes()).await?;
                                stream.flush().await
                            })
                            .await;
                            if !matches!(write_res, Ok(Ok(()))) {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = heartbeat.tick() => {
                    let write_res = tokio::time::timeout(write_timeout, async {
                        stream.write_all(b": keepalive\n\n").await?;
                        stream.flush().await
                    })
                    .await;
                    if !matches!(write_res, Ok(Ok(()))) {
                        break;
                    }
                }
            }
        }
        return Ok(());
    }

    let (resp, dual_bind_port) = handle_http_request_async(
        Arc::clone(&state),
        &req,
        peer_ip,
        verified_mtls.as_ref(),
        now,
    )
    .await;

    if let Some(sec_port) = dual_bind_port {
        let mut guard = state.lock().await;
        let bind_ip = guard.dual_bind.primary_bind_ip();
        guard
            .dual_bind
            .ensure_secondary(bind_ip, sec_port, Arc::clone(&state));
    }

    let _ = tokio::time::timeout(io_timeout, stream.write_all(&resp.to_http_bytes())).await;
    Ok(())
}

/// Безопасный многократный потоковый парсер HTTP/1.1 (`<= 16 КиБ` заголовки, `<= 4 МиБ` тело,
/// защита от Request Smuggling TE.CL/CL.CL, нормализация имён заголовков и склейка множественных `Cookie`).
pub async fn read_http1_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<HttpRequest>, u16> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(413);
        }
        let n = reader.read(&mut chunk).await.map_err(|_| 400u16)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(400);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(413);
    }

    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| 400u16)?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(400u16)?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_owned();
    let raw_target = parts.next().ok_or(400u16)?;
    let _version = parts.next().ok_or(400u16)?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = line.split_once(':').ok_or(400u16)?;
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().to_owned();
        if key == "transfer-encoding" {
            // Защита от HTTP Request Smuggling (TE.CL)
            return Err(400);
        }
        if key == "content-length" {
            let cl: usize = val.parse().map_err(|_| 400u16)?;
            if cl > MAX_HTTP_BODY_BYTES {
                return Err(413);
            }
            if let Some(prev) = content_length
                && prev != cl
            {
                // Защита от CL.CL Smuggling
                return Err(400);
            }
            content_length = Some(cl);
            headers.insert(key, val);
        } else if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    let expected_len = content_length.unwrap_or(0);
    let mut body = Vec::with_capacity(expected_len);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        let take_now = already.len().min(expected_len);
        body.extend_from_slice(&already[..take_now]);
    }

    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = reader
            .read(&mut chunk[..to_read])
            .await
            .map_err(|_| 400u16)?;
        if n == 0 {
            return Err(400);
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

/// Синхронный вспомогательный разбор готового буфера HTTP/1.1 (для unit-тестов).
#[must_use]
pub fn parse_http1_request(raw: &[u8]) -> Option<HttpRequest> {
    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_str = std::str::from_utf8(&raw[..split_pos]).ok()?;
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.split('?').next()?.to_owned();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "cookie" {
                headers
                    .entry(key)
                    .and_modify(|existing| {
                        existing.push_str("; ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            } else {
                headers.insert(key, val);
            }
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
