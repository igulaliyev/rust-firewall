//! HTTP/1.1 REST Control Plane, потоковый разбор запросов, аутентифицированный mTLS UDS,
//! SSE `/api/v1/events/stream` с мгновенным обрывом при отзыве, `DualBindListenerManager` и SPA (`ui/gateway-ui/dist`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use base64::Engine as _;
use firewall_agent::{
    AgentError, AgentRequest, AgentResponse, AgentRuntimeStatusDto, AgentSnapshot,
    AsyncFourEyesProposal, BootSlotsStatusDto, CommitOutcome, DataplaneExecutor,
    DrBackupVerifyReportDto, DraftError, DraftSummary, IssuedClientCertDto, NamedDraft,
    NftraceStatusDto, PolicyOrchestrator, RevisionRingSummaryDto, SecretMetadataDto,
    SemanticDiffReport, SimPacketSpec, WgGeneratedMaterialDto, build_agent_slot_manager,
    build_boot_slots_status, build_dr_backup_verify_report, build_revision_ring_summary,
    current_unix_sec, delete_secret_in_dir, enrich_vpn_runtime_status_in_dir,
    generate_wg_key_material_helper, install_signed_uki_with_policy, list_secrets_in_dir,
    put_secret_in_dir, send_agent_rpc_async,
};
use firewall_config::{
    AdminRole, DrNicRemapSpec, FirewallConfig, InterfaceKind, P2EnforcementMode,
    RevocationOverlayV1, RevokedCidrEntry, WebAuthProfile, parse_strict_json,
};
use firewall_crypto::{
    CryptoError, CryptoPan, HardwareSecurityModule, HybridKeyPair, HybridPublicKey,
    ManagementClientCa, NV_INDEX_BACKUP_GENERATION, NV_INDEX_REVISION_EPOCH,
    RESTORE_SCHEMA_VERSION_V1, RestoreBundleHeader, RestoreBundlePayload, SealedBlob,
    generate_self_signed_tls_server_cert, seal_dr_backup,
};
use firewall_diag::{
    DiagnosticEventMeta, FilterAst, FullPayloadCaptureGrant, HeadersOnlyPcapRing, SsrfPolicy,
    TracerouteReportDto, build_sanitized_support_bundle, check_bridge_netfilter_disabled,
    icmp_ping_unprivileged_async, resolve_and_pin_target_async, run_sysctl_self_check,
    tcping_pinned, traceroute_mtr_pinned_ip, validate_probe_ip,
};
use firewall_dns_proxy::{
    DNS_FLAG_AA, DNS_FLAG_AD, DNS_FLAG_CD, DNS_FLAG_RA, DNS_FLAG_RD, DNS_FLAG_TC, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_DNSKEY, DNS_TYPE_DS, DNS_TYPE_HTTPS, DNS_TYPE_MX,
    DNS_TYPE_NS, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_RRSIG, DNS_TYPE_SOA, DNS_TYPE_SRV,
    DNS_TYPE_SVCB, ParsedDnsRr, SafeRustRecursor, build_iterative_edns0_query,
    decode_uncompressed_dns_name, extract_ede_option, parse_dnskey_rdata, parse_ds_rdata,
    parse_full_dns_packet, parse_rrsig_rdata, parse_soa_rdata, query_tcp_dns,
};
use firewall_ha::{ForcePromoteRequest, HaNodeState, HaStateMachine};
use firewall_l7_guard::tls_quic_ja4::{
    decrypt_and_parse_quic_initial, parse_tls_record_client_hello,
};
use firewall_netlink::{
    ConntrackEntrySummary, ConntrackFilterSpec, KernelRouteEntryDto, KernelRpdbRuleDto,
    NeighborEntryDto, NftCompileEnv, NftraceFilter, RtNetlinkClient, RuleHitCounterDto,
    collect_live_dynamic_iface_ips,
    uapi::{IFA_F_PERMANENT, RT_SCOPE_UNIVERSE},
};
use firewall_privileged::{
    DiagTelemetryDto, Stage7PrivilegedData, VpnRuntimeStatusDto, plan_boot_lockdown,
    plan_policy_sysctls, read_total_ram_mb,
};
use firewall_services::BirdLookingGlassQuery;
use firewall_telemetry::{
    AuditRing, InterfacePrometheusMetric, InterfaceRateTracker, SecurityEvent,
    TelemetryMetricsSnapshot, collect_sysfs_interface_counters, collect_system_health,
    read_proc_conntrack_counts, read_proc_uptime_secs,
};
use firewall_update::{BootHealthAction, BootSlotState, SlotManager};
use ipnet::IpNet;
use packet_core::{
    FlowDirection, NetworkLayer, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
    SimulatedConnState, SimulatedPacket, TcpFlags, TransportLayer, parse_frame,
};
use policy_core::{EvaluationTrace, RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::{
    CompileContext, CtRuleLabel, PolicyIr, compile_policy, compute_semantic_diff,
    normalize_pci_match,
};
use rustix::net::sockopt::socket_peercred;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket, UnixListener};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, oneshot};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::auth::{
    ActiveSession, AuthManager, Permission, WebAuthnAssertionInput, WebAuthnPolicy,
    check_rbac_and_access,
};
use crate::csrf_and_ratelimit::{
    SubnetRateLimiter, validate_double_csrf_with_origins,
    validate_preauth_same_origin_with_origins, validate_read_sec_fetch,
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

/// Ошибка уровня бэкенда управления (`ControlPlaneBackend`) с однозначным HTTP-кодом ответа.
#[derive(Clone, Debug)]
pub enum BackendError {
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    PreconditionFailed(String),
    Unavailable(String),
    Internal(String),
}

impl BackendError {
    fn into_http_response(self) -> HttpResponse {
        match self {
            Self::BadRequest(msg) => HttpResponse::json(400, &serde_json::json!({"error": msg})),
            Self::Unauthorized(msg) => HttpResponse::json(401, &serde_json::json!({"error": msg})),
            Self::Forbidden(msg) => HttpResponse::json(403, &serde_json::json!({"error": msg})),
            Self::NotFound(msg) => HttpResponse::json(404, &serde_json::json!({"error": msg})),
            Self::Conflict(msg) => HttpResponse::json(409, &serde_json::json!({"error": msg})),
            Self::PreconditionFailed(msg) => {
                HttpResponse::json(412, &serde_json::json!({"error": msg}))
            }
            Self::Unavailable(msg) => HttpResponse::json(503, &serde_json::json!({"error": msg})),
            Self::Internal(msg) => HttpResponse::json(500, &serde_json::json!({"error": msg})),
        }
    }

    fn from_agent_draft_message(message: String) -> Self {
        if message.contains("409 Conflict") || message.contains("Base Revision Advanced") {
            Self::Conflict(message)
        } else if message.contains("412 Precondition Failed") || message.contains("ETag") {
            Self::PreconditionFailed(message)
        } else if message.contains("403 Forbidden") || message.contains("sub_2 == sub_1") {
            Self::Forbidden(message)
        } else {
            Self::BadRequest(message)
        }
    }
}

/// Результат экспорта зашифрованного DR-бэкапа (`age-PQ`) с разделёнными `security_epoch` и `backup_generation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DrBackupExportDto {
    pub ciphertext_b64: String,
    pub security_epoch: u64,
    pub backup_generation: u64,
}

/// Результат аварийного `HA force-promote`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HaForcePromoteDto {
    pub state: String,
    pub detail: String,
}

/// Снимок активного и ожидающего состояния политики для роутера `firewall-api`.
#[derive(Clone, Debug)]
pub struct PolicyView {
    pub active_rev_id: Option<u64>,
    pub pending_commit_id: Option<String>,
    pub pending_expires_at_unix: Option<u64>,
    pub pending_web_port: Option<u16>,
    pub pending_dual_bind: bool,
    pub active_config: Option<FirewallConfig>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels_len: usize,
    pub slot_state: Option<BootSlotState>,
}

impl PolicyView {
    fn from_snapshot(snap: AgentSnapshot) -> Self {
        Self {
            active_rev_id: snap.active_rev_id,
            pending_commit_id: snap.pending_commit_id,
            pending_expires_at_unix: snap.pending_expires_at_unix,
            pending_web_port: snap.pending_web_port,
            pending_dual_bind: snap.pending_dual_bind,
            active_config: snap.active_config,
            revocation_overlay: snap.revocation_overlay,
            revoked_ct_labels_len: snap.revoked_ct_labels.len(),
            slot_state: snap.slot_state,
        }
    }

    fn from_orchestrator(orch: &PolicyOrchestrator) -> Self {
        let active_port = orch
            .active_config
            .as_ref()
            .map(|c| c.cluster_shared.management_auth.web_portal.port)
            .filter(|&p| p != 0);
        let pending_web_port = orch
            .pending
            .as_ref()
            .map(|p| {
                p.candidate_config
                    .cluster_shared
                    .management_auth
                    .web_portal
                    .port
            })
            .filter(|&p| p != 0 && Some(p) != active_port);
        let pending_dual_bind = orch.pending.as_ref().is_none_or(|p| {
            p.candidate_config
                .cluster_shared
                .management_auth
                .dual_port_during_commit_confirm
        });
        Self {
            active_rev_id: orch.active_rev_id,
            pending_commit_id: orch
                .pending
                .as_ref()
                .map(|p| p.barrier.pending_commit_id.clone()),
            pending_expires_at_unix: orch.pending.as_ref().map(|p| p.barrier.expires_at_unix_sec),
            pending_web_port,
            pending_dual_bind,
            active_config: orch.active_config.clone(),
            revocation_overlay: orch.revocation_overlay.clone(),
            revoked_ct_labels_len: orch.revoked_ct_labels.len(),
            slot_state: orch.load_slot_state_if_present(),
        }
    }
}

/// Единый асинхронный трейт бэкенда оркестрации для `firewall-api`:
/// - `AgentRpcBackend`: боевой режим (`firewall-api` изолирован от TPM, Keystore и `privileged.sock`,
///   все операции идут по `agent.sock` к единому владельцу `firewall-agent`);
/// - `InProcessBackend<E, H>`: локальный режим для интеграционных и unit-тестов.
///
/// Использование трейта устраняет дублирование HTTP-роутера между `InProcess` и `AgentRpc`
/// и гарантирует отсутствие удержания внешнего `Mutex<ApiServerState>` через `.await`.
pub trait ControlPlaneBackend: Clone + Send + Sync + 'static {
    fn supports_client_ca(&self) -> bool;

    fn check_and_expire_pending(&self) -> impl Future<Output = bool> + Send;

    fn has_pending_commit(&self) -> impl Future<Output = bool> + Send;

    fn fetch_policy_view(&self) -> impl Future<Output = Result<PolicyView, BackendError>> + Send;

    fn verify_client_cert(
        &self,
        cert_der_b64: String,
        now_unix: u64,
    ) -> impl Future<Output = Result<Option<PresentedMtlsIdentity>, BackendError>> + Send;

    fn issue_management_client_cert(
        &self,
        common_name: String,
        ttl_days: u32,
        now_unix: u64,
    ) -> impl Future<Output = Result<IssuedClientCertDto, BackendError>> + Send;

    fn get_client_ca_cert_der(
        &self,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, BackendError>> + Send;

    fn list_drafts(
        &self,
    ) -> impl Future<Output = Result<(Vec<DraftSummary>, Vec<AsyncFourEyesProposal>), BackendError>> + Send;

    fn get_draft(
        &self,
        draft_id: String,
    ) -> impl Future<Output = Result<NamedDraft, BackendError>> + Send;

    fn delete_draft(
        &self,
        draft_id: String,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn list_revisions(
        &self,
    ) -> impl Future<Output = Result<RevisionRingSummaryDto, BackendError>> + Send;

    fn get_revision_config(
        &self,
        rev_id: u64,
    ) -> impl Future<Output = Result<FirewallConfig, BackendError>> + Send;

    fn mark_golden_revision(
        &self,
        rev_id: u64,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn upsert_draft(
        &self,
        draft_id: String,
        name: String,
        author: String,
        base_rev_id: u64,
        if_match_etag: Option<String>,
        config: Box<FirewallConfig>,
        active_rev_id: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<DraftSummary, BackendError>> + Send;

    fn diff_draft(
        &self,
        draft_id: String,
        active_rev_id: u64,
    ) -> impl Future<Output = Result<SemanticDiffReport, BackendError>> + Send;

    fn propose_draft(
        &self,
        draft_id: String,
        proposer: String,
        confirm_ttl_secs: u64,
        active_rev_id: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<AsyncFourEyesProposal, BackendError>> + Send;

    fn approve_draft(
        &self,
        proposal_id: String,
        approver: String,
        action_hash_hex: String,
        admin_source_ip: Option<IpAddr>,
        active_rev_id: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<(CommitOutcome, Option<FirewallConfig>), BackendError>> + Send;

    fn reject_draft(
        &self,
        proposal_id: String,
        actor: String,
        reason: String,
    ) -> impl Future<Output = Result<AsyncFourEyesProposal, BackendError>> + Send;

    fn simulate_packet(
        &self,
        spec: SimPacketSpec,
        now_unix: u64,
    ) -> impl Future<Output = Result<EvaluationTrace, BackendError>> + Send;

    fn stage_commit_confirm(
        &self,
        config: Box<FirewallConfig>,
        expected_base_rev_id: Option<u64>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> impl Future<Output = Result<CommitOutcome, BackendError>> + Send;

    fn confirm_pending(
        &self,
        mark_as_golden: bool,
    ) -> impl Future<Output = Result<u64, BackendError>> + Send;

    fn rollback_pending(&self) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn emergency_revoke(
        &self,
        cidr: Option<RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn unrevoke_overlay(
        &self,
        cidr: Option<IpNet>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> impl Future<Output = Result<bool, BackendError>> + Send;

    fn export_dr_backup(
        &self,
        recipients: Vec<String>,
        now_unix: u64,
    ) -> impl Future<Output = Result<DrBackupExportDto, BackendError>> + Send;

    fn ha_force_promote(
        &self,
        actor: String,
        role: AdminRole,
        incident_reason: String,
    ) -> impl Future<Output = Result<HaForcePromoteDto, BackendError>> + Send;

    fn enable_pwru_trace(
        &self,
        ttl_secs: u64,
        reason_filter: u32,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn disable_pwru_trace(&self) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn drain_diag_telemetry(
        &self,
    ) -> impl Future<Output = Result<DiagTelemetryDto, BackendError>> + Send;

    fn drain_pcap_frames(
        &self,
    ) -> impl Future<Output = Result<DiagTelemetryDto, BackendError>> + Send;

    fn set_pcap_full_payload(
        &self,
        enabled: bool,
        ttl_secs: u64,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn ingest_ssf_poll(
        &self,
        body_json: String,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
    ) -> impl Future<Output = Result<Vec<String>, BackendError>> + Send;

    fn get_runtime_status(
        &self,
    ) -> impl Future<Output = Result<AgentRuntimeStatusDto, BackendError>> + Send;

    fn query_conntrack(
        &self,
        filter: ConntrackFilterSpec,
        limit: usize,
    ) -> impl Future<Output = Result<(usize, Vec<ConntrackEntrySummary>), BackendError>> + Send;

    fn kill_conntrack(
        &self,
        filter: ConntrackFilterSpec,
    ) -> impl Future<Output = Result<usize, BackendError>> + Send;

    fn get_boot_slots(
        &self,
    ) -> impl Future<Output = Result<BootSlotsStatusDto, BackendError>> + Send;

    fn install_signed_uki(
        &self,
        version: String,
        uki_b64: String,
        manifest_json: Option<String>,
    ) -> impl Future<Output = Result<(BootSlotsStatusDto, String), BackendError>> + Send;

    fn stage_boot_slot(
        &self,
        version: String,
    ) -> impl Future<Output = Result<(BootSlotsStatusDto, String), BackendError>> + Send;

    fn confirm_boot_slot(
        &self,
    ) -> impl Future<Output = Result<(BootSlotsStatusDto, String), BackendError>> + Send;

    fn rollback_boot_slot(
        &self,
    ) -> impl Future<Output = Result<(BootSlotsStatusDto, String), BackendError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn verify_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
    ) -> impl Future<Output = Result<DrBackupVerifyReportDto, BackendError>> + Send;

    #[allow(clippy::too_many_arguments)]
    fn restore_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> impl Future<Output = Result<(CommitOutcome, DrBackupVerifyReportDto), BackendError>> + Send;

    fn enable_nftrace(
        &self,
        ttl_secs: u64,
        filter: NftraceFilter,
    ) -> impl Future<Output = Result<String, BackendError>> + Send;

    fn disable_nftrace(&self) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn drain_nftrace_events(
        &self,
    ) -> impl Future<Output = Result<NftraceStatusDto, BackendError>> + Send;

    fn web_emergency_crypto_shred(
        &self,
        actor: String,
        incident_reason: String,
    ) -> impl Future<Output = Result<String, BackendError>> + Send;

    fn get_vpn_runtime_status(
        &self,
    ) -> impl Future<Output = Result<VpnRuntimeStatusDto, BackendError>> + Send;

    fn list_secrets(
        &self,
    ) -> impl Future<Output = Result<Vec<SecretMetadataDto>, BackendError>> + Send;

    fn put_secret(
        &self,
        name: String,
        value: Zeroizing<String>,
    ) -> impl Future<Output = Result<SecretMetadataDto, BackendError>> + Send;

    fn delete_secret(
        &self,
        name: String,
    ) -> impl Future<Output = Result<bool, BackendError>> + Send;

    fn generate_wg_key_material(
        &self,
        store_secret_name: Option<String>,
        generate_client_keypair: bool,
        generate_psk: bool,
        tunnel_interface: Option<String>,
    ) -> impl Future<Output = Result<WgGeneratedMaterialDto, BackendError>> + Send;

    fn get_rule_counters(
        &self,
    ) -> impl Future<Output = Result<Vec<RuleHitCounterDto>, BackendError>> + Send;

    fn get_neighbors(
        &self,
    ) -> impl Future<Output = Result<Vec<NeighborEntryDto>, BackendError>> + Send;

    fn delete_dhcp_lease(
        &self,
        ip: IpAddr,
    ) -> impl Future<Output = Result<(), BackendError>> + Send;

    fn get_kernel_routing(
        &self,
        table_filter: Option<u32>,
    ) -> impl Future<
        Output = Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), BackendError>,
    > + Send;

    fn run_traceroute(
        &self,
        target_ip: IpAddr,
        target_label: String,
        max_hops: u8,
        probes_per_hop: u8,
        timeout_ms: u64,
    ) -> impl Future<Output = Result<TracerouteReportDto, BackendError>> + Send;

    fn query_bird_looking_glass(
        &self,
        query: BirdLookingGlassQuery,
    ) -> impl Future<Output = Result<Stage7PrivilegedData, BackendError>> + Send;
}

/// Боевой бэкенд `firewall-api`, проксирующий все запросы к `firewall-agent` по асинхронному UDS.
#[derive(Clone, Debug)]
pub struct AgentRpcBackend {
    pub agent_sock: PathBuf,
}

impl AgentRpcBackend {
    #[must_use]
    pub fn new(agent_sock: impl Into<PathBuf>) -> Self {
        Self {
            agent_sock: agent_sock.into(),
        }
    }
}

impl ControlPlaneBackend for AgentRpcBackend {
    fn supports_client_ca(&self) -> bool {
        true
    }

    async fn check_and_expire_pending(&self) -> bool {
        false
    }

    async fn has_pending_commit(&self) -> bool {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetStatus).await {
            Ok(AgentResponse::Ok {
                pending_commit_id, ..
            }) => pending_commit_id.is_some(),
            // При временной транспортной ошибке не убиваем вторичный Dual-Bind слушатель преждевременно.
            _ => true,
        }
    }

    async fn fetch_policy_view(&self) -> Result<PolicyView, BackendError> {
        let snap = fetch_snapshot_async(&self.agent_sock)
            .await
            .map_err(BackendError::Unavailable)?;
        Ok(PolicyView::from_snapshot(snap))
    }

    async fn verify_client_cert(
        &self,
        cert_der_b64: String,
        now_unix: u64,
    ) -> Result<Option<PresentedMtlsIdentity>, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::VerifyClientCert {
                cert_der_b64,
                now_unix,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                verified_cert: Some(vc),
                ..
            }) => Ok(Some(PresentedMtlsIdentity {
                common_name: Some(vc.common_name),
                x5t_s256: vc.x5t_s256,
            })),
            _ => Err(BackendError::Unauthorized(
                "client cert verification failed".to_owned(),
            )),
        }
    }

    async fn issue_management_client_cert(
        &self,
        common_name: String,
        ttl_days: u32,
        _now_unix: u64,
    ) -> Result<IssuedClientCertDto, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::IssueManagementClientCert {
                common_name,
                ttl_days,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                issued_cert: Some(c),
                ..
            }) => Ok(*c),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing issued_cert in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_client_ca_cert_der(&self) -> Result<Option<Vec<u8>>, BackendError> {
        let snap = fetch_snapshot_async(&self.agent_sock)
            .await
            .map_err(BackendError::Unavailable)?;
        Ok((!snap.client_ca_cert_der.is_empty()).then_some(snap.client_ca_cert_der))
    }

    async fn list_drafts(
        &self,
    ) -> Result<(Vec<DraftSummary>, Vec<AsyncFourEyesProposal>), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::ListDrafts).await {
            Ok(AgentResponse::Ok {
                drafts, proposals, ..
            }) => Ok((drafts.unwrap_or_default(), proposals.unwrap_or_default())),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_draft(&self, draft_id: String) -> Result<NamedDraft, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetDraft { draft_id }).await {
            Ok(AgentResponse::Ok { draft: Some(d), .. }) => Ok(*d),
            Ok(AgentResponse::Error { message }) if message.contains("не найден") => {
                Err(BackendError::NotFound(message))
            }
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::NotFound("черновик не найден".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn delete_draft(&self, draft_id: String) -> Result<(), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DeleteDraft { draft_id }).await
        {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) if message.contains("не найден") => {
                Err(BackendError::NotFound(message))
            }
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn list_revisions(&self) -> Result<RevisionRingSummaryDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::ListRevisions).await {
            Ok(AgentResponse::Ok {
                revisions: Some(r), ..
            }) => Ok(*r),
            Ok(AgentResponse::Ok { .. }) => Ok(RevisionRingSummaryDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_revision_config(&self, rev_id: u64) -> Result<FirewallConfig, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::GetRevisionConfig { rev_id },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                revision_config: Some(cfg),
                ..
            }) => Ok(*cfg),
            Ok(AgentResponse::Error { message }) => Err(BackendError::NotFound(message)),
            Ok(_) => Err(BackendError::NotFound(format!(
                "ревизия #{rev_id} не найдена"
            ))),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn mark_golden_revision(&self, rev_id: u64) -> Result<(), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::MarkGoldenRevision { rev_id },
        )
        .await
        {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::NotFound(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn upsert_draft(
        &self,
        draft_id: String,
        name: String,
        author: String,
        base_rev_id: u64,
        if_match_etag: Option<String>,
        config: Box<FirewallConfig>,
        _active_rev_id: u64,
        _now_unix: u64,
    ) -> Result<DraftSummary, BackendError> {
        let rpc = AgentRequest::UpsertDraft {
            draft_id,
            name,
            author,
            base_rev_id,
            if_match_etag,
            config,
        };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok {
                drafts: Some(mut list),
                ..
            }) if !list.is_empty() => Ok(list.remove(0)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal("missing draft".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn diff_draft(
        &self,
        draft_id: String,
        _active_rev_id: u64,
    ) -> Result<SemanticDiffReport, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DiffDraft { draft_id }).await {
            Ok(AgentResponse::Ok {
                diff_report: Some(rep),
                ..
            }) => Ok(*rep),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal("missing diff".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn propose_draft(
        &self,
        draft_id: String,
        proposer: String,
        confirm_ttl_secs: u64,
        _active_rev_id: u64,
        _now_unix: u64,
    ) -> Result<AsyncFourEyesProposal, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::ProposeDraft {
                draft_id,
                proposer,
                confirm_ttl_secs,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                proposal: Some(prop),
                ..
            }) => Ok(*prop),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal("missing proposal".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn approve_draft(
        &self,
        proposal_id: String,
        approver: String,
        action_hash_hex: String,
        admin_source_ip: Option<IpAddr>,
        _active_rev_id: u64,
        _now_unix: u64,
    ) -> Result<(CommitOutcome, Option<FirewallConfig>), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::ApproveDraft {
                proposal_id,
                approver,
                action_hash_hex,
                admin_source_ip,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                commit_outcome: Some(outcome),
                ..
            }) => Ok((*outcome, None)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal("missing outcome".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn reject_draft(
        &self,
        proposal_id: String,
        actor: String,
        reason: String,
    ) -> Result<AsyncFourEyesProposal, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::RejectDraft {
                proposal_id,
                actor,
                reason,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                proposal: Some(prop),
                ..
            }) => Ok(*prop),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal("missing proposal".to_owned())),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn simulate_packet(
        &self,
        spec: SimPacketSpec,
        _now_unix: u64,
    ) -> Result<EvaluationTrace, BackendError> {
        let rpc = AgentRequest::SimulatePacket { packet: spec };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok {
                trace: Some(tr), ..
            }) => Ok(*tr),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing trace in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn stage_commit_confirm(
        &self,
        config: Box<FirewallConfig>,
        expected_base_rev_id: Option<u64>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> Result<CommitOutcome, BackendError> {
        let rpc = AgentRequest::StageCommitConfirm {
            config,
            expected_base_rev_id,
            admin_source_ip,
            confirm_ttl_secs,
            four_eyes_verified: true,
        };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok {
                commit_outcome: Some(outcome),
                ..
            }) => Ok(*outcome),
            Ok(AgentResponse::Error { message }) => {
                if message.contains("конфликт базовой ревизии") {
                    Err(BackendError::Conflict(message))
                } else {
                    Err(BackendError::BadRequest(message))
                }
            }
            Ok(_) => Err(BackendError::Internal(
                "missing commit_outcome in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn confirm_pending(&self, mark_as_golden: bool) -> Result<u64, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::ConfirmPending { mark_as_golden },
        )
        .await
        {
            Ok(AgentResponse::Ok { active_rev_id, .. }) => Ok(active_rev_id.unwrap_or(0)),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn rollback_pending(&self) -> Result<(), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::RollbackPending).await {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn emergency_revoke(
        &self,
        cidr: Option<RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> Result<(), BackendError> {
        let rpc = AgentRequest::EmergencyRevoke {
            cidr,
            label,
            subject,
            cert_x5t_s256,
            key_id,
        };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn unrevoke_overlay(
        &self,
        cidr: Option<IpNet>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> Result<bool, BackendError> {
        let rpc = AgentRequest::UnrevokeOverlayEntry {
            cidr,
            label,
            subject,
            cert_x5t_s256,
            key_id,
        };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok { detail, .. }) => Ok(detail != "revocation entry not found"),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn export_dr_backup(
        &self,
        recipients: Vec<String>,
        _now_unix: u64,
    ) -> Result<DrBackupExportDto, BackendError> {
        let rpc = AgentRequest::ExportDrBackup {
            sanitized: false,
            recipients,
        };
        match send_agent_rpc_async(&self.agent_sock, &rpc).await {
            Ok(AgentResponse::Ok {
                backup_b64: Some(ciphertext_b64),
                backup_generation,
                backup_security_epoch,
                revocation_epoch,
                ..
            }) => Ok(DrBackupExportDto {
                ciphertext_b64,
                security_epoch: backup_security_epoch.unwrap_or(revocation_epoch),
                backup_generation: backup_generation.unwrap_or(1),
            }),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing backup payload in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn ha_force_promote(
        &self,
        _actor: String,
        _role: AdminRole,
        incident_reason: String,
    ) -> Result<HaForcePromoteDto, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::HaForcePromote { incident_reason },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                detail, ha_state, ..
            }) => Ok(HaForcePromoteDto {
                state: ha_state.unwrap_or_else(|| "active".to_owned()),
                detail,
            }),
            Ok(AgentResponse::Error { message }) => {
                if message.contains("403") {
                    Err(BackendError::Forbidden(message))
                } else {
                    Err(BackendError::BadRequest(message))
                }
            }
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn enable_pwru_trace(
        &self,
        ttl_secs: u64,
        reason_filter: u32,
    ) -> Result<(), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::EnablePwruTrace {
                ttl_secs,
                reason_filter,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn disable_pwru_trace(&self) -> Result<(), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DisablePwruTrace).await {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn drain_diag_telemetry(&self) -> Result<DiagTelemetryDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DrainDiagTelemetry).await {
            Ok(AgentResponse::Ok {
                diag_telemetry: Some(dto),
                ..
            }) => Ok(*dto),
            Ok(AgentResponse::Ok { .. }) => Ok(DiagTelemetryDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn drain_pcap_frames(&self) -> Result<DiagTelemetryDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DrainPcapFrames).await {
            Ok(AgentResponse::Ok {
                diag_telemetry: Some(dto),
                ..
            }) => Ok(*dto),
            Ok(AgentResponse::Ok { .. }) => Ok(DiagTelemetryDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn set_pcap_full_payload(
        &self,
        enabled: bool,
        ttl_secs: u64,
    ) -> Result<(), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::SetPcapFullPayload { enabled, ttl_secs },
        )
        .await
        {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn ingest_ssf_poll(
        &self,
        body_json: String,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
    ) -> Result<Vec<String>, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::IngestSsfPoll {
                body_json,
                ed25519_pubkey_b64: None,
                expected_issuer,
                expected_audience,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                revoked_subjects, ..
            }) => Ok(revoked_subjects.unwrap_or_default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_runtime_status(&self) -> Result<AgentRuntimeStatusDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetRuntimeStatus).await {
            Ok(AgentResponse::Ok {
                runtime_status: Some(dto),
                ..
            }) => Ok(*dto),
            Ok(AgentResponse::Ok { .. }) => Ok(AgentRuntimeStatusDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn query_conntrack(
        &self,
        filter: ConntrackFilterSpec,
        limit: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::QueryConntrack { filter, limit },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                conntrack_entries,
                conntrack_total,
                ..
            }) => {
                let entries = conntrack_entries.unwrap_or_default();
                let total = conntrack_total.unwrap_or(entries.len());
                Ok((total, entries))
            }
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn kill_conntrack(&self, filter: ConntrackFilterSpec) -> Result<usize, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::KillConntrack { filter }).await
        {
            Ok(AgentResponse::Ok {
                conntrack_killed, ..
            }) => Ok(conntrack_killed.unwrap_or(0)),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_boot_slots(&self) -> Result<BootSlotsStatusDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetBootSlots).await {
            Ok(AgentResponse::Ok {
                boot_slots: Some(dto),
                ..
            }) => Ok(*dto),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing boot_slots in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn install_signed_uki(
        &self,
        version: String,
        uki_b64: String,
        manifest_json: Option<String>,
    ) -> Result<(BootSlotsStatusDto, String), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::InstallSignedUki {
                version,
                uki_b64,
                manifest_json,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                detail,
                boot_slots: Some(dto),
                ..
            }) => Ok((*dto, detail)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal(
                "missing boot_slots in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn stage_boot_slot(
        &self,
        version: String,
    ) -> Result<(BootSlotsStatusDto, String), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::StageBootSlot { version }).await
        {
            Ok(AgentResponse::Ok {
                detail,
                boot_slots: Some(dto),
                ..
            }) => Ok((*dto, detail)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal(
                "missing boot_slots in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn confirm_boot_slot(&self) -> Result<(BootSlotsStatusDto, String), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::ConfirmBootSlot).await {
            Ok(AgentResponse::Ok {
                detail,
                boot_slots: Some(dto),
                ..
            }) => Ok((*dto, detail)),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing boot_slots in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn rollback_boot_slot(&self) -> Result<(BootSlotsStatusDto, String), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::RollbackBootSlot).await {
            Ok(AgentResponse::Ok {
                detail,
                boot_slots: Some(dto),
                ..
            }) => Ok((*dto, detail)),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing boot_slots in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn verify_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
    ) -> Result<DrBackupVerifyReportDto, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::VerifyDrBackup {
                inner_bundle_json,
                age_ciphertext_b64,
                pq_identity_secret,
                allow_rma_node_remap,
                trusted_device_pubkey,
                nic_remap,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                dr_verify: Some(rep),
                ..
            }) => Ok(*rep),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Ok(_) => Err(BackendError::Internal(
                "missing dr_verify in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn restore_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> Result<(CommitOutcome, DrBackupVerifyReportDto), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::RestoreDrBackup {
                inner_bundle_json,
                age_ciphertext_b64,
                pq_identity_secret,
                allow_rma_node_remap,
                trusted_device_pubkey,
                nic_remap,
                admin_source_ip,
                confirm_ttl_secs,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                commit_outcome: Some(out),
                dr_verify: Some(rep),
                ..
            }) => Ok((*out, *rep)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal(
                "missing commit_outcome/dr_verify in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn enable_nftrace(
        &self,
        ttl_secs: u64,
        filter: NftraceFilter,
    ) -> Result<String, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::EnableNftrace { ttl_secs, filter },
        )
        .await
        {
            Ok(AgentResponse::Ok { detail, .. }) => Ok(detail),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn disable_nftrace(&self) -> Result<(), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DisableNftrace).await {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn drain_nftrace_events(&self) -> Result<NftraceStatusDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DrainNftraceEvents).await {
            Ok(AgentResponse::Ok {
                nftrace: Some(dto), ..
            }) => Ok(*dto),
            Ok(AgentResponse::Ok { .. }) => Ok(NftraceStatusDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn web_emergency_crypto_shred(
        &self,
        actor: String,
        incident_reason: String,
    ) -> Result<String, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::WebEmergencyCryptoShred {
                actor,
                incident_reason,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok { detail, .. }) => Ok(detail),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_vpn_runtime_status(&self) -> Result<VpnRuntimeStatusDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetVpnRuntimeStatus).await {
            Ok(AgentResponse::Ok {
                vpn_status: Some(dto),
                ..
            }) => Ok(*dto),
            Ok(AgentResponse::Ok { .. }) => Ok(VpnRuntimeStatusDto::default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn list_secrets(&self) -> Result<Vec<SecretMetadataDto>, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::ListSecrets).await {
            Ok(AgentResponse::Ok { secrets, .. }) => Ok(secrets.unwrap_or_default()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn put_secret(
        &self,
        name: String,
        value: Zeroizing<String>,
    ) -> Result<SecretMetadataDto, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::PutSecret { name, value }).await
        {
            Ok(AgentResponse::Ok {
                secrets: Some(mut items),
                ..
            }) if !items.is_empty() => Ok(items.remove(0)),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal(
                "missing secret metadata in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn delete_secret(&self, name: String) -> Result<bool, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DeleteSecret { name }).await {
            Ok(AgentResponse::Ok { detail, .. }) => Ok(!detail.contains("not found")),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn generate_wg_key_material(
        &self,
        store_secret_name: Option<String>,
        generate_client_keypair: bool,
        generate_psk: bool,
        tunnel_interface: Option<String>,
    ) -> Result<WgGeneratedMaterialDto, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::GenerateWireguardKeyMaterial {
                store_secret_name,
                generate_client_keypair,
                generate_psk,
                tunnel_interface,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok {
                wg_material: Some(mat),
                ..
            }) => Ok(*mat),
            Ok(AgentResponse::Error { message }) => {
                Err(BackendError::from_agent_draft_message(message))
            }
            Ok(_) => Err(BackendError::Internal(
                "missing wg_material in agent response".to_owned(),
            )),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_rule_counters(&self) -> Result<Vec<RuleHitCounterDto>, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetRuleCounters).await {
            Ok(AgentResponse::Ok { stage7_data, .. }) => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::RuleCounters { counters }) => Ok(counters),
                _ => Ok(Vec::new()),
            },
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_neighbors(&self) -> Result<Vec<NeighborEntryDto>, BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::GetNeighbors).await {
            Ok(AgentResponse::Ok { stage7_data, .. }) => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::Neighbors { neighbors }) => Ok(neighbors),
                _ => Ok(Vec::new()),
            },
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn delete_dhcp_lease(&self, ip: IpAddr) -> Result<(), BackendError> {
        match send_agent_rpc_async(&self.agent_sock, &AgentRequest::DeleteDhcpLease { ip }).await {
            Ok(AgentResponse::Ok { .. }) => Ok(()),
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn get_kernel_routing(
        &self,
        table_filter: Option<u32>,
    ) -> Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::GetKernelRouting { table_filter },
        )
        .await
        {
            Ok(AgentResponse::Ok { stage7_data, .. }) => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::KernelRouting { routes, rpdb_rules }) => {
                    Ok((routes, rpdb_rules))
                }
                _ => Ok((Vec::new(), Vec::new())),
            },
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn run_traceroute(
        &self,
        target_ip: IpAddr,
        target_label: String,
        max_hops: u8,
        probes_per_hop: u8,
        timeout_ms: u64,
    ) -> Result<TracerouteReportDto, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::RunTraceroute {
                target_ip,
                target_label,
                max_hops,
                probes_per_hop,
                timeout_ms,
            },
        )
        .await
        {
            Ok(AgentResponse::Ok { stage7_data, .. }) => match stage7_data.map(|b| *b) {
                Some(Stage7PrivilegedData::Traceroute { report }) => Ok(report),
                _ => Err(BackendError::Internal(
                    "missing traceroute report in agent response".to_owned(),
                )),
            },
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }

    async fn query_bird_looking_glass(
        &self,
        query: BirdLookingGlassQuery,
    ) -> Result<Stage7PrivilegedData, BackendError> {
        match send_agent_rpc_async(
            &self.agent_sock,
            &AgentRequest::QueryBirdLookingGlass { query },
        )
        .await
        {
            Ok(AgentResponse::Ok { stage7_data, .. }) => match stage7_data.map(|b| *b) {
                Some(data @ Stage7PrivilegedData::BirdLookingGlass { .. }) => Ok(data),
                _ => Err(BackendError::Internal(
                    "missing bird looking glass data in agent response".to_owned(),
                )),
            },
            Ok(AgentResponse::Error { message }) => Err(BackendError::BadRequest(message)),
            Err(e) => Err(BackendError::Unavailable(e.to_string())),
        }
    }
}

struct InProcessInner<E: DataplaneExecutor, H: HardwareSecurityModule> {
    orchestrator: Box<PolicyOrchestrator>,
    executor: E,
    hsm: H,
    signer: Box<HybridKeyPair>,
    client_ca: Option<Box<ManagementClientCa>>,
}

/// Локальный in-process бэкенд для unit- и интеграционных тестов `firewall-api`.
pub struct InProcessBackend<
    E: DataplaneExecutor = NoopDataplaneExecutor,
    H: HardwareSecurityModule = UnreachableHsm,
> {
    inner: Arc<Mutex<InProcessInner<E, H>>>,
    has_client_ca: bool,
}

impl<E: DataplaneExecutor, H: HardwareSecurityModule> Clone for InProcessBackend<E, H> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            has_client_ca: self.has_client_ca,
        }
    }
}

impl<E: DataplaneExecutor, H: HardwareSecurityModule> InProcessBackend<E, H> {
    #[must_use]
    pub fn new(
        orchestrator: Box<PolicyOrchestrator>,
        executor: E,
        hsm: H,
        signer: Box<HybridKeyPair>,
        client_ca: Option<Box<ManagementClientCa>>,
    ) -> Self {
        let has_client_ca = client_ca.is_some();
        Self {
            inner: Arc::new(Mutex::new(InProcessInner {
                orchestrator,
                executor,
                hsm,
                signer,
                client_ca,
            })),
            has_client_ca,
        }
    }
}

impl<E, H> ControlPlaneBackend for InProcessBackend<E, H>
where
    E: DataplaneExecutor + Send + 'static,
    H: HardwareSecurityModule + Send + 'static,
{
    fn supports_client_ca(&self) -> bool {
        self.has_client_ca
    }

    async fn check_and_expire_pending(&self) -> bool {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            hsm,
            signer,
            ..
        } = &mut *guard;
        orchestrator
            .check_and_expire_pending(signer, hsm, executor)
            .unwrap_or(false)
    }

    async fn has_pending_commit(&self) -> bool {
        let guard = self.inner.lock().await;
        guard.orchestrator.pending.is_some()
    }

    async fn fetch_policy_view(&self) -> Result<PolicyView, BackendError> {
        let guard = self.inner.lock().await;
        Ok(PolicyView::from_orchestrator(&guard.orchestrator))
    }

    async fn verify_client_cert(
        &self,
        cert_der_b64: String,
        now_unix: u64,
    ) -> Result<Option<PresentedMtlsIdentity>, BackendError> {
        let der = base64::engine::general_purpose::STANDARD
            .decode(cert_der_b64.as_bytes())
            .map_err(|_| BackendError::Unauthorized("invalid client cert".to_owned()))?;
        let guard = self.inner.lock().await;
        let Some(ca) = &guard.client_ca else {
            return Ok(None);
        };
        match ca.verify_client_cert_der(&der, now_unix) {
            Ok(v)
                if !guard
                    .orchestrator
                    .revocation_overlay
                    .is_cert_revoked(&v.x5t_s256)
                    && !guard
                        .orchestrator
                        .revocation_overlay
                        .is_subject_revoked(&v.common_name) =>
            {
                Ok(Some(PresentedMtlsIdentity {
                    common_name: Some(v.common_name),
                    x5t_s256: v.x5t_s256,
                }))
            }
            _ => Err(BackendError::Unauthorized(
                "client cert verification failed".to_owned(),
            )),
        }
    }

    async fn issue_management_client_cert(
        &self,
        common_name: String,
        ttl_days: u32,
        now_unix: u64,
    ) -> Result<IssuedClientCertDto, BackendError> {
        let guard = self.inner.lock().await;
        let Some(ca) = &guard.client_ca else {
            return Err(BackendError::Unavailable(
                "ManagementClientCa не инициализирован".to_owned(),
            ));
        };
        let ttl_secs = u64::from(ttl_days.clamp(1, 825)).saturating_mul(86_400);
        let c = ca
            .issue_client_cert(&common_name, now_unix, ttl_secs)
            .map_err(|e| BackendError::Internal(format!("issue client cert failed: {e}")))?;
        Ok(IssuedClientCertDto {
            common_name: c.common_name,
            serial_hex: c.serial_hex,
            cert_der_b64: base64::engine::general_purpose::STANDARD.encode(&c.cert_der),
            private_key_pkcs8_der_b64: Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .encode(c.private_key_pkcs8_der.as_slice()),
            ),
            x5t_s256: c.x5t_s256,
            not_before_unix: c.not_before_unix,
            not_after_unix: c.not_after_unix,
        })
    }

    async fn get_client_ca_cert_der(&self) -> Result<Option<Vec<u8>>, BackendError> {
        let guard = self.inner.lock().await;
        Ok(guard.client_ca.as_ref().map(|ca| ca.ca_cert_der().to_vec()))
    }

    async fn list_drafts(
        &self,
    ) -> Result<(Vec<DraftSummary>, Vec<AsyncFourEyesProposal>), BackendError> {
        let guard = self.inner.lock().await;
        Ok((
            guard.orchestrator.drafts.list_drafts(),
            guard.orchestrator.drafts.list_proposals(),
        ))
    }

    async fn get_draft(&self, draft_id: String) -> Result<NamedDraft, BackendError> {
        let guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .get_draft(&draft_id)
            .cloned()
            .ok_or_else(|| BackendError::NotFound(format!("черновик '{draft_id}' не найден")))
    }

    async fn delete_draft(&self, draft_id: String) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .delete_draft(&draft_id)
            .map_err(|e| match e {
                DraftError::NotFound(id) => {
                    BackendError::NotFound(format!("черновик '{id}' не найден"))
                }
                other => BackendError::BadRequest(other.to_string()),
            })
    }

    async fn list_revisions(&self) -> Result<RevisionRingSummaryDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let min_rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let pubkey = guard.signer.public_key();
        Ok(build_revision_ring_summary(
            &guard.orchestrator.store,
            &pubkey,
            min_rev_epoch,
        ))
    }

    async fn get_revision_config(&self, rev_id: u64) -> Result<FirewallConfig, BackendError> {
        let mut guard = self.inner.lock().await;
        let min_rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let pubkey = guard.signer.public_key();
        guard
            .orchestrator
            .store
            .load_verified_revision(rev_id, &pubkey, min_rev_epoch)
            .map(|(_hdr, cfg)| cfg)
            .map_err(|e| BackendError::NotFound(format!("ревизия #{rev_id}: {e}")))
    }

    async fn mark_golden_revision(&self, rev_id: u64) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            hsm,
            signer,
            ..
        } = &mut *guard;
        let min_rev_epoch = hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        orchestrator
            .store
            .mark_revision_golden(rev_id, signer, min_rev_epoch)
            .map_err(|e| BackendError::NotFound(format!("ревизия #{rev_id}: {e}")))
    }

    async fn upsert_draft(
        &self,
        draft_id: String,
        name: String,
        author: String,
        base_rev_id: u64,
        if_match_etag: Option<String>,
        config: Box<FirewallConfig>,
        active_rev_id: u64,
        now_unix: u64,
    ) -> Result<DraftSummary, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .upsert_draft(
                &draft_id,
                &name,
                &author,
                base_rev_id,
                if_match_etag.as_deref(),
                *config,
                active_rev_id,
                now_unix,
            )
            .map_err(|e| match e {
                DraftError::ConflictBaseRevisionAdvanced { .. } => {
                    BackendError::Conflict("Base Revision Advanced".to_owned())
                }
                DraftError::PreconditionFailedEtag { .. } => {
                    BackendError::PreconditionFailed("If-Match ETag mismatch".to_owned())
                }
                other => BackendError::BadRequest(other.to_string()),
            })
    }

    async fn diff_draft(
        &self,
        draft_id: String,
        active_rev_id: u64,
    ) -> Result<SemanticDiffReport, BackendError> {
        let guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .semantic_diff_and_canary(
                &draft_id,
                guard.orchestrator.active_config.as_ref(),
                active_rev_id,
            )
            .map_err(|e| match e {
                DraftError::ConflictBaseRevisionAdvanced { .. } => {
                    BackendError::Conflict("Base Revision Advanced".to_owned())
                }
                other => BackendError::BadRequest(other.to_string()),
            })
    }

    async fn propose_draft(
        &self,
        draft_id: String,
        proposer: String,
        confirm_ttl_secs: u64,
        active_rev_id: u64,
        now_unix: u64,
    ) -> Result<AsyncFourEyesProposal, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .propose_async_four_eyes(
                &draft_id,
                &proposer,
                confirm_ttl_secs,
                active_rev_id,
                now_unix,
            )
            .map_err(|e| match e {
                DraftError::ConflictBaseRevisionAdvanced { .. } => {
                    BackendError::Conflict("Base Revision Advanced".to_owned())
                }
                other => BackendError::BadRequest(other.to_string()),
            })
    }

    async fn approve_draft(
        &self,
        proposal_id: String,
        approver: String,
        action_hash_hex: String,
        admin_source_ip: Option<IpAddr>,
        active_rev_id: u64,
        now_unix: u64,
    ) -> Result<(CommitOutcome, Option<FirewallConfig>), BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            signer,
            ..
        } = &mut *guard;
        let (prop, cfg) = orchestrator
            .drafts
            .approve_async_four_eyes(
                &proposal_id,
                &approver,
                &action_hash_hex,
                active_rev_id,
                now_unix,
            )
            .map_err(|e| match e {
                DraftError::ConflictBaseRevisionAdvanced { .. } => {
                    BackendError::Conflict("Base Revision Advanced".to_owned())
                }
                e @ (DraftError::SelfApprovalForbidden | DraftError::ActionHashMismatch) => {
                    BackendError::Forbidden(e.to_string())
                }
                other => BackendError::BadRequest(other.to_string()),
            })?;
        let outcome = orchestrator
            .stage_commit_confirm(
                &cfg,
                Some(prop.base_rev_id),
                admin_source_ip,
                prop.confirm_ttl_secs,
                &[],
                signer,
                executor,
            )
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        Ok((outcome, Some(cfg)))
    }

    async fn reject_draft(
        &self,
        proposal_id: String,
        actor: String,
        reason: String,
    ) -> Result<AsyncFourEyesProposal, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .orchestrator
            .drafts
            .reject_async_four_eyes(&proposal_id, &actor, &reason)
            .map_err(|e| match e {
                DraftError::ProposalNotFound(id) => {
                    BackendError::NotFound(format!("заявка Four-Eyes '{id}' не найдена"))
                }
                other => BackendError::BadRequest(other.to_string()),
            })
    }

    async fn simulate_packet(
        &self,
        spec: SimPacketSpec,
        now_unix: u64,
    ) -> Result<EvaluationTrace, BackendError> {
        let guard = self.inner.lock().await;
        let Some(ir) = &guard.orchestrator.active_ir else {
            return Err(BackendError::BadRequest("no active policy".to_owned()));
        };
        let pkt = sim_spec_to_packet(spec);
        let env = RuntimeEvaluationEnv {
            dynamic_iface_ips: collect_live_dynamic_iface_ips(&ir.network),
            revocation_overlay: guard.orchestrator.revocation_overlay.clone(),
            revoked_ct_labels: guard.orchestrator.revoked_ct_labels.clone(),
            now_unix: Some(now_unix),
            ..Default::default()
        };
        Ok(evaluate_packet(ir, &env, &pkt))
    }

    async fn stage_commit_confirm(
        &self,
        config: Box<FirewallConfig>,
        expected_base_rev_id: Option<u64>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> Result<CommitOutcome, BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            signer,
            ..
        } = &mut *guard;
        orchestrator
            .stage_commit_confirm(
                &config,
                expected_base_rev_id,
                admin_source_ip,
                confirm_ttl_secs,
                &[],
                signer,
                executor,
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("конфликт базовой ревизии") {
                    BackendError::Conflict(msg)
                } else {
                    BackendError::BadRequest(msg)
                }
            })
    }

    async fn confirm_pending(&self, mark_as_golden: bool) -> Result<u64, BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            hsm,
            signer,
            ..
        } = &mut *guard;
        orchestrator
            .confirm_pending(signer, hsm, executor, mark_as_golden)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn rollback_pending(&self) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            hsm,
            signer,
            ..
        } = &mut *guard;
        orchestrator
            .rollback_pending(signer, hsm, executor)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn emergency_revoke(
        &self,
        cidr: Option<RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            hsm,
            signer,
            ..
        } = &mut *guard;
        if let Some(sub) = &subject {
            orchestrator
                .emergency_revoke_subject(sub, signer, hsm)
                .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        }
        if cert_x5t_s256.is_some() || key_id.is_some() {
            orchestrator
                .emergency_revoke_cert_and_key(
                    cert_x5t_s256.as_deref(),
                    key_id.as_deref(),
                    signer,
                    hsm,
                )
                .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        }
        if cidr.is_some() || label.is_some() {
            orchestrator
                .emergency_revoke_cidr_and_label(cidr, label, signer, hsm, executor)
                .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        }
        Ok(())
    }

    async fn unrevoke_overlay(
        &self,
        cidr: Option<IpNet>,
        label: Option<CtRuleLabel>,
        subject: Option<String>,
        cert_x5t_s256: Option<String>,
        key_id: Option<String>,
    ) -> Result<bool, BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            hsm,
            signer,
            ..
        } = &mut *guard;
        orchestrator
            .unrevoke_overlay_entry(
                cidr,
                label,
                subject.as_deref(),
                cert_x5t_s256.as_deref(),
                key_id.as_deref(),
                signer,
                hsm,
                executor,
            )
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn export_dr_backup(
        &self,
        recipients: Vec<String>,
        now_unix: u64,
    ) -> Result<DrBackupExportDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            hsm,
            signer,
            ..
        } = &mut *guard;
        let Some(cfg) = &orchestrator.active_config else {
            return Err(BackendError::BadRequest("no active config".to_owned()));
        };
        let security_epoch = hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let backup_generation = hsm
            .increment_nv_counter(NV_INDEX_BACKUP_GENERATION)
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        let hdr = RestoreBundleHeader {
            cluster_id: cfg.cluster_shared.cluster_id.clone(),
            node_id: cfg.node_local.node_id.clone(),
            security_epoch,
            backup_generation,
            schema_version: RESTORE_SCHEMA_VERSION_V1,
            created_at_utc: format!("unix:{now_unix}"),
        };
        let payload = RestoreBundlePayload {
            core_config_json: serde_json::to_value(cfg).unwrap_or_default(),
            secrets_bundle: None,
        };
        let ciphertext = seal_dr_backup(signer, &hdr, &payload, &recipients)
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        Ok(DrBackupExportDto {
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
            security_epoch,
            backup_generation,
        })
    }

    async fn ha_force_promote(
        &self,
        actor: String,
        role: AdminRole,
        incident_reason: String,
    ) -> Result<HaForcePromoteDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let InProcessInner {
            orchestrator,
            executor,
            ..
        } = &mut *guard;
        let node_id = orchestrator
            .active_config
            .as_ref()
            .map_or_else(|| "fw-node".to_owned(), |c| c.node_local.node_id.clone());
        let mut sm = HaStateMachine::new(node_id, false, 3);
        let _action = sm
            .emergency_force_promote(&ForcePromoteRequest {
                actor,
                role,
                fido2_step_up_verified: true,
                incident_reason,
            })
            .map_err(BackendError::Forbidden)?;
        let floating_vips: Vec<(String, IpNet)> = orchestrator
            .active_config
            .as_ref()
            .map(|cfg| {
                cfg.node_local
                    .interfaces
                    .iter()
                    .flat_map(|iface| {
                        iface
                            .floating_vips
                            .iter()
                            .map(|v| (iface.name.clone(), v.address))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let detail = executor
            .promote_ha_node(&floating_vips)
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        let state = match sm.state {
            HaNodeState::Active => "active",
            HaNodeState::DegradedActive => "degraded_active",
            HaNodeState::Standby => "standby",
            HaNodeState::FencedStandby => "fenced_standby",
        }
        .to_owned();
        Ok(HaForcePromoteDto { state, detail })
    }

    async fn enable_pwru_trace(
        &self,
        ttl_secs: u64,
        reason_filter: u32,
    ) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .enable_pwru_trace(ttl_secs, reason_filter)
            .map(|_| ())
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn disable_pwru_trace(&self) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .disable_pwru_trace()
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn drain_diag_telemetry(&self) -> Result<DiagTelemetryDto, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .drain_diag_telemetry()
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn drain_pcap_frames(&self) -> Result<DiagTelemetryDto, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .drain_pcap_frames()
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn set_pcap_full_payload(
        &self,
        enabled: bool,
        ttl_secs: u64,
    ) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .set_pcap_full_payload(enabled, ttl_secs)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn ingest_ssf_poll(
        &self,
        body_json: String,
        expected_issuer: Option<String>,
        expected_audience: Option<String>,
    ) -> Result<Vec<String>, BackendError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;

        let mut guard = self.inner.lock().await;
        let normalized = {
            let trimmed = body_json.trim();
            if trimmed.starts_with('{') {
                trimmed.to_owned()
            } else {
                serde_json::json!({ "sets": { "push-0": trimmed } }).to_string()
            }
        };
        let (stream_id, pk_b64, eff_iss, eff_aud) = match guard.orchestrator.active_config.as_ref()
        {
            Some(cfg) => {
                let p = &cfg.cluster_shared.xdr_posture;
                let sid = if !p.ssf_stream_id_node_a.is_empty() {
                    p.ssf_stream_id_node_a.clone()
                } else {
                    format!("stream-{}", cfg.node_local.node_id)
                };
                (
                    sid,
                    p.ed25519_pubkey_b64.clone(),
                    expected_issuer
                        .or_else(|| (!p.ssf_issuer.is_empty()).then(|| p.ssf_issuer.clone())),
                    expected_audience
                        .or_else(|| (!p.ssf_audience.is_empty()).then(|| p.ssf_audience.clone())),
                )
            }
            None => (
                "stream-inproc".to_owned(),
                String::new(),
                expected_issuer,
                expected_audience,
            ),
        };
        let mut tracker = firewall_agent::PerNodeSsfTracker::new(stream_id);
        if !pk_b64.is_empty()
            && let Ok(pk_bytes) = B64.decode(pk_b64.trim())
        {
            tracker = tracker.with_verifier(
                firewall_agent::SsfVerifyAlg::Ed25519,
                pk_bytes,
                eff_iss,
                eff_aud,
            );
        }
        let events = tracker
            .process_poll_response_json(normalized.as_bytes())
            .map_err(BackendError::BadRequest)?;
        let InProcessInner {
            orchestrator,
            hsm,
            signer,
            ..
        } = &mut *guard;
        let mut revoked = Vec::new();
        for ev in events {
            if orchestrator
                .emergency_revoke_subject(&ev.subject, signer, hsm)
                .is_ok()
            {
                revoked.push(ev.subject);
            }
        }
        Ok(revoked)
    }

    async fn get_runtime_status(&self) -> Result<AgentRuntimeStatusDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let dataplane = guard.executor.get_runtime_status().unwrap_or_default();
        let dataplane_mode = guard.executor.dataplane_mode().to_owned();
        Ok(AgentRuntimeStatusDto {
            dataplane,
            dataplane_mode,
            posture_quarantine_count: 0,
            ssf_seen_jtis_count: 0,
            revoked_subjects_count: guard.orchestrator.revocation_overlay.revoked_subjects.len(),
            revoked_cidrs_count: guard.orchestrator.revocation_overlay.revoked_cidrs.len(),
        })
    }

    async fn query_conntrack(
        &self,
        filter: ConntrackFilterSpec,
        limit: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .query_conntrack(&filter, limit.clamp(1, 2000))
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn kill_conntrack(&self, filter: ConntrackFilterSpec) -> Result<usize, BackendError> {
        if !filter.has_any_selector() {
            return Err(BackendError::BadRequest(
                "KillConntrack требует минимум один сужающий фильтр".to_owned(),
            ));
        }
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .kill_conntrack(&filter)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn get_boot_slots(&self) -> Result<BootSlotsStatusDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let slot_mgr = build_agent_slot_manager(&guard.orchestrator.state_dir);
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        Ok(build_boot_slots_status(&slot_mgr, rev_epoch))
    }

    async fn install_signed_uki(
        &self,
        version: String,
        uki_b64: String,
        manifest_json: Option<String>,
    ) -> Result<(BootSlotsStatusDto, String), BackendError> {
        let mut guard = self.inner.lock().await;
        let slot_mgr = build_agent_slot_manager(&guard.orchestrator.state_dir);
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let pubkey = guard.signer.public_key();
        install_signed_uki_with_policy(
            &slot_mgr,
            &version,
            &uki_b64,
            manifest_json.as_deref(),
            &pubkey,
            rev_epoch,
        )
        .map_err(BackendError::from_agent_draft_message)
    }

    async fn stage_boot_slot(
        &self,
        version: String,
    ) -> Result<(BootSlotsStatusDto, String), BackendError> {
        let mut guard = self.inner.lock().await;
        let slot_mgr = build_agent_slot_manager(&guard.orchestrator.state_dir);
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let next = slot_mgr
            .stage_next_slot(version.trim())
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
        let detail = format!(
            "staged {} ({}) with {} boot attempts",
            next.active_slot.dir_name(),
            next.active_version,
            next.tries_remaining
        );
        Ok((dto, detail))
    }

    async fn confirm_boot_slot(&self) -> Result<(BootSlotsStatusDto, String), BackendError> {
        let mut guard = self.inner.lock().await;
        let slot_mgr = build_agent_slot_manager(&guard.orchestrator.state_dir);
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let action = slot_mgr
            .evaluate_boot_attempt(true)
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
        let detail = match action {
            BootHealthAction::HealthyConfirmed => format!(
                "confirmed healthy boot on {} ({})",
                dto.slot_state.active_slot.dir_name(),
                dto.slot_state.active_version
            ),
            other => format!("boot slot evaluation: {other:?}"),
        };
        Ok((dto, detail))
    }

    async fn rollback_boot_slot(&self) -> Result<(BootSlotsStatusDto, String), BackendError> {
        let mut guard = self.inner.lock().await;
        let slot_mgr = build_agent_slot_manager(&guard.orchestrator.state_dir);
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let rolled = slot_mgr
            .rollback_pending_upgrade()
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
        let detail = format!(
            "rolled back pending upgrade to {} ({})",
            rolled.active_slot.dir_name(),
            rolled.active_version
        );
        Ok((dto, detail))
    }

    async fn verify_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
    ) -> Result<DrBackupVerifyReportDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let local_pk = guard.signer.public_key();
        let (report, _) = build_dr_backup_verify_report(
            inner_bundle_json.as_deref(),
            age_ciphertext_b64.as_deref(),
            pq_identity_secret.as_deref().map(String::as_str),
            allow_rma_node_remap,
            trusted_device_pubkey.as_ref(),
            nic_remap.as_ref(),
            &local_pk,
            rev_epoch,
            guard.orchestrator.active_config.as_ref(),
            guard.orchestrator.active_rev_id.unwrap_or(0),
        )
        .map_err(BackendError::BadRequest)?;
        Ok(report)
    }

    async fn restore_dr_backup(
        &self,
        inner_bundle_json: Option<String>,
        age_ciphertext_b64: Option<String>,
        pq_identity_secret: Option<Zeroizing<String>>,
        allow_rma_node_remap: bool,
        trusted_device_pubkey: Option<HybridPublicKey>,
        nic_remap: Option<DrNicRemapSpec>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
    ) -> Result<(CommitOutcome, DrBackupVerifyReportDto), BackendError> {
        let mut guard = self.inner.lock().await;
        let rev_epoch = guard
            .hsm
            .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
            .unwrap_or(0);
        let local_pk = guard.signer.public_key();
        let (report, candidate_cfg) = build_dr_backup_verify_report(
            inner_bundle_json.as_deref(),
            age_ciphertext_b64.as_deref(),
            pq_identity_secret.as_deref().map(String::as_str),
            allow_rma_node_remap,
            trusted_device_pubkey.as_ref(),
            nic_remap.as_ref(),
            &local_pk,
            rev_epoch,
            guard.orchestrator.active_config.as_ref(),
            guard.orchestrator.active_rev_id.unwrap_or(0),
        )
        .map_err(BackendError::BadRequest)?;
        let InProcessInner {
            orchestrator,
            executor,
            signer,
            ..
        } = &mut *guard;
        let outcome = orchestrator
            .stage_commit_confirm(
                &candidate_cfg,
                None,
                admin_source_ip,
                confirm_ttl_secs.clamp(30, 600),
                &[],
                signer,
                executor,
            )
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        Ok((outcome, report))
    }

    async fn enable_nftrace(
        &self,
        ttl_secs: u64,
        filter: NftraceFilter,
    ) -> Result<String, BackendError> {
        if !filter.has_any_selector() {
            return Err(BackendError::BadRequest(
                "nftrace требует минимум один сужающий предикат".to_owned(),
            ));
        }
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .enable_nftrace(ttl_secs, &filter)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn disable_nftrace(&self) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .disable_nftrace()
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn drain_nftrace_events(&self) -> Result<NftraceStatusDto, BackendError> {
        let mut guard = self.inner.lock().await;
        let (active, filter, events) = guard
            .executor
            .drain_nftrace_events()
            .map_err(|e| BackendError::BadRequest(e.to_string()))?;
        Ok(NftraceStatusDto {
            active,
            filter,
            events,
        })
    }

    async fn web_emergency_crypto_shred(
        &self,
        actor: String,
        incident_reason: String,
    ) -> Result<String, BackendError> {
        if incident_reason.trim().len() < 8 {
            return Err(BackendError::BadRequest(
                "укажите incident_reason (>= 8 символов)".to_owned(),
            ));
        }
        let mut guard = self.inner.lock().await;
        let mut blob = SealedBlob {
            label: "device-hybrid-signer".to_owned(),
            shred_generation: 0,
            public_part: Vec::new(),
            private_part: Vec::new(),
            policy_digest: [0u8; 32],
            approved_pcr7_sha256: [0u8; 32],
            policy_signature_marshall: Vec::new(),
        };
        guard
            .hsm
            .crypto_shred_object(&mut blob)
            .map_err(|e| BackendError::Internal(format!("TPM crypto-shred failed: {e}")))?;
        guard
            .executor
            .crypto_shred_luks2(None)
            .map_err(|e| BackendError::Internal(format!("LUKS2 header wipe failed: {e}")))?;
        let _ = guard.executor.enforce_boot_lockdown();
        Ok(format!(
            "web emergency TPM crypto-shred completed by '{}'; boot lockdown active",
            actor.trim()
        ))
    }

    async fn get_vpn_runtime_status(&self) -> Result<VpnRuntimeStatusDto, BackendError> {
        let sec_dir = self.in_process_secrets_dir().await;
        let mut guard = self.inner.lock().await;
        let mut vpn = guard.executor.get_vpn_runtime_status().unwrap_or_default();
        let cfg_ref = guard
            .orchestrator
            .pending
            .as_ref()
            .map(|p| &p.candidate_config)
            .or(guard.orchestrator.active_config.as_ref());
        enrich_vpn_runtime_status_in_dir(&mut vpn, cfg_ref, Some(&sec_dir));
        Ok(vpn)
    }

    async fn list_secrets(&self) -> Result<Vec<SecretMetadataDto>, BackendError> {
        let dir = self.in_process_secrets_dir().await;
        list_secrets_in_dir(&dir).map_err(BackendError::BadRequest)
    }

    async fn put_secret(
        &self,
        name: String,
        value: Zeroizing<String>,
    ) -> Result<SecretMetadataDto, BackendError> {
        let dir = self.in_process_secrets_dir().await;
        put_secret_in_dir(&dir, &name, value.as_str())
            .map_err(BackendError::from_agent_draft_message)
    }

    async fn delete_secret(&self, name: String) -> Result<bool, BackendError> {
        let dir = self.in_process_secrets_dir().await;
        delete_secret_in_dir(&dir, &name).map_err(BackendError::from_agent_draft_message)
    }

    async fn generate_wg_key_material(
        &self,
        store_secret_name: Option<String>,
        generate_client_keypair: bool,
        generate_psk: bool,
        tunnel_interface: Option<String>,
    ) -> Result<WgGeneratedMaterialDto, BackendError> {
        let dir = self.in_process_secrets_dir().await;
        let guard = self.inner.lock().await;
        let cfg_ref = guard
            .orchestrator
            .pending
            .as_ref()
            .map(|p| &p.candidate_config)
            .or(guard.orchestrator.active_config.as_ref());
        generate_wg_key_material_helper(
            cfg_ref,
            &dir,
            store_secret_name.as_deref(),
            generate_client_keypair,
            generate_psk,
            tunnel_interface.as_deref(),
        )
        .map_err(BackendError::from_agent_draft_message)
    }

    async fn get_rule_counters(&self) -> Result<Vec<RuleHitCounterDto>, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .get_rule_counters()
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn get_neighbors(&self) -> Result<Vec<NeighborEntryDto>, BackendError> {
        let from_exec = {
            let mut guard = self.inner.lock().await;
            guard.executor.get_neighbors().unwrap_or_default()
        };
        if !from_exec.is_empty() {
            return Ok(from_exec);
        }
        let fallback = tokio::task::spawn_blocking(|| {
            RtNetlinkClient::open()
                .and_then(|mut rt| rt.list_neighbors())
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        Ok(fallback)
    }

    async fn delete_dhcp_lease(&self, ip: IpAddr) -> Result<(), BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .delete_dhcp_lease(ip)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }

    async fn get_kernel_routing(
        &self,
        table_filter: Option<u32>,
    ) -> Result<(Vec<KernelRouteEntryDto>, Vec<KernelRpdbRuleDto>), BackendError> {
        let (routes, rules) = {
            let mut guard = self.inner.lock().await;
            guard
                .executor
                .get_kernel_routing(table_filter)
                .unwrap_or_default()
        };
        if !routes.is_empty() || !rules.is_empty() {
            return Ok((routes, rules));
        }
        let fallback = tokio::task::spawn_blocking(move || {
            RtNetlinkClient::open()
                .map(|mut rt| {
                    let r = rt.dump_routes(table_filter).unwrap_or_default();
                    let rl = rt.dump_rpdb_rules().unwrap_or_default();
                    (r, rl)
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        Ok(fallback)
    }

    async fn run_traceroute(
        &self,
        target_ip: IpAddr,
        target_label: String,
        max_hops: u8,
        probes_per_hop: u8,
        timeout_ms: u64,
    ) -> Result<TracerouteReportDto, BackendError> {
        tokio::task::spawn_blocking(move || {
            traceroute_mtr_pinned_ip(
                target_ip,
                &target_label,
                max_hops,
                probes_per_hop,
                timeout_ms,
            )
            .map_err(|e| BackendError::BadRequest(e.to_string()))
        })
        .await
        .map_err(|e| BackendError::Internal(format!("traceroute task error: {e}")))?
    }

    async fn query_bird_looking_glass(
        &self,
        query: BirdLookingGlassQuery,
    ) -> Result<Stage7PrivilegedData, BackendError> {
        let mut guard = self.inner.lock().await;
        guard
            .executor
            .query_bird_looking_glass(&query)
            .map_err(|e| BackendError::BadRequest(e.to_string()))
    }
}

impl<E: DataplaneExecutor, H: HardwareSecurityModule> InProcessBackend<E, H> {
    async fn in_process_secrets_dir(&self) -> PathBuf {
        if let Some(env_dir) = std::env::var_os("FIREWALL_SECRETS_DIR") {
            let p = PathBuf::from(env_dir);
            if !p.as_os_str().is_empty() {
                return p;
            }
        }
        let guard = self.inner.lock().await;
        guard.orchestrator.state_dir.join("secrets")
    }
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

/// Управляет основным и временным дополнительным слушателем Web Portal во время `Dual-Bind Commit-Confirm`
/// строго с тем же `TlsAcceptor` (в `appliance-release` plaintext HTTP запрещён).
pub struct DualBindListenerManager {
    primary_bind_ip: IpAddr,
    initial_primary_port: Option<u16>,
    primary_port: Option<u16>,
    primary_task: Option<tokio::task::JoinHandle<()>>,
    secondary_port: Option<u16>,
    secondary_task: Option<tokio::task::JoinHandle<()>>,
    expiry_task: Option<tokio::task::JoinHandle<()>>,
    tls_acceptor: Option<TlsAcceptor>,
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
            initial_primary_port: None,
            primary_port: None,
            primary_task: None,
            secondary_port: None,
            secondary_task: None,
            expiry_task: None,
            tls_acceptor: None,
        }
    }

    #[must_use]
    pub const fn primary_bind_ip(&self) -> IpAddr {
        self.primary_bind_ip
    }

    pub fn set_primary_bind_ip(&mut self, ip: IpAddr) {
        self.primary_bind_ip = ip;
    }

    pub fn set_tls_acceptor(&mut self, acceptor: Option<TlsAcceptor>) {
        self.tls_acceptor = acceptor;
    }

    #[must_use]
    pub fn has_tls_acceptor(&self) -> bool {
        self.tls_acceptor.is_some()
    }

    #[must_use]
    pub fn initial_primary_port(&self) -> Option<u16> {
        self.initial_primary_port
    }

    pub fn register_primary(&mut self, port: u16, task: tokio::task::JoinHandle<()>) {
        if self.initial_primary_port.is_none() && port != 0 {
            self.initial_primary_port = Some(port);
        }
        if let Some(old) = self.primary_task.take() {
            old.abort();
        }
        self.primary_port = Some(port);
        self.primary_task = Some(task);
    }

    #[must_use]
    pub fn active_primary_port(&self) -> Option<u16> {
        self.primary_port
    }

    #[must_use]
    pub fn active_secondary_port(&self) -> Option<u16> {
        self.secondary_port
    }

    /// Возвращает все активные порты (основной + временный Dual-Bind) для allowlist `Origin`/`Host`.
    #[must_use]
    pub fn active_ports(&self) -> Vec<u16> {
        let mut ports = Vec::with_capacity(2);
        if let Some(p) = self.primary_port
            && p != 0
        {
            ports.push(p);
        }
        if let Some(p) = self.secondary_port
            && p != 0
            && !ports.contains(&p)
        {
            ports.push(p);
        }
        ports
    }

    /// Устанавливает заранее связанный `TcpListener` как временный Dual-Bind слушатель.
    /// Использует тот же `TlsAcceptor`; в `appliance-release` отказ при отсутствии TLS (fail-closed).
    pub fn install_secondary_listener<B: ControlPlaneBackend>(
        &mut self,
        listener: TcpListener,
        port: u16,
        state: Arc<Mutex<ApiServerState<B>>>,
    ) -> Result<(), std::io::Error> {
        if self.secondary_port == Some(port) && self.secondary_task.is_some() {
            drop(listener);
            return Ok(());
        }
        if let Some(acc) = self.tls_acceptor.clone() {
            self.stop_secondary();
            self.secondary_port = Some(port);
            self.secondary_task = Some(tokio::spawn(async move {
                let _ = serve_tls_with_listener(listener, acc, state).await;
            }));
            Ok(())
        } else {
            #[cfg(feature = "appliance-release")]
            {
                let _ = (listener, port, state);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "Dual-Bind plaintext HTTP запрещён в appliance-release (требуется TlsAcceptor)",
                ))
            }
            #[cfg(not(feature = "appliance-release"))]
            {
                self.stop_secondary();
                self.secondary_port = Some(port);
                self.secondary_task = Some(tokio::spawn(async move {
                    let _ = serve_http_with_listener(listener, state).await;
                }));
                Ok(())
            }
        }
    }

    /// Асинхронно устанавливает уже привязанный основной слушатель (синхронный метод для устранения
    /// цикла авто-трейтов `rebind_primary_for_state` <-> `serve_tls_with_listener`).
    pub fn install_primary_listener<B: ControlPlaneBackend>(
        &mut self,
        listener: TcpListener,
        port: u16,
        state: Arc<Mutex<ApiServerState<B>>>,
    ) -> Result<(), std::io::Error> {
        if self.primary_port == Some(port) {
            drop(listener);
            return Ok(());
        }
        let task = if let Some(acc) = self.tls_acceptor.clone() {
            tokio::spawn(async move {
                let _ = serve_tls_with_listener(listener, acc, state).await;
            })
        } else {
            #[cfg(feature = "appliance-release")]
            {
                let _ = (listener, state);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "plaintext HTTP сервер запрещён в appliance-release",
                ));
            }
            #[cfg(not(feature = "appliance-release"))]
            {
                tokio::spawn(async move {
                    let _ = serve_http_with_listener(listener, state).await;
                })
            }
        };
        self.stop_secondary();
        self.register_primary(port, task);
        Ok(())
    }

    /// После успешного `POST /api/v1/policy/confirm`: повышает новый Dual-Bind слушатель до основного
    /// и закрывает старый порт (исключая потерю доступа к Web Portal после смены порта!).
    pub fn promote_secondary_to_primary(&mut self) -> bool {
        let Some(sec_task) = self.secondary_task.take() else {
            return false;
        };
        let sec_port = self.secondary_port.take();
        if let Some(old_primary) = self.primary_task.take() {
            old_primary.abort();
        }
        self.primary_port = sec_port;
        self.primary_task = Some(sec_task);
        true
    }

    pub fn stop_secondary(&mut self) {
        if let Some(handle) = self.secondary_task.take() {
            handle.abort();
        }
        self.secondary_port = None;
    }

    pub fn set_expiry_task(&mut self, task: tokio::task::JoinHandle<()>) {
        if let Some(old) = self.expiry_task.take() {
            old.abort();
        }
        self.expiry_task = Some(task);
    }

    pub fn stop_all(&mut self) {
        self.stop_secondary();
        if let Some(handle) = self.expiry_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.primary_task.take() {
            handle.abort();
        }
        self.primary_port = None;
    }
}

/// Асинхронно открывает и регистрирует временный Dual-Bind слушатель (TLS или dev HTTP)
/// на порту `port` БЕЗ удержания `Mutex` во время `TcpListener::bind`.
pub async fn ensure_secondary_for_state<B: ControlPlaneBackend>(
    state: Arc<Mutex<ApiServerState<B>>>,
    port: u16,
) -> Result<(), std::io::Error> {
    if port == 0 {
        return Ok(());
    }
    let bind_ip = {
        let guard = state.lock().await;
        if guard.dual_bind.active_secondary_port() == Some(port)
            || guard.dual_bind.active_primary_port() == Some(port)
        {
            return Ok(());
        }
        #[cfg(feature = "appliance-release")]
        if !guard.dual_bind.has_tls_acceptor() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Dual-Bind требует настроенный TlsAcceptor в appliance-release",
            ));
        }
        guard.dual_bind.primary_bind_ip()
    };
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
    let mut guard = state.lock().await;
    guard
        .dual_bind
        .install_secondary_listener(listener, port, Arc::clone(&state))
}

/// Асинхронно перепривязывает основной слушатель Web Portal на новый порт `port`
/// (используется при `dual_port_during_commit_confirm: false`, при CLI `apply`/`confirm` и при откате).
/// Сначала выполняет `TcpListener::bind` вне `Mutex`, поэтому при занятом порту старый слушатель не прерывается!
pub async fn rebind_primary_for_state<B: ControlPlaneBackend>(
    state: Arc<Mutex<ApiServerState<B>>>,
    port: u16,
) -> Result<(), std::io::Error> {
    if port == 0 {
        return Ok(());
    }
    let bind_ip = {
        let guard = state.lock().await;
        if guard.dual_bind.active_primary_port() == Some(port) {
            return Ok(());
        }
        if guard.dual_bind.active_secondary_port() == Some(port) {
            drop(guard);
            let mut m = state.lock().await;
            m.dual_bind.promote_secondary_to_primary();
            return Ok(());
        }
        #[cfg(feature = "appliance-release")]
        if !guard.dual_bind.has_tls_acceptor() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Перепривязка порта требует настроенный TlsAcceptor в appliance-release",
            ));
        }
        guard.dual_bind.primary_bind_ip()
    };

    let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
    let mut guard = state.lock().await;
    guard
        .dual_bind
        .install_primary_listener(listener, port, Arc::clone(&state))
}

/// Запускает управляемый основной слушатель (TLS или dev HTTP) и регистрирует его в `DualBindListenerManager`,
/// чтобы `POST /api/v1/policy/confirm` мог бесшовно переключить основной слушатель на новый порт.
pub async fn start_managed_listener<B: ControlPlaneBackend>(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<Mutex<ApiServerState<B>>>,
) -> Result<u16, std::io::Error> {
    let local = listener.local_addr()?;
    let port = local.port();
    let bind_ip = local.ip();
    let st_task = Arc::clone(&state);
    let task = if let Some(acc) = tls_acceptor.clone() {
        tokio::spawn(async move {
            let _ = serve_tls_with_listener(listener, acc, st_task).await;
        })
    } else {
        #[cfg(feature = "appliance-release")]
        {
            let _ = (listener, st_task);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "plaintext HTTP сервер запрещён в appliance-release",
            ));
        }
        #[cfg(not(feature = "appliance-release"))]
        {
            tokio::spawn(async move {
                let _ = serve_http_with_listener(listener, st_task).await;
            })
        }
    };
    // Фоновый 1-секундный сторожевой таймер автоотката просроченного `commit-confirm` в `InProcess`-режиме:
    // автоматически откатывает просроченного кандидата и закрывает временный Dual-Bind порт!
    let weak_st = Arc::downgrade(&state);
    let expiry_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let Some(st_arc) = weak_st.upgrade() else {
                break;
            };
            let backend = { st_arc.lock().await.backend.clone() };
            let expired = backend.check_and_expire_pending().await;
            if expired {
                let restore_port = {
                    let mut guard = st_arc.lock().await;
                    guard.dual_bind.stop_secondary();
                    let active_port_opt = guard.dual_bind.active_primary_port();
                    let initial_port = guard.dual_bind.initial_primary_port();
                    (active_port_opt, initial_port)
                };
                if let Ok(view) = backend.fetch_policy_view().await {
                    let target = view
                        .active_config
                        .as_ref()
                        .map(|c| c.cluster_shared.management_auth.web_portal.port)
                        .filter(|&p| p != 0)
                        .or(restore_port.1);
                    if let (Some(cur), Some(want)) = (restore_port.0, target)
                        && cur != want
                    {
                        let _ = rebind_primary_for_state(Arc::clone(&st_arc), want).await;
                    }
                } else if let (Some(cur), Some(want)) = restore_port
                    && cur != want
                {
                    let _ = rebind_primary_for_state(Arc::clone(&st_arc), want).await;
                }
            }
        }
    });
    let mut guard = state.lock().await;
    guard.dual_bind.set_primary_bind_ip(bind_ip);
    guard.dual_bind.set_tls_acceptor(tls_acceptor);
    guard.dual_bind.register_primary(port, task);
    guard.dual_bind.set_expiry_task(expiry_task);
    Ok(port)
}

/// Долгоживущая обёртка над `start_managed_listener` для процесса `firewall-api`:
/// не завершает процесс при замене основного порта через `promote_secondary_to_primary()`.
pub async fn serve_managed_listener<B: ControlPlaneBackend>(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<Mutex<ApiServerState<B>>>,
) -> Result<(), std::io::Error> {
    let _ = start_managed_listener(listener, tls_acceptor, Arc::clone(&state)).await?;
    std::future::pending::<()>().await;
    Ok(())
}

pub struct ApiServerState<B: ControlPlaneBackend = AgentRpcBackend> {
    pub backend: B,
    pub auth: AuthManager,
    pub auth_store_path: Option<PathBuf>,
    pub rate_limiter: SubnetRateLimiter,
    pub challenge_limiter: SubnetRateLimiter,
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
    pub iface_rates: InterfaceRateTracker,
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn split_path_and_query(raw: &str) -> (&str, &str) {
    raw.split_once('?').unwrap_or((raw, ""))
}

fn decode_percent_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if query.is_empty() {
        return out;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_percent_component(k_raw);
        if key.is_empty() || out.len() >= 32 {
            continue;
        }
        out.insert(key, decode_percent_component(v_raw));
    }
    out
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

    fn binary(
        status: u16,
        content_type: &'static str,
        extra_headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            status,
            content_type,
            extra_headers,
            body,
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
    attestation_object_b64: String,
    client_data_json_b64: String,
    #[serde(default)]
    step_up_assertion: Option<WebAuthnAssertionInput>,
    #[serde(default)]
    current_password: Option<String>,
    #[serde(default)]
    totp_code: Option<String>,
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
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    src_port: Option<u16>,
    #[serde(default)]
    vrf_name: Option<String>,
    #[serde(default)]
    draft_id: Option<String>,
    #[serde(default)]
    candidate_config: Option<Box<FirewallConfig>>,
    #[serde(default)]
    eval_unix_sec: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmPendingReq {
    #[serde(default)]
    mark_as_golden: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageRestoreRevisionReq {
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagProbeReq {
    kind: String,
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default = "default_probe_timeout_ms")]
    timeout_ms: u64,
}

const fn default_probe_timeout_ms() -> u64 {
    2_000
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionsQueryReq {
    #[serde(default)]
    filter: Option<FilterAst>,
    #[serde(default = "default_pcap_frames_limit")]
    limit: usize,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteDhcpLeaseReq {
    ip: IpAddr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TracerouteLookingGlassReq {
    target: String,
    #[serde(default = "default_lg_max_hops")]
    max_hops: u8,
    #[serde(default = "default_lg_probes")]
    probes_per_hop: u8,
    #[serde(default = "default_lg_tr_timeout_ms")]
    timeout_ms: u64,
}

const fn default_lg_max_hops() -> u8 {
    16
}
const fn default_lg_probes() -> u8 {
    2
}
const fn default_lg_tr_timeout_ms() -> u64 {
    400
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsLookingGlassReq {
    qname: String,
    #[serde(default = "default_dns_lg_qtype")]
    qtype: String,
    #[serde(default = "default_dns_lg_mode")]
    mode: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default = "default_true_api")]
    dnssec_do: bool,
    #[serde(default = "default_probe_timeout_ms")]
    timeout_ms: u64,
}

fn default_dns_lg_qtype() -> String {
    "A".to_owned()
}
fn default_dns_lg_mode() -> String {
    "upstream".to_owned()
}
const fn default_true_api() -> bool {
    true
}

#[derive(Clone, Debug, Serialize)]
struct HostInterfaceDto {
    name: String,
    ifindex: Option<u32>,
    mac: String,
    operstate: String,
    carrier: Option<bool>,
    speed_mbps: Option<i64>,
    mtu: Option<u32>,
    is_virtual: bool,
    link_kind: String,
    driver: Option<String>,
    pci_address: Option<String>,
    master: Option<String>,
    addresses: Vec<String>,
    dynamic_addresses: Vec<String>,
    permanent_addresses: Vec<String>,
    ipv4_gateway: Option<String>,
    ipv6_gateway: Option<String>,
    rx_bytes: u64,
    tx_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
struct HostInterfaceWarningDto {
    interface: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidatePolicyReq {
    config: FirewallConfig,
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
    #[serde(default)]
    cert_x5t_s256: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnrevokeReq {
    #[serde(default)]
    rule_uid: Option<u32>,
    #[serde(default)]
    rule_gen: Option<u32>,
    #[serde(default)]
    cidr: Option<IpNet>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    cert_x5t_s256: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteWebAuthnCredReq {
    #[serde(default)]
    username: Option<String>,
    credential_id_b64: String,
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
struct DraftRejectReq {
    proposal_id: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullPayloadEnableReq {
    incident_reason: String,
    #[serde(default)]
    #[allow(dead_code)]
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
    #[allow(dead_code)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionUserReq {
    username: String,
    role: AdminRole,
    #[serde(default = "default_true_req")]
    enabled: bool,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    rotate_totp: bool,
    /// `None` => автоматически `true` для `StrictMtlsFido2` (при наличии CA/агента) во избежание soft-deadlock.
    #[serde(default)]
    issue_client_cert: Option<bool>,
    #[serde(default = "default_cert_ttl_days_req")]
    cert_ttl_days: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteUserReq {
    username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueMtlsCertReq {
    username: String,
    #[serde(default = "default_cert_ttl_days_req")]
    ttl_days: u32,
}

const fn default_true_req() -> bool {
    true
}

const fn default_cert_ttl_days_req() -> u32 {
    365
}

const fn default_ttl() -> u64 {
    120
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConntrackKillReq {
    #[serde(default)]
    ct_id: Option<u32>,
    #[serde(default)]
    src_cidr: Option<String>,
    #[serde(default)]
    dst_cidr: Option<String>,
    #[serde(default)]
    l4_proto: Option<u8>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    src_port: Option<u16>,
    #[serde(default)]
    dst_port: Option<u16>,
    #[serde(default)]
    mark: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInstallUkiReq {
    #[serde(default)]
    version: String,
    uki_b64: String,
    #[serde(default)]
    manifest_json: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStageSlotReq {
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupVerifyReq {
    #[serde(default)]
    inner_bundle_json: Option<String>,
    #[serde(default)]
    age_ciphertext_b64: Option<String>,
    #[serde(default)]
    pq_identity_secret: Option<String>,
    #[serde(default)]
    allow_rma_node_remap: bool,
    #[serde(default)]
    trusted_device_pubkey: Option<HybridPublicKey>,
    #[serde(default)]
    nic_remap: Option<DrNicRemapSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRestoreReq {
    #[serde(default)]
    inner_bundle_json: Option<String>,
    #[serde(default)]
    age_ciphertext_b64: Option<String>,
    #[serde(default)]
    pq_identity_secret: Option<String>,
    #[serde(default)]
    allow_rma_node_remap: bool,
    #[serde(default)]
    trusted_device_pubkey: Option<HybridPublicKey>,
    #[serde(default)]
    nic_remap: Option<DrNicRemapSpec>,
    #[serde(default = "default_ttl")]
    confirm_ttl_secs: u64,
    #[serde(default)]
    step_up_assertion: Option<WebAuthnAssertionInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NftraceToggleReq {
    enabled: bool,
    #[serde(default = "default_pwru_ttl")]
    ttl_secs: u64,
    #[serde(default)]
    filter: Option<NftraceFilter>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CryptoShredReq {
    confirm_phrase: String,
    incident_reason: String,
    #[serde(default)]
    step_up_assertion: Option<WebAuthnAssertionInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutSecretReq {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteSecretReq {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WgKeygenReq {
    #[serde(default)]
    store_secret_name: Option<String>,
    #[serde(default)]
    generate_client_keypair: bool,
    #[serde(default)]
    generate_psk: bool,
    #[serde(default)]
    tunnel_interface: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PwruToggleReq {
    enabled: bool,
    #[serde(default = "default_pwru_ttl")]
    ttl_secs: u64,
    #[serde(default)]
    reason_filter: u32,
}

const fn default_pwru_ttl() -> u64 {
    15
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PcapFramesQueryReq {
    #[serde(default)]
    filter: Option<FilterAst>,
    #[serde(default = "default_pcap_frames_limit")]
    limit: usize,
}

const fn default_pcap_frames_limit() -> usize {
    100
}

#[derive(Serialize)]
struct PcapFrameSummaryDto {
    timestamp_sec: u64,
    wire_len: u32,
    captured_len: usize,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    l4_proto: Option<u8>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sni: Option<String>,
}

fn extract_meta_from_eth_frame(frame: &[u8]) -> DiagnosticEventMeta {
    let mut meta = DiagnosticEventMeta::default();
    let Ok(parsed) = parse_frame(frame) else {
        return meta;
    };
    match parsed.l3 {
        NetworkLayer::Ipv4(v4) => {
            meta.src_ip = Some(IpAddr::V4(v4.src_ip));
            meta.dst_ip = Some(IpAddr::V4(v4.dst_ip));
            meta.l4_proto = Some(v4.protocol);
        }
        NetworkLayer::Ipv6(v6) => {
            meta.src_ip = Some(IpAddr::V6(v6.src_ip));
            meta.dst_ip = Some(IpAddr::V6(v6.dst_ip));
            meta.l4_proto = Some(v6.upper_layer_proto);
        }
        _ => {}
    }
    let payload = frame.get(parsed.header_end_offset..).unwrap_or(&[]);
    match parsed.l4 {
        TransportLayer::Tcp(tcp) => {
            meta.l4_proto = Some(PROTO_TCP);
            meta.src_port = Some(tcp.src_port);
            meta.dst_port = Some(tcp.dst_port);
            if !payload.is_empty()
                && let Some(ch) = parse_tls_record_client_hello(payload)
            {
                meta.sni = ch.sni;
            }
        }
        TransportLayer::Udp(udp) => {
            meta.l4_proto = Some(PROTO_UDP);
            meta.src_port = Some(udp.src_port);
            meta.dst_port = Some(udp.dst_port);
            if !payload.is_empty()
                && let Some(quic) = decrypt_and_parse_quic_initial(payload)
            {
                meta.sni = quic.client_hello.sni;
            }
        }
        TransportLayer::Icmpv4(_) => {
            meta.l4_proto = Some(PROTO_ICMP);
        }
        TransportLayer::Icmpv6(_) => {
            meta.l4_proto = Some(PROTO_ICMPV6);
        }
        TransportLayer::NoneOrFragment => {}
    }
    meta
}

const MAX_TELEMETRY_METRICS_FILE_BYTES: u64 = 256 * 1024;

#[derive(Default, Deserialize)]
struct TelemetryMetricsFile {
    #[serde(default)]
    ring_events: u64,
    #[serde(default)]
    dropped_events_total: u64,
    #[serde(default)]
    top_sources: Vec<serde_json::Value>,
    #[serde(default)]
    per_core_softirq_delta_x10: Vec<(u32, u32)>,
    #[serde(default)]
    mem_total_kb: Option<u64>,
    #[serde(default)]
    mem_available_kb: Option<u64>,
    #[serde(default)]
    psi_cpu_some_avg10_x100: Option<u32>,
    #[serde(default)]
    psi_mem_some_avg10_x100: Option<u32>,
    #[serde(default)]
    flash_write_kb_per_sec: Option<u64>,
    #[serde(default)]
    recent_events: Vec<SecurityEvent>,
}

fn read_live_telemetry_file() -> Option<TelemetryMetricsFile> {
    let path = std::env::var_os("FW_TELEMETRY_METRICS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/metrics.json"));
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || meta.len() > MAX_TELEMETRY_METRICS_FILE_BYTES {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn compute_action_digest_hex(payload: &str) -> String {
    hex::encode(digest::digest(&digest::SHA256, payload.as_bytes()).as_ref())
}

fn pcap_full_payload_action_digest(
    ttl_secs: u64,
    max_bytes: usize,
    incident_reason: &str,
) -> String {
    compute_action_digest_hex(&format!(
        "pcap-full-payload:{ttl_secs}:{max_bytes}:{}",
        incident_reason.trim()
    ))
}

fn ha_force_promote_action_digest(incident_reason: &str) -> String {
    compute_action_digest_hex(&format!("ha-force-promote:{}", incident_reason.trim()))
}

fn dr_restore_action_digest(bundle_sha256_hex: &str) -> String {
    compute_action_digest_hex(&format!("dr-restore:{}", bundle_sha256_hex.trim()))
}

fn crypto_shred_action_digest(incident_reason: &str) -> String {
    compute_action_digest_hex(&format!("crypto-shred:{}", incident_reason.trim()))
}

fn parse_ip_or_cidr_filter(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!("некорректный IP/CIDR фильтр: '{trimmed}'"))
}

fn parse_l4_proto_filter(raw: &str) -> Result<u8, String> {
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<u8>() {
        return Ok(n);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "icmp" => Ok(1),
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "gre" => Ok(47),
        "esp" => Ok(50),
        "ah" => Ok(51),
        "icmpv6" => Ok(58),
        "sctp" => Ok(132),
        _ => Err(format!("некорректный L4 протокол: '{trimmed}'")),
    }
}

fn parse_u32_dec_or_hex(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_part, 16)
            .map_err(|_| format!("некорректное hex-значение mark: '{trimmed}'"))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|_| format!("некорректное значение mark: '{trimmed}'"))
    }
}

fn l4_proto_display_name(proto: Option<u8>) -> &'static str {
    match proto {
        Some(1) => "ICMP",
        Some(6) => "TCP",
        Some(17) => "UDP",
        Some(47) => "GRE",
        Some(50) => "ESP",
        Some(51) => "AH",
        Some(58) => "ICMPv6",
        Some(132) => "SCTP",
        _ => "OTHER",
    }
}

fn tcp_state_display_name(state: Option<u8>) -> Option<&'static str> {
    state.map(|s| match s {
        1 => "SYN_SENT",
        2 => "SYN_RECV",
        3 => "ESTABLISHED",
        4 => "FIN_WAIT",
        5 => "CLOSE_WAIT",
        6 => "LAST_ACK",
        7 => "TIME_WAIT",
        8 => "CLOSE",
        9 => "LISTEN",
        _ => "UNKNOWN",
    })
}

fn conntrack_entry_to_json(e: &ConntrackEntrySummary) -> serde_json::Value {
    let lbl = e.decoded_ct_label();
    serde_json::json!({
        "ct_id": e.ct_id,
        "family": if e.family == firewall_netlink::uapi::AF_INET6 { "ipv6" } else { "ipv4" },
        "l4_proto": e.l4_proto,
        "proto_name": l4_proto_display_name(e.l4_proto),
        "src_ip": e.src_ip.map(|ip| ip.to_string()),
        "dst_ip": e.dst_ip.map(|ip| ip.to_string()),
        "src_port": e.src_port,
        "dst_port": e.dst_port,
        "reply_src_ip": e.reply_src_ip.map(|ip| ip.to_string()),
        "reply_dst_ip": e.reply_dst_ip.map(|ip| ip.to_string()),
        "tcp_state": e.tcp_state,
        "tcp_state_name": tcp_state_display_name(e.tcp_state),
        "mark": e.mark,
        "zone_id": e.zone_id(),
        "rule_uid": lbl.map(|l| l.rule_uid),
        "rule_gen": lbl.map(|l| l.rule_gen),
        "timeout_secs": e.timeout_secs,
        "status": e.status,
        "orig_packets": e.orig_packets,
        "orig_bytes": e.orig_bytes,
        "reply_packets": e.reply_packets,
        "reply_bytes": e.reply_bytes,
    })
}

fn webauthn_create_action_digest(username: &str) -> String {
    compute_action_digest_hex(&format!("webauthn-create:{username}"))
}

fn webauthn_register_step_up_action_digest(username: &str) -> String {
    compute_action_digest_hex(&format!("webauthn-register:{username}"))
}

fn extract_rp_id_from_origin(origin: &str) -> Option<String> {
    let authority = origin
        .trim()
        .trim_end_matches('/')
        .strip_prefix("https://")?;
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b'\\')
    {
        return None;
    }
    let host_only = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|s| s.trim_start_matches('['))
            .unwrap_or(authority)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    (!host_only.is_empty()).then(|| host_only.to_ascii_lowercase())
}

fn has_explicit_expected_origins(
    active_cfg: Option<&FirewallConfig>,
    policy: &WebAuthnPolicy,
) -> bool {
    match active_cfg {
        Some(cfg) => !cfg
            .cluster_shared
            .management_auth
            .web_portal
            .expected_origins
            .is_empty(),
        None => !policy.expected_origins.is_empty(),
    }
}

fn is_valid_dns_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

pub(crate) fn format_ip_origin_host(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => (!v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast())
            .then(|| v4.to_string()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return format_ip_origin_host(IpAddr::V4(v4));
            }
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            (!v6.is_unspecified() && !v6.is_multicast() && !is_link_local)
                .then(|| format!("[{v6}]"))
        }
    }
}

pub(crate) fn collect_dynamic_local_hosts() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |val: String| {
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&val))
        {
            out.push(val);
        }
    };
    if let Ok(mut rt) = RtNetlinkClient::open()
        && let Ok(addrs) = rt.list_addresses()
    {
        for a in addrs {
            if a.scope != RT_SCOPE_UNIVERSE {
                continue;
            }
            if let Some(host) = format_ip_origin_host(a.address.addr()) {
                push_unique(host);
            }
        }
    }
    if let Ok(raw_hostname) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let host = raw_hostname.trim();
        if is_valid_dns_hostname(host) {
            push_unique(host.to_owned());
            if !host.contains('.') && host.len() + 6 <= 253 {
                push_unique(format!("{host}.local"));
            }
        }
    }
    out
}

fn push_host_origins(authority: &str, ports: &[u16], push_origin: &mut impl FnMut(String)) {
    push_origin(format!("https://{authority}"));
    for &port in ports {
        if port != 443 {
            push_origin(format!("https://{authority}:{port}"));
        }
    }
}

fn build_trusted_origins_and_rp_ids(
    active_cfg: Option<&FirewallConfig>,
    policy: &WebAuthnPolicy,
    extra_ports: &[u16],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push_origin = |origin: String| {
        let norm = origin.trim().trim_end_matches('/').to_owned();
        if let Some(rp_id) = extract_rp_id_from_origin(&norm)
            && !out.iter().any(|(_, o)| o.eq_ignore_ascii_case(&norm))
        {
            out.push((rp_id, norm));
        }
    };
    if has_explicit_expected_origins(active_cfg, policy) {
        if let Some(cfg) = active_cfg {
            for o in &cfg
                .cluster_shared
                .management_auth
                .web_portal
                .expected_origins
            {
                push_origin(o.clone());
            }
        } else {
            for o in &policy.expected_origins {
                push_origin(o.clone());
            }
        }
        return out;
    }

    push_origin(policy.expected_origin.clone());
    for o in &policy.expected_origins {
        push_origin(o.clone());
    }
    let mut ports = Vec::with_capacity(1 + extra_ports.len());
    let cfg_port = active_cfg.map_or(8443, |c| c.cluster_shared.management_auth.web_portal.port);
    if cfg_port != 0 {
        ports.push(cfg_port);
    }
    for &p in extra_ports {
        if p != 0 && !ports.contains(&p) {
            ports.push(p);
        }
    }
    for builtin in ["firewall.local", "localhost", "127.0.0.1", "[::1]"] {
        push_host_origins(builtin, &ports, &mut push_origin);
    }
    for local_host in collect_dynamic_local_hosts() {
        push_host_origins(&local_host, &ports, &mut push_origin);
    }
    #[cfg(not(feature = "appliance-release"))]
    if let Ok(raw_extra) = std::env::var("FW_DEV_EXTRA_ORIGINS") {
        for item in raw_extra.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                push_origin(trimmed.to_owned());
            }
        }
    }
    if let Some(cfg) = active_cfg {
        let host = cfg.node_local.hostname.trim();
        if is_valid_dns_hostname(host) {
            push_host_origins(host, &ports, &mut push_origin);
        }
    }
    out
}

fn trusted_origin_strings(
    active_cfg: Option<&FirewallConfig>,
    policy: &WebAuthnPolicy,
    extra_ports: &[u16],
) -> Vec<String> {
    build_trusted_origins_and_rp_ids(active_cfg, policy, extra_ports)
        .into_iter()
        .map(|(_, o)| o)
        .collect()
}

fn resolve_trusted_rp_and_origin(
    req: &HttpRequest,
    active_cfg: Option<&FirewallConfig>,
    policy: &WebAuthnPolicy,
    extra_ports: &[u16],
) -> Result<(String, String), HttpResponse> {
    let Some(raw_host) = header_ci(&req.headers, "host").map(str::trim) else {
        if has_explicit_expected_origins(active_cfg, policy) || cfg!(feature = "appliance-release")
        {
            return Err(HttpResponse::json(
                400,
                &serde_json::json!({"error": "missing Host header"}),
            ));
        }
        return Ok((policy.rp_id.clone(), policy.expected_origin.clone()));
    };
    if raw_host.is_empty()
        || raw_host.len() > 253
        || raw_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b'\\')
    {
        return Err(HttpResponse::json(
            400,
            &serde_json::json!({"error": "invalid Host header"}),
        ));
    }
    let candidate_origin = format!("https://{raw_host}");
    let allowlist = build_trusted_origins_and_rp_ids(active_cfg, policy, extra_ports);
    if let Some((rp_id, origin)) = allowlist
        .into_iter()
        .find(|(_, allowed)| allowed.eq_ignore_ascii_case(&candidate_origin))
    {
        return Ok((rp_id, origin));
    }
    Err(HttpResponse::json(
        400,
        &serde_json::json!({"error": "untrusted Host header (not in expected_origins)"}),
    ))
}

fn check_preauth_origin(
    req: &HttpRequest,
    active_cfg: Option<&FirewallConfig>,
    policy: &WebAuthnPolicy,
    extra_ports: &[u16],
) -> bool {
    let allowed = trusted_origin_strings(active_cfg, policy, extra_ports);
    validate_preauth_same_origin_with_origins(
        header_ci(&req.headers, "sec-fetch-site"),
        header_ci(&req.headers, "origin"),
        header_ci(&req.headers, "host"),
        &allowed,
    )
}

fn collect_trusted_ports(
    dual_bind: &DualBindListenerManager,
    pending_web_port: Option<u16>,
) -> Vec<u16> {
    let mut ports = dual_bind.active_ports();
    if let Some(p) = pending_web_port
        && p != 0
        && !ports.contains(&p)
    {
        ports.push(p);
    }
    ports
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
    if !mgmt.zero_password_after_oobe {
        return false;
    }
    if auth.user_role(username) == Some(AdminRole::BreakGlass) {
        return false;
    }
    auth.user_has_webauthn(username)
}

fn requires_four_eyes_for_stage(
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    auth: &AuthManager,
    role: AdminRole,
) -> bool {
    if role == AdminRole::BreakGlass {
        return false;
    }
    auth.authenticatable_approver_count(active_cfg, overlay) >= 2
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortTransition {
    /// Открыть временный Dual-Bind слушатель (`dual_port_during_commit_confirm: true`).
    DualBind(u16),
    /// Немедленно перепривязать primary на новый порт при `stage`/`approve` (`dual_port_during_commit_confirm: false`).
    StageRebindPrimary(u16),
    /// Перепривязать primary после `confirm`/`rollback` (без отката политики при ошибке).
    PostCommitRebindPrimary(u16),
}

fn compute_port_transition(
    prev_cfg: Option<&FirewallConfig>,
    candidate_cfg: &FirewallConfig,
    active_primary_port: Option<u16>,
) -> Option<PortTransition> {
    let mgmt = &candidate_cfg.cluster_shared.management_auth;
    let prev_port = active_primary_port
        .filter(|&p| p != 0)
        .or_else(|| prev_cfg.map(|c| c.cluster_shared.management_auth.web_portal.port))
        .unwrap_or(8443);
    let cand_port = mgmt.web_portal.port;
    if cand_port == 0 || cand_port == prev_port {
        return None;
    }
    if mgmt.dual_port_during_commit_confirm {
        Some(PortTransition::DualBind(cand_port))
    } else if active_primary_port.is_some() {
        Some(PortTransition::StageRebindPrimary(cand_port))
    } else {
        None
    }
}

fn check_mtls_cn_match(mtls: Option<&PresentedMtlsIdentity>, username: &str) -> bool {
    match mtls {
        Some(m) => match m.common_name.as_deref() {
            Some(cn) => cn == username,
            // В боевом режиме (`handle_connection_ext`) `common_name` всегда заполнен из X.509;
            // `None` встречается только в синхронном test helper `handle_http_request_with_mtls`.
            None => !cfg!(feature = "appliance-release"),
        },
        None => true,
    }
}

fn check_strict_mtls_for_preauth(
    active_cfg: Option<&FirewallConfig>,
    role: Option<AdminRole>,
    username: &str,
    mtls: Option<&PresentedMtlsIdentity>,
) -> bool {
    if !check_mtls_cn_match(mtls, username) {
        return false;
    }
    if role == Some(AdminRole::BreakGlass) {
        return true;
    }
    if let Some(cfg) = active_cfg
        && cfg.cluster_shared.management_auth.web_portal.auth_profile
            == WebAuthProfile::StrictMtlsFido2
        && mtls.is_none()
    {
        return false;
    }
    true
}

fn check_login_user_policy(
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    username: &str,
    client_ip: IpAddr,
) -> bool {
    if let Some(ov) = overlay
        && ov.is_subject_revoked(username)
    {
        return false;
    }
    if let Some(cfg) = active_cfg
        && let Some(u) = cfg
            .cluster_shared
            .management_auth
            .users
            .iter()
            .find(|u| u.id == username)
    {
        if !u.enabled {
            return false;
        }
        if !u.allowed_channels.is_empty()
            && !u
                .allowed_channels
                .contains(&firewall_config::AuthChannel::Web)
            && !u
                .allowed_channels
                .contains(&firewall_config::AuthChannel::Api)
        {
            return false;
        }
        if !u.allowed_source_cidrs.is_empty()
            && !u
                .allowed_source_cidrs
                .iter()
                .any(|c| c.contains(&client_ip))
        {
            return false;
        }
    }
    true
}

fn check_strict_mtls_policy(
    active_cfg: Option<&FirewallConfig>,
    sess: &ActiveSession,
    mtls: Option<&PresentedMtlsIdentity>,
) -> Result<(), HttpResponse> {
    // Даже вне StrictMtlsFido2: если клиентский сертификат предъявлен с CN, он обязан совпадать с sess.username!
    if let Some(presented) = mtls
        && let Some(cn) = presented.common_name.as_deref()
        && cn != sess.username
    {
        return Err(HttpResponse::json(
            403,
            &serde_json::json!({"error": "CN клиентского mTLS-сертификата не совпадает с владельцем сессии"}),
        ));
    }
    if sess.role == AdminRole::BreakGlass {
        return Ok(());
    }
    if let Some(cfg) = active_cfg
        && cfg.cluster_shared.management_auth.web_portal.auth_profile
            == WebAuthProfile::StrictMtlsFido2
    {
        let Some(presented) = mtls else {
            return Err(HttpResponse::json(
                403,
                &serde_json::json!({"error": "StrictMtlsFido2 требует клиентский mTLS-сертификат"}),
            ));
        };
        let Some(bound_x5t) = sess.bound_x5t_s256.as_deref() else {
            return Err(HttpResponse::json(
                403,
                &serde_json::json!({"error": "StrictMtlsFido2 отклоняет сессию без привязки x5t#S256"}),
            ));
        };
        if !bool::from(bound_x5t.as_bytes().ct_eq(presented.x5t_s256.as_bytes())) {
            return Err(HttpResponse::json(
                403,
                &serde_json::json!({"error": "несовпадение x5t#S256 клиентского сертификата с сессией"}),
            ));
        }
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
    extra_ports: &[u16],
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
            let (_rp_id, trusted_origin) =
                resolve_trusted_rp_and_origin(req, active_cfg, &auth.webauthn_policy, extra_ports)
                    .map_err(|_| {
                        HttpResponse::json(
                            401,
                            &serde_json::json!({"error": "DPoP: недоверенный заголовок Host"}),
                        )
                    })?;
            let (clean_dpop_path, _) = split_path_and_query(&req.path);
            let expected_htu = format!("{trusted_origin}{clean_dpop_path}");
            let token_for_ath = if let Some(auth_hdr) = header_ci(&req.headers, "authorization")
                .and_then(|v| v.strip_prefix("DPoP ").or_else(|| v.strip_prefix("dpop ")))
            {
                let matches_sid = bool::from(auth_hdr.as_bytes().ct_eq(sess.session_id.as_bytes()));
                let matches_csrf =
                    bool::from(auth_hdr.as_bytes().ct_eq(sess.csrf_token.as_bytes()));
                if !matches_sid && !matches_csrf {
                    return Err(HttpResponse::json(
                        401,
                        &serde_json::json!({"error": "DPoP: токен Authorization не соответствует активной сессии"}),
                    ));
                }
                auth_hdr
            } else {
                sess.session_id.as_str()
            };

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

fn handle_dbsc_endpoint<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    sess: &ActiveSession,
    mtls: Option<&PresentedMtlsIdentity>,
    active_cfg: Option<&FirewallConfig>,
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
            if sess.role != AdminRole::BreakGlass
                && active_cfg.is_some_and(|c| {
                    c.cluster_shared.management_auth.web_portal.auth_profile
                        == WebAuthProfile::StrictMtlsFido2
                })
                && bound_x5t.is_none()
            {
                return Some(HttpResponse::json(
                    403,
                    &serde_json::json!({"error": "DBSC register в StrictMtlsFido2 требует привязку x5t#S256"}),
                ));
            }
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
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ha/status.json"));
    let raw = fs::read(path).ok()?;
    let parsed: HaStatusSnapshotFile = serde_json::from_slice(&raw).ok()?;
    Some((parsed.state, parsed.read_only))
}

fn is_mutating_config_route(method_upper: &str, path: &str) -> bool {
    if method_upper == "DELETE"
        && (path.starts_with("/api/v1/auth/users/") || path.starts_with("/api/v1/drafts/"))
    {
        return true;
    }
    if method_upper == "POST"
        && path.starts_with("/api/v1/revisions/")
        && (path.ends_with("/stage-restore") || path.ends_with("/mark-golden"))
    {
        return true;
    }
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
            | "/api/v1/policy/unrevoke"
            | "/api/v1/drafts"
            | "/api/v1/drafts/propose"
            | "/api/v1/drafts/approve"
            | "/api/v1/drafts/reject"
            | "/api/v1/auth/users"
            | "/api/v1/auth/users/delete"
            | "/api/v1/auth/webauthn/credentials/delete"
            | "/api/v1/auth/mtls/issue"
            | "/api/v1/backup/restore"
            | "/api/v1/secrets"
            | "/api/v1/secrets/delete"
    )
}

fn p2_mode_str(mode: P2EnforcementMode) -> &'static str {
    match mode {
        P2EnforcementMode::Disabled => "disabled",
        P2EnforcementMode::Opportunistic => "opportunistic",
        P2EnforcementMode::Required => "required",
    }
}

fn wrap_b64_as_pem(label: &str, b64: &str) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn read_json_file_optional(env_var: &str, default_path: &str) -> Option<serde_json::Value> {
    let path = std::env::var_os(env_var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default_path));
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    serde_json::from_slice::<serde_json::Value>(&raw).ok()
}

#[allow(clippy::too_many_arguments)]
fn verify_step_up_fido2<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    username: &str,
    active_cfg: Option<&FirewallConfig>,
    extra_ports: &[u16],
    expected_action_digest_hex: &str,
    assertion: Option<&WebAuthnAssertionInput>,
    now_unix: u64,
) -> Result<(), String> {
    let Some(inp) = assertion else {
        return Err(
            "требуется криптографическое подтверждение WebAuthn step_up_assertion (FIDO2)"
                .to_owned(),
        );
    };
    let (rp_id, origin) =
        resolve_trusted_rp_and_origin(req, active_cfg, &st.auth.webauthn_policy, extra_ports)
            .map_err(|_| "недоверенный заголовок Host для Step-Up FIDO2".to_owned())?;
    st.auth.verify_webauthn_step_up(
        username,
        inp,
        Some(expected_action_digest_hex),
        Some((rp_id.as_str(), origin.as_str())),
        now_unix,
    )?;
    if let Some(p) = &st.auth_store_path {
        let _ = st.auth.save_to_disk(p);
    }
    Ok(())
}

enum StateAccess<'a, B: ControlPlaneBackend> {
    Exclusive(&'a mut ApiServerState<B>),
    Shared(&'a Mutex<ApiServerState<B>>),
}

impl<B: ControlPlaneBackend> StateAccess<'_, B> {
    async fn with_ref<R>(&self, f: impl FnOnce(&ApiServerState<B>) -> R) -> R {
        match self {
            Self::Exclusive(st) => f(st),
            Self::Shared(mtx) => {
                let guard = mtx.lock().await;
                f(&guard)
            }
        }
    }

    async fn with_mut<R>(&mut self, f: impl FnOnce(&mut ApiServerState<B>) -> R) -> R {
        match self {
            Self::Exclusive(st) => f(st),
            Self::Shared(mtx) => {
                let mut guard = mtx.lock().await;
                f(&mut guard)
            }
        }
    }
}

fn block_on_sync_route<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> HttpResponse {
    let run_on_fresh_rt = |st_ref: &mut ApiServerState<B>| -> HttpResponse {
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(async move {
                let mut access = StateAccess::Exclusive(st_ref);
                route_http_request(&mut access, req, client_ip, mtls, now_unix)
                    .await
                    .0
            }),
            Err(e) => HttpResponse::json(
                500,
                &serde_json::json!({"error": format!("failed to build sync runtime: {e}")}),
            ),
        }
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            let handle = s.spawn(|| run_on_fresh_rt(st));
            handle.join().unwrap_or_else(|_| {
                HttpResponse::json(
                    500,
                    &serde_json::json!({"error": "sync route worker panicked"}),
                )
            })
        })
    } else {
        run_on_fresh_rt(st)
    }
}

pub fn handle_http_request<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    now_unix: u64,
) -> HttpResponse {
    handle_http_request_with_mtls(st, req, client_ip, None, now_unix)
}

pub fn handle_http_request_with_mtls<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    presented_x5t_s256: Option<&str>,
    now_unix: u64,
) -> HttpResponse {
    let mtls = presented_x5t_s256.map(|x| PresentedMtlsIdentity {
        common_name: None,
        x5t_s256: x.to_owned(),
    });
    handle_http_request_with_mtls_identity(st, req, client_ip, mtls.as_ref(), now_unix)
}

pub fn handle_http_request_with_mtls_identity<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> HttpResponse {
    block_on_sync_route(st, req, client_ip, mtls, now_unix)
}

/// Загружает диагностический кадр (`NFLOG` L3/L4 или готовый Ethernet L2+L3+L4) в `HeadersOnlyPcapRing`,
/// нормализуя метку времени из микросекунд в секунды и добавляя синтетический 14-байтный заголовок Ethernet II
/// для сырых L3-пакетов IPv4/IPv6.
pub fn ingest_captured_diag_frame(pcap_ring: &mut HeadersOnlyPcapRing, ts_raw: u64, raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    let ts_sec = if ts_raw > 100_000_000_000 {
        ts_raw / 1_000_000
    } else {
        ts_raw
    };
    if raw.len() >= 14
        && matches!(&raw[12..14], [0x08, 0x00] | [0x86, 0xdd])
        && pcap_ring.push_frame(raw, ts_sec).is_ok()
    {
        return;
    }
    let ethertype = match raw[0] >> 4 {
        4 if raw.len() >= 20 => Some([0x08u8, 0x00u8]),
        6 if raw.len() >= 40 => Some([0x86u8, 0xddu8]),
        _ => None,
    };
    if let Some(et) = ethertype {
        let mut eth_frame = Vec::with_capacity(14 + raw.len());
        eth_frame.extend_from_slice(&[0u8; 12]);
        eth_frame.extend_from_slice(&et);
        eth_frame.extend_from_slice(raw);
        let _ = pcap_ring.push_frame(&eth_frame, ts_sec);
    } else {
        let _ = pcap_ring.push_frame(raw, ts_sec);
    }
}

async fn drain_backend_diag<B: ControlPlaneBackend>(
    backend: &B,
    state: &mut StateAccess<'_, B>,
) -> Result<DiagTelemetryDto, BackendError> {
    let dto = backend.drain_diag_telemetry().await?;
    if !dto.captured_frames.is_empty() {
        state
            .with_mut(|st| {
                for (ts_us, frame) in &dto.captured_frames {
                    ingest_captured_diag_frame(&mut st.pcap_ring, *ts_us, frame);
                }
            })
            .await;
    }
    Ok(dto)
}

async fn drain_backend_pcap_only<B: ControlPlaneBackend>(
    backend: &B,
    state: &mut StateAccess<'_, B>,
) -> Result<DiagTelemetryDto, BackendError> {
    let dto = backend.drain_pcap_frames().await?;
    if !dto.captured_frames.is_empty() {
        state
            .with_mut(|st| {
                for (ts_us, frame) in &dto.captured_frames {
                    ingest_captured_diag_frame(&mut st.pcap_ring, *ts_us, frame);
                }
            })
            .await;
    }
    Ok(dto)
}

/// Единый асинхронный HTTP-роутер `firewall-api`, работающий поверх трейта `ControlPlaneBackend`
/// без дублирования между `InProcessBackend` и `AgentRpcBackend` и без удержания `Mutex` через `.await`.
async fn route_http_request<B: ControlPlaneBackend>(
    state: &mut StateAccess<'_, B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    now_unix: u64,
) -> (HttpResponse, Option<PortTransition>) {
    // 1. Статический SPA (`GET /`, `/app.js`, `/styles.css`) без внешних CDN (`UI-01`)
    if req.method.eq_ignore_ascii_case("GET") {
        let ui_dir = state.with_ref(|st| st.ui_dist_dir.clone()).await;
        if let Some(static_resp) = try_serve_static_route(&ui_dir, &req.path) {
            return (static_resp, None);
        }
        // 1a. Pre-auth статус первичной инициализации OOBE (только булев флаг без утечки конфигурации)
        if req.path == "/api/v1/auth/bootstrap/status" {
            if !validate_read_sec_fetch(header_ci(&req.headers, "sec-fetch-site")) {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "cross-site read denied"}),
                    ),
                    None,
                );
            }
            let bootstrap_required = state.with_ref(|st| !st.auth.is_bootstrapped()).await;
            return (
                HttpResponse::json(
                    200,
                    &serde_json::json!({ "bootstrap_required": bootstrap_required }),
                ),
                None,
            );
        }
    }

    let backend = state.with_ref(|st| st.backend.clone()).await;

    // 1b. OpenID SSF Push Receiver (`POST /api/v1/ssf/events`, RFC 8935):
    // аутентификация выполняется по криптографической подписи SET JWS (`Ed25519`) в `firewall-agent`,
    // с немедленным отзывом веб-сессий и SSE-стримов отозванных субъектов!
    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/ssf/events" {
        if state
            .with_ref(|st| st.rate_limiter.is_blocked(client_ip, now_unix))
            .await
        {
            return (
                HttpResponse::json(
                    429,
                    &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                ),
                None,
            );
        }
        if req.body.is_empty() || req.body.len() > 256 * 1024 {
            return (
                HttpResponse::json(
                    400,
                    &serde_json::json!({"error": "SSF payload empty or exceeds 256 KiB"}),
                ),
                None,
            );
        }
        let Ok(body_text) = std::str::from_utf8(&req.body) else {
            return (
                HttpResponse::json(
                    400,
                    &serde_json::json!({"error": "invalid UTF-8 SSF payload"}),
                ),
                None,
            );
        };
        match backend
            .ingest_ssf_poll(body_text.to_owned(), None, None)
            .await
        {
            Ok(revoked) => {
                let mut sessions_killed = 0usize;
                let mut streams_killed = 0usize;
                state
                    .with_mut(|st| {
                        for sub in &revoked {
                            sessions_killed += st.auth.revoke_user_sessions(sub);
                            streams_killed += st.stream_registry.terminate_user(sub);
                        }
                        if !revoked.is_empty() {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "ssf_session_revoked",
                                "ssf_push",
                                &serde_json::json!({
                                    "revoked_subjects": revoked,
                                    "sessions_killed": sessions_killed,
                                    "streams_killed": streams_killed,
                                }),
                            );
                        }
                    })
                    .await;
                return (
                    HttpResponse::json(
                        202,
                        &serde_json::json!({
                            "status": "accepted",
                            "revoked_subjects": revoked,
                            "sessions_killed": sessions_killed,
                            "streams_killed": streams_killed,
                        }),
                    ),
                    None,
                );
            }
            Err(err) => {
                state
                    .with_mut(|st| {
                        st.rate_limiter.record_failure(client_ip, now_unix);
                    })
                    .await;
                return (err.into_http_response(), None);
            }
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
        let (preauth_cfg, preauth_overlay) = if req.path != "/api/v1/auth/bootstrap" {
            match backend.fetch_policy_view().await {
                Ok(v) => (v.active_config, Some(v.revocation_overlay)),
                Err(err) => return (err.into_http_response(), None),
            }
        } else {
            (
                backend
                    .fetch_policy_view()
                    .await
                    .ok()
                    .and_then(|v| v.active_config),
                None,
            )
        };
        let preauth_extra_ports = match state
            .with_mut(|st| {
                if req.path != "/api/v1/auth/bootstrap"
                    && let Some(cfg) = preauth_cfg.as_ref()
                {
                    st.auth.sync_from_firewall_config(cfg);
                }
                let ports = collect_trusted_ports(&st.dual_bind, None);
                if !check_preauth_origin(
                    req,
                    preauth_cfg.as_ref(),
                    &st.auth.webauthn_policy,
                    &ports,
                ) {
                    return Err(HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "cross-site auth denied"}),
                    ));
                }
                Ok(ports)
            })
            .await
        {
            Ok(ports) => ports,
            Err(resp) => return (resp, None),
        };

        // Выносим ресурсоёмкий PBKDF2 (210_000 итераций) в `spawn_blocking` без удержания `Mutex`!
        if req.path == "/api/v1/auth/bootstrap" {
            if state
                .with_ref(|st| st.rate_limiter.is_blocked(client_ip, now_unix))
                .await
            {
                return (
                    HttpResponse::json(
                        429,
                        &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                    ),
                    None,
                );
            }
            let Ok(body) = serde_json::from_slice::<BootstrapReq>(&req.body) else {
                state
                    .with_mut(|st| st.rate_limiter.record_failure(client_ip, now_unix))
                    .await;
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let token_ok = state
                .with_mut(|st| {
                    if st.auth.verify_bootstrap_token_only(&body.token).is_err() {
                        st.rate_limiter.record_failure(client_ip, now_unix);
                        false
                    } else {
                        true
                    }
                })
                .await;
            if !token_ok {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": "bootstrap rejected"})),
                    None,
                );
            }
            let pass_owned = body.new_password.clone();
            let derived =
                tokio::task::spawn_blocking(move || AuthManager::derive_password_hash(&pass_owned))
                    .await;
            let Ok(Ok((salt, hash))) = derived else {
                state
                    .with_mut(|st| st.rate_limiter.record_failure(client_ip, now_unix))
                    .await;
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": "bootstrap rejected"})),
                    None,
                );
            };
            let resp = state
                .with_mut(|st| {
                    let token_path = st.bootstrap_token_file.clone();
                    match st.auth.complete_bootstrap_prehashed(
                        &body.token,
                        salt,
                        hash,
                        token_path.as_deref(),
                    ) {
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
                                "otpauth://totp/RustFirewall:admin?secret={totp_b32}&issuer=RustFirewall&algorithm=SHA1&digits=6&period=30"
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
                            HttpResponse::json(
                                403,
                                &serde_json::json!({"error": "bootstrap rejected"}),
                            )
                        }
                    }
                })
                .await;
            return (resp, None);
        }

        if req.path == "/api/v1/auth/login" {
            // Проверка rate-limiter строго ДО парсинга JSON (`429` раньше `400`).
            if state
                .with_ref(|st| st.rate_limiter.is_blocked(client_ip, now_unix))
                .await
            {
                return (
                    HttpResponse::json(
                        429,
                        &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
                    ),
                    None,
                );
            }
            let Ok(body) = serde_json::from_slice::<LoginReq>(&req.body) else {
                state
                    .with_mut(|st| st.rate_limiter.record_failure(client_ip, now_unix))
                    .await;
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let pre_check = state
                .with_mut(|st| {
                    let role = st.auth.user_role(&body.username);
                    if !check_strict_mtls_for_preauth(
                        preauth_cfg.as_ref(),
                        role,
                        &body.username,
                        mtls,
                    ) || !check_login_user_policy(
                        preauth_cfg.as_ref(),
                        preauth_overlay.as_ref(),
                        &body.username,
                        client_ip,
                    ) {
                        st.rate_limiter.record_failure(client_ip, now_unix);
                        return Err(HttpResponse::json(
                            401,
                            &serde_json::json!({"error": "authentication failed"}),
                        ));
                    }
                    Ok(st.auth.prepare_pbkdf2_verify(&body.username))
                })
                .await;
            let (salt, expected_hash, account_exists) = match pre_check {
                Ok(v) => v,
                Err(resp) => return (resp, None),
            };
            let pass_owned = body.password.clone();
            let pbkdf_ok = tokio::task::spawn_blocking(move || {
                AuthManager::verify_pbkdf2_raw(&salt, &expected_hash, &pass_owned)
            })
            .await
            .unwrap_or(false)
                && account_exists;

            let resp = state
                .with_mut(|st| {
                    if password_login_blocked_after_oobe(
                        preauth_cfg.as_ref(),
                        &st.auth,
                        &body.username,
                    ) {
                        return HttpResponse::json(
                            403,
                            &serde_json::json!({"error": "password login disabled after FIDO2 enrollment"}),
                        );
                    }
                    let presented_x5t = mtls.map(|m| m.x5t_s256.clone());
                    match st.auth.finish_login_mfa_preverified(
                        &body.username,
                        pbkdf_ok,
                        &body.totp_code,
                        presented_x5t,
                        now_unix,
                    ) {
                        Ok(sess) => {
                            st.rate_limiter.clear_bucket(client_ip);
                            if let Some(p) = &st.auth_store_path {
                                let _ = st.auth.save_to_disk(p);
                            }
                            let dpop_mode = preauth_cfg.as_ref().map_or("disabled", |c| {
                                p2_mode_str(c.cluster_shared.management_auth.dpop_p2_mode)
                            });
                            let dbsc_mode = preauth_cfg.as_ref().map_or("disabled", |c| {
                                p2_mode_str(c.cluster_shared.management_auth.dbsc_p2_mode)
                            });
                            let mut resp = HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "csrf_token": sess.csrf_token,
                                    "username": sess.username,
                                    "dpop_mode": dpop_mode,
                                    "dbsc_mode": dbsc_mode,
                                }),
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
                                preauth_cfg.as_ref(),
                                &sess.session_id,
                                &mut resp,
                                now_unix,
                            );
                            resp
                        }
                        Err(_) => {
                            st.rate_limiter.record_failure(client_ip, now_unix);
                            HttpResponse::json(
                                401,
                                &serde_json::json!({"error": "authentication failed"}),
                            )
                        }
                    }
                })
                .await;
            return (resp, None);
        }

        let resp = state
            .with_mut(|st| {
                handle_preauth_post(
                    st,
                    req,
                    client_ip,
                    mtls,
                    preauth_cfg.as_ref(),
                    preauth_overlay.as_ref(),
                    &preauth_extra_ports,
                    now_unix,
                )
            })
            .await;
        return (resp, None);
    }

    // 3. Авторизованная зона: `__Host-session` + Double CSRF + StrictMtlsFido2 + DBSC/DPoP + RBAC
    let view = match backend.fetch_policy_view().await {
        Ok(v) => v,
        Err(err) => return (err.into_http_response(), None),
    };

    let (mut sess, extra_ports) = match state
        .with_mut(|st| {
            if let Some(cfg) = view.active_config.as_ref() {
                st.auth.sync_from_firewall_config(cfg);
            }
            let ports = collect_trusted_ports(&st.dual_bind, view.pending_web_port);
            match authenticate_and_check_csrf(
                st,
                req,
                mtls,
                view.active_config.as_ref(),
                &ports,
                now_unix,
            ) {
                Ok(s) => Ok((s, ports)),
                Err(resp) => Err(resp),
            }
        })
        .await
    {
        Ok(pair) => pair,
        Err(resp) => return (resp, None),
    };

    if req.method.eq_ignore_ascii_case("POST") && req.path == "/api/v1/auth/logout" {
        let resp = state
            .with_mut(|st| handle_logout(st, &sess.session_id))
            .await;
        return (resp, None);
    }

    if let Err(resp) = check_strict_mtls_policy(view.active_config.as_ref(), &sess, mtls) {
        return (resp, None);
    }
    let method_upper = req.method.to_ascii_uppercase();
    let (clean_path, query_str) = split_path_and_query(&req.path);
    if let Err(resp) = state
        .with_mut(|st| {
            enforce_p2_dbsc_and_dpop(
                &mut st.auth,
                req,
                &mut sess,
                mtls,
                view.active_config.as_ref(),
                &extra_ports,
                now_unix,
            )
        })
        .await
    {
        return (resp, None);
    }
    if let Err(resp) = check_endpoint_rbac(
        &method_upper,
        clean_path,
        &sess,
        client_ip,
        view.active_config.as_ref(),
        &view.revocation_overlay,
    ) {
        return (resp, None);
    }
    if let Some(dbsc_resp) = state
        .with_mut(|st| {
            handle_dbsc_endpoint(st, req, &sess, mtls, view.active_config.as_ref(), now_unix)
        })
        .await
    {
        return (dbsc_resp, None);
    }

    if is_mutating_config_route(&method_upper, clean_path)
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

    if method_upper == "POST" && clean_path == "/api/v1/auth/webauthn/register" {
        let resp = handle_webauthn_register(
            state,
            req,
            client_ip,
            &sess.username,
            view.active_config.as_ref(),
            &extra_ports,
            now_unix,
        )
        .await;
        return (resp, None);
    }

    if method_upper == "DELETE"
        && let Some(target_user) = clean_path.strip_prefix("/api/v1/auth/users/")
        && !target_user.is_empty()
        && !target_user.contains('/')
    {
        let resp = state
            .with_mut(|st| {
                handle_delete_admin_user(
                    st,
                    &sess.username,
                    sess.role,
                    target_user,
                    view.active_config.as_ref(),
                    Some(&view.revocation_overlay),
                    now_unix,
                )
            })
            .await;
        return (resp, None);
    }

    if method_upper == "GET"
        && let Some(raw_draft_id) = clean_path.strip_prefix("/api/v1/drafts/")
        && !raw_draft_id.is_empty()
        && !raw_draft_id.contains('/')
    {
        let resp = match backend.get_draft(raw_draft_id.to_owned()).await {
            Ok(draft) => HttpResponse::json(200, &draft),
            Err(err) => err.into_http_response(),
        };
        return (resp, None);
    }

    if method_upper == "DELETE"
        && let Some(raw_draft_id) = clean_path.strip_prefix("/api/v1/drafts/")
        && !raw_draft_id.is_empty()
        && !raw_draft_id.contains('/')
    {
        let resp = match backend.delete_draft(raw_draft_id.to_owned()).await {
            Ok(()) => {
                state
                    .with_mut(|st| {
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "draft_deleted",
                            &sess.username,
                            &serde_json::json!({ "draft_id": raw_draft_id }),
                        );
                    })
                    .await;
                HttpResponse::json(
                    200,
                    &serde_json::json!({ "deleted": true, "draft_id": raw_draft_id }),
                )
            }
            Err(err) => err.into_http_response(),
        };
        return (resp, None);
    }

    if method_upper == "GET"
        && let Some(raw_rev) = clean_path.strip_prefix("/api/v1/revisions/")
        && !raw_rev.is_empty()
        && !raw_rev.contains('/')
    {
        let Ok(rev_id) = raw_rev.parse::<u64>() else {
            return (
                HttpResponse::json(400, &serde_json::json!({"error": "invalid revision id"})),
                None,
            );
        };
        let resp = match backend.get_revision_config(rev_id).await {
            Ok(cfg) => {
                HttpResponse::json(200, &serde_json::json!({ "rev_id": rev_id, "config": cfg }))
            }
            Err(err) => err.into_http_response(),
        };
        return (resp, None);
    }

    if method_upper == "POST"
        && let Some(rest) = clean_path.strip_prefix("/api/v1/revisions/")
        && let Some(raw_rev) = rest.strip_suffix("/stage-restore")
        && !raw_rev.is_empty()
        && !raw_rev.contains('/')
    {
        let Ok(rev_id) = raw_rev.parse::<u64>() else {
            return (
                HttpResponse::json(400, &serde_json::json!({"error": "invalid revision id"})),
                None,
            );
        };
        let need_four_eyes = state
            .with_ref(|st| {
                requires_four_eyes_for_stage(
                    view.active_config.as_ref(),
                    Some(&view.revocation_overlay),
                    &st.auth,
                    sess.role,
                )
            })
            .await;
        if need_four_eyes {
            return (
                HttpResponse::json(
                    403,
                    &serde_json::json!({"error": "four-eyes approval required: загрузите ревизию в черновик и проведите через Four-Eyes"}),
                ),
                None,
            );
        }
        let restore_req = if req.body.iter().all(|b| b.is_ascii_whitespace()) {
            StageRestoreRevisionReq::default()
        } else {
            match serde_json::from_slice::<StageRestoreRevisionReq>(&req.body) {
                Ok(r) => r,
                Err(_) => {
                    return (
                        HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                        None,
                    );
                }
            }
        };
        let cfg = match backend.get_revision_config(rev_id).await {
            Ok(c) => c,
            Err(err) => return (err.into_http_response(), None),
        };
        let primary_port = state
            .with_ref(|st| st.dual_bind.active_primary_port())
            .await;
        let port_tx = compute_port_transition(view.active_config.as_ref(), &cfg, primary_port);
        match backend
            .stage_commit_confirm(
                Box::new(cfg),
                view.active_rev_id,
                Some(client_ip),
                restore_req.confirm_ttl_secs.clamp(30, 3600),
            )
            .await
        {
            Ok(outcome) => {
                state
                    .with_mut(|st| {
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "revision_restore_staged",
                            &sess.username,
                            &serde_json::json!({
                                "restored_from_rev_id": rev_id,
                                "candidate_rev_id": outcome.candidate_rev_id,
                            }),
                        );
                        let _ = st.sse_tx.send(
                            serde_json::json!({
                                "event": "policy_staged",
                                "candidate_rev_id": outcome.candidate_rev_id,
                            })
                            .to_string(),
                        );
                    })
                    .await;
                return (HttpResponse::json(200, &outcome), port_tx);
            }
            Err(err) => return (err.into_http_response(), None),
        }
    }

    if method_upper == "POST"
        && let Some(rest) = clean_path.strip_prefix("/api/v1/revisions/")
        && let Some(raw_rev) = rest.strip_suffix("/mark-golden")
        && !raw_rev.is_empty()
        && !raw_rev.contains('/')
    {
        let Ok(rev_id) = raw_rev.parse::<u64>() else {
            return (
                HttpResponse::json(400, &serde_json::json!({"error": "invalid revision id"})),
                None,
            );
        };
        match backend.mark_golden_revision(rev_id).await {
            Ok(()) => {
                state
                    .with_mut(|st| {
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "revision_marked_golden",
                            &sess.username,
                            &serde_json::json!({ "rev_id": rev_id }),
                        );
                    })
                    .await;
                return (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({ "rev_id": rev_id, "marked_as_golden": true }),
                    ),
                    None,
                );
            }
            Err(err) => return (err.into_http_response(), None),
        }
    }

    match (method_upper.as_str(), clean_path) {
        ("GET", "/api/v1/auth/users") => {
            let resp = state
                .with_ref(|st| {
                    let users = st.auth.list_users();
                    let approvers = st.auth.authenticatable_approver_count(
                        view.active_config.as_ref(),
                        Some(&view.revocation_overlay),
                    );
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "users": users,
                            "authenticatable_approvers": approvers,
                            "four_eyes_active": approvers >= 2,
                        }),
                    )
                })
                .await;
            (resp, None)
        }
        ("POST", "/api/v1/auth/users") => (
            handle_provision_admin_user(
                state,
                &backend,
                req,
                &sess.username,
                sess.role,
                view.active_config.as_ref(),
                Some(&view.revocation_overlay),
                now_unix,
            )
            .await,
            None,
        ),
        ("POST", "/api/v1/auth/users/delete") => {
            let Ok(dreq) = serde_json::from_slice::<DeleteUserReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let resp = state
                .with_mut(|st| {
                    handle_delete_admin_user(
                        st,
                        &sess.username,
                        sess.role,
                        &dreq.username,
                        view.active_config.as_ref(),
                        Some(&view.revocation_overlay),
                        now_unix,
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/auth/webauthn/credentials") => {
            let can_manage = crate::auth::role_has_permission(sess.role, Permission::ManageAuth);
            let resp = state
                .with_ref(|st| {
                    let self_creds = st.auth.list_webauthn_credentials(Some(&sess.username));
                    let all_creds = can_manage.then(|| st.auth.list_webauthn_credentials(None));
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "username": sess.username,
                            "self_credentials": self_creds,
                            "all_credentials": all_creds,
                        }),
                    )
                })
                .await;
            (resp, None)
        }
        ("POST", "/api/v1/auth/webauthn/credentials/delete") => {
            let Ok(dreq) = parse_strict_json::<DeleteWebAuthnCredReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let target_user = dreq
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&sess.username)
                .to_owned();
            if target_user != sess.username
                && !crate::auth::role_has_permission(sess.role, Permission::ManageAuth)
            {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "удаление чужих FIDO2-ключей требует права ManageAuth"}),
                    ),
                    None,
                );
            }
            let resp = state
                .with_mut(|st| {
                    match st.auth.delete_webauthn_credential(
                        &target_user,
                        &dreq.credential_id_b64,
                        view.active_config.as_ref(),
                    ) {
                        Ok(()) => {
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
                                "webauthn_credential_deleted",
                                &sess.username,
                                &serde_json::json!({
                                    "target_user": target_user,
                                    "credential_id_b64": dreq.credential_id_b64,
                                }),
                            );
                            HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "deleted": true,
                                    "username": target_user,
                                    "credential_id_b64": dreq.credential_id_b64,
                                }),
                            )
                        }
                        Err(err) => HttpResponse::json(400, &serde_json::json!({"error": err})),
                    }
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/auth/mtls/ca.pem") => match backend.get_client_ca_cert_der().await {
            Ok(Some(der)) if !der.is_empty() => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
                let pem = wrap_b64_as_pem("CERTIFICATE", &b64);
                let fp_bytes = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
                let mut fp_hex = String::with_capacity(64);
                for b in fp_bytes.as_ref() {
                    let _ = std::fmt::Write::write_fmt(&mut fp_hex, format_args!("{b:02x}"));
                }
                (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "ca_cert_pem": pem,
                            "sha256_fingerprint_hex": fp_hex,
                        }),
                    ),
                    None,
                )
            }
            Ok(_) => (
                HttpResponse::json(
                    404,
                    &serde_json::json!({"error": "ManagementClientCa не инициализирован"}),
                ),
                None,
            ),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/auth/mtls/issue") => {
            let Ok(mreq) = parse_strict_json::<IssueMtlsCertReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let uname = mreq.username.trim().to_owned();
            let ttl_days = mreq.ttl_days.clamp(1, 825);
            let exists_and_enabled = state
                .with_ref(|st| st.auth.accounts.get(&uname).is_some_and(|acc| acc.enabled))
                .await;
            if !exists_and_enabled {
                return (
                    HttpResponse::json(
                        404,
                        &serde_json::json!({"error": "активный администратор не найден"}),
                    ),
                    None,
                );
            }
            let issued = match backend
                .issue_management_client_cert(uname.clone(), ttl_days, now_unix)
                .await
            {
                Ok(c) => c,
                Err(err) => return (err.into_http_response(), None),
            };
            let persist_err = state
                .with_mut(|st| {
                    st.auth.set_user_has_client_cert(&uname, true);
                    if let Some(p) = &st.auth_store_path
                        && let Err(e) = st.auth.save_to_disk(p)
                    {
                        return Some(format!("failed to persist auth store: {e}"));
                    }
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "mtls_client_cert_issued",
                        &sess.username,
                        &serde_json::json!({
                            "target_user": uname,
                            "serial_hex": issued.serial_hex,
                            "x5t_s256": issued.x5t_s256,
                            "ttl_days": ttl_days,
                        }),
                    );
                    None
                })
                .await;
            if let Some(err_msg) = persist_err {
                return (
                    HttpResponse::json(500, &serde_json::json!({"error": err_msg})),
                    None,
                );
            }
            let cert_pem = wrap_b64_as_pem("CERTIFICATE", &issued.cert_der_b64);
            let key_pem = wrap_b64_as_pem("PRIVATE KEY", issued.private_key_pkcs8_der_b64.as_str());
            (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "common_name": issued.common_name,
                        "serial_hex": issued.serial_hex,
                        "x5t_s256": issued.x5t_s256,
                        "not_before_unix": issued.not_before_unix,
                        "not_after_unix": issued.not_after_unix,
                        "cert_der_b64": issued.cert_der_b64,
                        "private_key_pkcs8_der_b64": issued.private_key_pkcs8_der_b64.as_str(),
                        "cert_pem": cert_pem,
                        "private_key_pem": key_pem,
                    }),
                ),
                None,
            )
        }
        ("GET", "/api/v1/status") => {
            let resp = state
                .with_ref(|st| build_status_response(st, &sess, &view, now_unix))
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/policy/active") => {
            let need_four_eyes = state
                .with_ref(|st| {
                    requires_four_eyes_for_stage(
                        view.active_config.as_ref(),
                        Some(&view.revocation_overlay),
                        &st.auth,
                        sess.role,
                    )
                })
                .await;
            (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "active_revision": view.active_rev_id.unwrap_or(0),
                        "has_active_config": view.active_config.is_some(),
                        "active_config": view.active_config,
                        "revocation_overlay": view.revocation_overlay,
                        "revoked_ct_labels_count": view.revoked_ct_labels_len,
                        "four_eyes_required": need_four_eyes,
                        "session_role": sess.role,
                        "session_has_mtls": mtls.is_some(),
                    }),
                ),
                None,
            )
        }
        ("POST", "/api/v1/policy/validate") => {
            let vreq = match parse_strict_json::<ValidatePolicyReq>(&req.body) {
                Ok(v) => v,
                Err(err_msg) => {
                    return (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "valid": false,
                                "parse_error": err_msg.to_string(),
                                "errors": [],
                                "shadowed_warnings": [],
                            }),
                        ),
                        None,
                    );
                }
            };
            let ctx = CompileContext {
                active_admin_source_ip: Some(client_ip),
                ..CompileContext::default()
            };
            match compile_policy(&vreq.config, &ctx) {
                Ok(cand_ir) => {
                    let host_ifaces = tokio::task::spawn_blocking(collect_host_sysfs_interfaces)
                        .await
                        .unwrap_or_default();
                    let host_warnings = collect_host_interface_warnings(&cand_ir, &host_ifaces);
                    let diff_opt = view
                        .active_config
                        .as_ref()
                        .and_then(|base_cfg| {
                            compile_policy(base_cfg, &CompileContext::default()).ok()
                        })
                        .map(|base_ir| {
                            compute_semantic_diff(&base_ir.rules, &cand_ir.rules, &cand_ir.objects)
                        });
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "valid": true,
                                "errors": [],
                                "shadowed_warnings": cand_ir.shadowed_warnings,
                                "host_warnings": host_warnings,
                                "diff": diff_opt,
                                "summary": {
                                    "interfaces": cand_ir.network.ordered_interfaces.len(),
                                    "routes": cand_ir.network.routes.len(),
                                    "zones": cand_ir.zones.len(),
                                    "rules": cand_ir.rules.len(),
                                    "dnat_rules": cand_ir.dnat_rules.len(),
                                    "snat_rules": cand_ir.snat_rules.len(),
                                    "address_sets": cand_ir.objects.address_sets.len(),
                                    "services": cand_ir.objects.services.len(),
                                },
                            }),
                        ),
                        None,
                    )
                }
                Err(errs) => {
                    let err_items: Vec<serde_json::Value> = errs
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "code": e.code.as_str(),
                                "path": e.path,
                                "message": e.message,
                            })
                        })
                        .collect();
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "valid": false,
                                "errors": err_items,
                                "shadowed_warnings": [],
                            }),
                        ),
                        None,
                    )
                }
            }
        }
        ("GET", "/api/v1/audit") => {
            if !matches!(
                sess.role,
                AdminRole::Superadmin
                    | AdminRole::SecurityAdmin
                    | AdminRole::SecurityAuditor
                    | AdminRole::BreakGlass
            ) {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({
                            "error": "доступ к каналу auth/audit разрешён только ролям superadmin, security_admin, security_auditor и break_glass"
                        }),
                    ),
                    None,
                );
            }
            let resp = state
                .with_ref(|st| {
                    let entries: Vec<serde_json::Value> = st
                        .audit
                        .recent_entries(200)
                        .into_iter()
                        .map(|rec| {
                            let payload_json =
                                serde_json::from_slice::<serde_json::Value>(&rec.entry.payload_jcs)
                                    .unwrap_or_else(|_| {
                                        serde_json::Value::String(
                                            String::from_utf8_lossy(&rec.entry.payload_jcs)
                                                .into_owned(),
                                        )
                                    });
                            serde_json::json!({
                                "seq": rec.entry.seq,
                                "boot_epoch": rec.entry.boot_epoch,
                                "timestamp_utc_ms": rec.entry.timestamp_utc_ms,
                                "dropped_count": rec.entry.dropped_count,
                                "event_kind": rec.entry.event_kind,
                                "actor": rec.entry.actor,
                                "payload": payload_json,
                                "crc32c": rec.crc32c,
                                "entry_hash_prefix": hex::encode(&rec.entry.entry_hash[..8]),
                            })
                        })
                        .collect();
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "total_appended": st.audit.total_appended(),
                            "historical_loaded": st.audit.historical_entries().len(),
                            "crc32c_valid": st.audit.verify_crc32c_all(),
                            "anchor": {
                                "boot_epoch": st.audit.chain_anchor().boot_epoch,
                                "start_seq": st.audit.chain_anchor().start_seq,
                            },
                            "entries": entries,
                        }),
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/revisions") => match backend.list_revisions().await {
            Ok(summary) => (HttpResponse::json(200, &summary), None),
            Err(err) => (err.into_http_response(), None),
        },
        ("GET", "/api/v1/network/host-interfaces") => {
            let ifaces = tokio::task::spawn_blocking(collect_host_sysfs_interfaces)
                .await
                .unwrap_or_default();
            (
                HttpResponse::json(200, &serde_json::json!({ "interfaces": ifaces })),
                None,
            )
        }
        ("GET", "/api/v1/diag/self-check") => {
            let active_cfg = view.active_config.clone();
            let report = tokio::task::spawn_blocking(move || build_self_check_report(active_cfg))
                .await
                .unwrap_or_else(|_| firewall_diag::SelfCheckReport {
                    overall_ok: false,
                    checks: Vec::new(),
                });
            (HttpResponse::json(200, &report), None)
        }
        ("POST", "/api/v1/diag/probe") => {
            let Ok(preq) = serde_json::from_slice::<DiagProbeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let host = preq.host.trim().to_owned();
            if host.is_empty() || host.len() > 253 {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "укажите корректный хост или IP для пробы"}),
                    ),
                    None,
                );
            }
            let policy = build_ssrf_policy_from_config(view.active_config.as_ref());
            let timeout = Duration::from_millis(preq.timeout_ms.clamp(100, 5_000));
            let kind = preq.kind.trim().to_ascii_lowercase();
            let probe_res = match kind.as_str() {
                "icmp" | "ping" => icmp_ping_unprivileged_async(&host, timeout, &policy).await,
                "tcping" | "tcp" => {
                    let port = preq.port.unwrap_or(443);
                    if port == 0 {
                        Err("порт TCPing должен быть в диапазоне 1..=65535".to_owned())
                    } else {
                        tcping_pinned(&host, port, timeout, &policy).await
                    }
                }
                _ => Err("неподдерживаемый тип пробы: используйте 'icmp' или 'tcping'".to_owned()),
            };
            match probe_res {
                Ok(res) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "diag_probe_executed",
                                &sess.username,
                                &serde_json::json!({
                                    "kind": kind,
                                    "host": host,
                                    "target_ip": res.target_ip.to_string(),
                                    "port": res.target_port,
                                    "reachable": res.reachable,
                                    "rtt_ms": res.rtt_ms,
                                }),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &res), None)
                }
                Err(msg) => {
                    let status = if msg.starts_with("SSRF blocked") {
                        403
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
        ("POST", "/api/v1/logs/decisions") => {
            let qreq = if req.body.iter().all(|b| b.is_ascii_whitespace()) {
                DecisionsQueryReq::default()
            } else {
                match serde_json::from_slice::<DecisionsQueryReq>(&req.body) {
                    Ok(q) => q,
                    Err(_) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                            None,
                        );
                    }
                }
            };
            if let Some(ref ast) = qreq.filter
                && let Err(msg) = ast.validate()
            {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            let limit = qreq.limit.clamp(1, 500);
            let mut all_events = collect_merged_security_events_raw(&backend).await;
            state
                .with_ref(|st| {
                    if let Some(cp) = st.crypto_pan.as_ref() {
                        anonymize_security_events(&mut all_events, cp);
                    }
                })
                .await;
            let verdict_filter = qreq
                .verdict
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            let rule_filter = qreq
                .rule_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase);
            let total_events = all_events.len();
            let mut matched_total = 0usize;
            let mut events = Vec::new();
            for ev in all_events {
                if let Some(ref vf) = verdict_filter
                    && !ev.verdict.to_ascii_lowercase().contains(vf)
                {
                    continue;
                }
                if let Some(ref rf) = rule_filter
                    && !ev
                        .rule_id
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(rf)
                {
                    continue;
                }
                let meta = DiagnosticEventMeta {
                    src_ip: Some(ev.src_ip),
                    dst_ip: Some(ev.dst_ip),
                    l4_proto: Some(ev.proto),
                    src_port: ev.src_port,
                    dst_port: ev.dst_port,
                    sni: ev.sni.clone(),
                    ..Default::default()
                };
                if qreq.filter.as_ref().is_none_or(|ast| ast.matches(&meta)) {
                    matched_total += 1;
                    if events.len() < limit {
                        events.push(ev);
                    }
                }
            }
            (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "total_events": total_events,
                        "matched": matched_total,
                        "events": events,
                    }),
                ),
                None,
            )
        }
        ("GET", "/api/v1/runtime/rule-counters") => match backend.get_rule_counters().await {
            Ok(counters) => {
                let mut acl_packets: BTreeMap<String, u64> = BTreeMap::new();
                for c in &counters {
                    if c.kind == "acl" && !c.rule_id.is_empty() {
                        *acl_packets.entry(c.rule_id.clone()).or_insert(0) += c.packets;
                    }
                }
                let unused_acl_rule_ids: Vec<String> = view
                    .active_config
                    .as_ref()
                    .map(|cfg| {
                        cfg.cluster_shared
                            .rules
                            .iter()
                            .filter(|r| {
                                r.enabled && acl_packets.get(&r.id).copied().unwrap_or(0) == 0
                            })
                            .map(|r| r.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "counters": counters,
                            "unused_acl_rule_ids": unused_acl_rule_ids,
                        }),
                    ),
                    None,
                )
            }
            Err(err) => (err.into_http_response(), None),
        },
        ("GET", "/api/v1/runtime/neighbors") => {
            let params = parse_query_params(query_str);
            let table_filter = params
                .get("table")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(ref tf) = table_filter
                && !matches!(tf.as_str(), "arp" | "ndp" | "fdb")
            {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "invalid table filter: expected arp, ndp, or fdb"}),
                    ),
                    None,
                );
            }
            match backend.get_neighbors().await {
                Ok(mut neighbors) => {
                    if let Some(ref tf) = table_filter {
                        neighbors.retain(|n| n.table.eq_ignore_ascii_case(tf));
                    }
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "count": neighbors.len(),
                                "neighbors": neighbors,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/runtime/dhcp/lease/delete") => {
            let Ok(dreq) = serde_json::from_slice::<DeleteDhcpLeaseReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match backend.delete_dhcp_lease(dreq.ip).await {
                Ok(()) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "dhcp_lease_deleted",
                                &sess.username,
                                &serde_json::json!({ "ip": dreq.ip.to_string() }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "deleted": true,
                                "ip": dreq.ip.to_string(),
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/diag/looking-glass/traceroute") => {
            let Ok(treq) = serde_json::from_slice::<TracerouteLookingGlassReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let target = treq.target.trim().to_owned();
            if target.is_empty() || target.len() > 253 {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "specify a valid target host or IP"}),
                    ),
                    None,
                );
            }
            let policy = build_ssrf_policy_from_config(view.active_config.as_ref());
            let pinned = match resolve_and_pin_target_async(&target, 1, &policy).await {
                Ok(addr) => addr,
                Err(msg) => {
                    let status = if msg.starts_with("SSRF blocked") {
                        403
                    } else {
                        400
                    };
                    return (
                        HttpResponse::json(status, &serde_json::json!({"error": msg})),
                        None,
                    );
                }
            };
            match backend
                .run_traceroute(
                    pinned.ip(),
                    target.clone(),
                    treq.max_hops.clamp(1, 30),
                    treq.probes_per_hop.clamp(1, 3),
                    treq.timeout_ms.clamp(100, 1_500),
                )
                .await
            {
                Ok(report) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "looking_glass_traceroute",
                                &sess.username,
                                &serde_json::json!({
                                    "target": target,
                                    "resolved_ip": report.resolved_ip.to_string(),
                                    "hops": report.hops.len(),
                                    "reached": report.reached,
                                }),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &report), None)
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/diag/looking-glass/dns") => {
            let Ok(dreq) = serde_json::from_slice::<DnsLookingGlassReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let policy = build_ssrf_policy_from_config(view.active_config.as_ref());
            let qname_for_audit = dreq.qname.trim().to_owned();
            let qtype_for_audit = dreq.qtype.trim().to_ascii_uppercase();
            let mode_for_audit = dreq.mode.trim().to_ascii_lowercase();
            match run_dns_looking_glass(dreq, view.active_config.as_ref(), &policy).await {
                Ok(report) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "looking_glass_dns",
                                &sess.username,
                                &serde_json::json!({
                                    "qname": qname_for_audit,
                                    "qtype": qtype_for_audit,
                                    "mode": mode_for_audit,
                                }),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &report), None)
                }
                Err((status, msg)) => (
                    HttpResponse::json(status, &serde_json::json!({"error": msg})),
                    None,
                ),
            }
        }
        ("GET", "/api/v1/diag/looking-glass/routes") => {
            let params = parse_query_params(query_str);
            let table_filter = match params.get("table").filter(|s| !s.trim().is_empty()) {
                Some(raw) => match raw.trim().parse::<u32>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({"error": "invalid table parameter"}),
                            ),
                            None,
                        );
                    }
                },
                None => None,
            };
            match backend.get_kernel_routing(table_filter).await {
                Ok((routes, rpdb_rules)) => (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "routes": routes,
                            "rpdb_rules": rpdb_rules,
                        }),
                    ),
                    None,
                ),
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/diag/looking-glass/bird") => {
            let Ok(query) = serde_json::from_slice::<BirdLookingGlassQuery>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if let Err(msg) = query.to_safe_bird_command() {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": msg.to_string()})),
                    None,
                );
            }
            match backend.query_bird_looking_glass(query).await {
                Ok(data) => {
                    if let Stage7PrivilegedData::BirdLookingGlass {
                        available,
                        command,
                        code,
                        lines,
                        detail,
                    } = data
                    {
                        state
                            .with_mut(|st| {
                                let _ = st.audit.append_event(
                                    now_unix.saturating_mul(1000),
                                    0,
                                    "looking_glass_bird",
                                    &sess.username,
                                    &serde_json::json!({
                                        "command": command,
                                        "available": available,
                                        "code": code,
                                    }),
                                );
                            })
                            .await;
                        (
                            HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "available": available,
                                    "command": command,
                                    "code": code,
                                    "lines": lines,
                                    "detail": detail,
                                }),
                            ),
                            None,
                        )
                    } else {
                        (
                            HttpResponse::json(
                                500,
                                &serde_json::json!({"error": "unexpected looking glass response"}),
                            ),
                            None,
                        )
                    }
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/runtime/status") => match backend.get_runtime_status().await {
            Ok(agent_rt) => {
                let ti_status =
                    read_json_file_optional("FIREWALL_TI_STATUS", "/run/firewall-ti/status.json");
                let ha_status =
                    read_json_file_optional("FIREWALL_HA_STATUS", "/run/firewall-ha/status.json");
                (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "dataplane": agent_rt.dataplane,
                            "dataplane_mode": agent_rt.dataplane_mode,
                            "posture_quarantine_count": agent_rt.posture_quarantine_count,
                            "ssf_seen_jtis_count": agent_rt.ssf_seen_jtis_count,
                            "revoked_subjects_count": agent_rt.revoked_subjects_count,
                            "revoked_cidrs_count": agent_rt.revoked_cidrs_count,
                            "ti_status": ti_status,
                            "ha_status": ha_status,
                        }),
                    ),
                    None,
                )
            }
            Err(err) => (err.into_http_response(), None),
        },
        ("GET", "/api/v1/metrics") => {
            let rt_opt = backend.get_runtime_status().await.ok();
            let now_ms = current_unix_ms();
            let last_ms = state.with_ref(|st| st.iface_rates.last_sampled_ms()).await;
            let need_sysfs = last_ms == 0 || now_ms.saturating_sub(last_ms) >= 2_000;
            let (uptime_secs, (ct_count, ct_max), fresh_ifaces) =
                tokio::task::spawn_blocking(move || {
                    let proc_root = Path::new("/proc");
                    let up = read_proc_uptime_secs(proc_root);
                    let ct = read_proc_conntrack_counts(proc_root);
                    let ifaces = need_sysfs
                        .then(|| collect_sysfs_interface_counters(Path::new("/sys/class/net")));
                    (up, ct, ifaces)
                })
                .await
                .unwrap_or((0, (0, 0), None));
            let resp = state
                .with_mut(|st| {
                    if let Some(counters) = fresh_ifaces {
                        let _ = st.iface_rates.ingest_snapshot(now_ms, counters);
                    }
                    build_metrics_response(
                        st,
                        &view,
                        rt_opt.as_ref(),
                        uptime_secs,
                        ct_count,
                        ct_max,
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/telemetry/live") => {
            let resp = state
                .with_mut(|st| build_live_telemetry_response(st, &view, now_unix))
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/telemetry/interfaces") => {
            let params = parse_query_params(query_str);
            let include_loopback = params
                .get("include_loopback")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let now_ms = current_unix_ms();
            let last_ms = state.with_ref(|st| st.iface_rates.last_sampled_ms()).await;
            let need_sysfs = last_ms == 0 || now_ms.saturating_sub(last_ms) >= 900;
            let (uptime_secs, (conntrack_count, conntrack_max), fresh_ifaces) =
                tokio::task::spawn_blocking(move || {
                    let proc_root = Path::new("/proc");
                    let up = read_proc_uptime_secs(proc_root);
                    let ct = read_proc_conntrack_counts(proc_root);
                    let ifaces = need_sysfs
                        .then(|| collect_sysfs_interface_counters(Path::new("/sys/class/net")));
                    (up, ct, ifaces)
                })
                .await
                .unwrap_or((0, (0, 0), None));
            let resp = state
                .with_mut(|st| {
                    let mut list = if let Some(counters) = fresh_ifaces {
                        st.iface_rates.ingest_snapshot(now_ms, counters)
                    } else {
                        st.iface_rates.latest()
                    };
                    if !include_loopback {
                        list.retain(|i| i.name != "lo");
                    }
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "timestamp_unix_ms": now_ms,
                            "uptime_secs": uptime_secs,
                            "conntrack_count": conntrack_count,
                            "conntrack_max": conntrack_max,
                            "interfaces": list,
                        }),
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/diag/bundle") => {
            let _ = drain_backend_pcap_only(&backend, state).await;
            let revisions_opt = backend.list_revisions().await.ok();
            let runtime_opt = backend.get_runtime_status().await.ok();
            let active_cfg_clone = view.active_config.clone();
            let self_check_report =
                tokio::task::spawn_blocking(move || build_self_check_report(active_cfg_clone))
                    .await
                    .ok();
            let resp = state
                .with_mut(|st| {
                    build_diag_response(
                        st,
                        &view,
                        now_unix,
                        revisions_opt.as_ref(),
                        runtime_opt.as_ref(),
                        self_check_report.as_ref(),
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/diag/pcap/banner") => {
            let _ = drain_backend_pcap_only(&backend, state).await;
            let resp = state
                .with_mut(|st| {
                    let banner = st.pcap_ring.banner_status(now_unix);
                    HttpResponse::json(200, &banner)
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/diag/pcap/export") | ("GET", "/api/v1/diag/pcapng") => {
            let _ = drain_backend_pcap_only(&backend, state).await;
            let pcapng_bytes = state
                .with_mut(|st| st.pcap_ring.export_pcapng_bytes(now_unix))
                .await;
            (
                HttpResponse::binary(
                    200,
                    "application/vnd.tcpdump.pcap",
                    vec![(
                        "Content-Disposition".to_owned(),
                        "attachment; filename=\"firewall-capture.pcapng\"".to_owned(),
                    )],
                    pcapng_bytes,
                ),
                None,
            )
        }
        ("POST", "/api/v1/diag/pcap/frames") => {
            let Ok(qreq) = serde_json::from_slice::<PcapFramesQueryReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if let Some(ref ast) = qreq.filter
                && let Err(msg) = ast.validate()
            {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            let limit = qreq.limit.clamp(1, 500);
            let _ = drain_backend_pcap_only(&backend, state).await;
            let resp = state
                .with_mut(|st| {
                    let _ = st.pcap_ring.banner_status(now_unix);
                    let total_ring_packets = st.pcap_ring.packets().len();
                    let mut matched_total = 0usize;
                    let mut frames = Vec::new();
                    for pkt in st.pcap_ring.packets().iter().rev() {
                        let meta = extract_meta_from_eth_frame(&pkt.headers_only);
                        let ok = qreq.filter.as_ref().is_none_or(|ast| ast.matches(&meta));
                        if ok {
                            matched_total += 1;
                            if frames.len() < limit {
                                frames.push(PcapFrameSummaryDto {
                                    timestamp_sec: pkt.timestamp_sec,
                                    wire_len: pkt.original_wire_len,
                                    captured_len: pkt.headers_only.len(),
                                    src_ip: meta.src_ip.map(|ip| ip.to_string()),
                                    dst_ip: meta.dst_ip.map(|ip| ip.to_string()),
                                    l4_proto: meta.l4_proto,
                                    src_port: meta.src_port,
                                    dst_port: meta.dst_port,
                                    sni: meta.sni,
                                });
                            }
                        }
                    }
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "total_ring_packets": total_ring_packets,
                            "matched": matched_total,
                            "frames": frames,
                        }),
                    )
                })
                .await;
            (resp, None)
        }
        ("GET", "/api/v1/diag/pwru") => match drain_backend_diag(&backend, state).await {
            Ok(dto) => (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "pwru_events": dto.pwru_events,
                        "captured_frames_ingested": dto.captured_frames.len(),
                        "xdp_pass_packets": dto.xdp_pass_packets,
                        "xdp_drop_v4_packets": dto.xdp_drop_v4_packets,
                        "xdp_drop_v6_packets": dto.xdp_drop_v6_packets,
                    }),
                ),
                None,
            ),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/diag/pwru") => {
            let Ok(preq) = serde_json::from_slice::<PwruToggleReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let ttl_secs = preq.ttl_secs.clamp(1, 30);
            let op_res = if preq.enabled {
                backend
                    .enable_pwru_trace(ttl_secs, preq.reason_filter)
                    .await
            } else {
                backend.disable_pwru_trace().await
            };
            match op_res {
                Ok(()) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "diag_pwru_trace_toggled",
                                &sess.username,
                                &serde_json::json!({
                                    "enabled": preq.enabled,
                                    "ttl_secs": ttl_secs,
                                    "reason_filter": preq.reason_filter,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "enabled": preq.enabled,
                                "ttl_secs": ttl_secs,
                                "reason_filter": preq.reason_filter,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/diag/pcap/full-payload") => {
            let Ok(fp) = serde_json::from_slice::<FullPayloadEnableReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let action_digest =
                pcap_full_payload_action_digest(fp.ttl_secs, fp.max_bytes, &fp.incident_reason);
            let local_res = state
                .with_mut(|st| {
                    if let Err(msg) = verify_step_up_fido2(
                        st,
                        req,
                        &sess.username,
                        view.active_config.as_ref(),
                        &extra_ports,
                        &action_digest,
                        fp.step_up_assertion.as_ref(),
                        now_unix,
                    ) {
                        return Err(HttpResponse::json(403, &serde_json::json!({"error": msg})));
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
                        Ok(banner) => Ok(banner),
                        Err(msg) => {
                            Err(HttpResponse::json(403, &serde_json::json!({"error": msg})))
                        }
                    }
                })
                .await;
            let banner = match local_res {
                Ok(b) => b,
                Err(err_resp) => return (err_resp, None),
            };
            let effective_ttl = banner
                .expires_at_unix
                .map_or(fp.ttl_secs, |exp| exp.saturating_sub(now_unix))
                .clamp(1, 600);
            if let Err(err) = backend.set_pcap_full_payload(true, effective_ttl).await {
                state
                    .with_mut(|st| {
                        st.pcap_ring.disable_full_payload_capture();
                    })
                    .await;
                return (err.into_http_response(), None);
            }
            state
                .with_mut(|st| {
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
                })
                .await;
            (HttpResponse::json(200, &banner), None)
        }
        ("DELETE", "/api/v1/diag/pcap/full-payload") => {
            let _ = backend.set_pcap_full_payload(false, 0).await;
            let resp = state
                .with_mut(|st| {
                    st.pcap_ring.disable_full_payload_capture();
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "diag_full_payload_pcap_disabled",
                        &sess.username,
                        &serde_json::json!({ "disabled": true }),
                    );
                    let banner = st.pcap_ring.banner_status(now_unix);
                    HttpResponse::json(200, &banner)
                })
                .await;
            (resp, None)
        }
        ("POST", "/api/v1/ha/force-promote") => {
            let Ok(fp) = serde_json::from_slice::<HaForcePromoteReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if fp.incident_reason.trim().len() < 8 {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "укажите incident_reason (>= 8 символов)"}),
                    ),
                    None,
                );
            }
            let action_digest = ha_force_promote_action_digest(&fp.incident_reason);
            let step_up_res = state
                .with_mut(|st| {
                    verify_step_up_fido2(
                        st,
                        req,
                        &sess.username,
                        view.active_config.as_ref(),
                        &extra_ports,
                        &action_digest,
                        fp.step_up_assertion.as_ref(),
                        now_unix,
                    )
                })
                .await;
            if let Err(msg) = step_up_res {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            match backend
                .ha_force_promote(sess.username.clone(), sess.role, fp.incident_reason.clone())
                .await
            {
                Ok(dto) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "ha_emergency_force_promote",
                                &sess.username,
                                &serde_json::json!({
                                    "incident_reason": fp.incident_reason,
                                    "state": dto.state,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "promoted": true,
                                "state": dto.state,
                                "detail": dto.detail,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/drafts") => match backend.list_drafts().await {
            Ok((drafts, proposals)) => (
                HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "drafts": drafts,
                        "proposals": proposals,
                        "active_rev_id": view.active_rev_id.unwrap_or(0),
                    }),
                ),
                None,
            ),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/drafts") => {
            let Ok(dreq) = parse_strict_json::<DraftUpsertReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let if_match = header_ci(&req.headers, "if-match").map(str::to_owned);
            let cur_rev = view.active_rev_id.unwrap_or(0);
            match backend
                .upsert_draft(
                    dreq.draft_id,
                    dreq.name,
                    sess.username.clone(),
                    dreq.base_rev_id,
                    if_match,
                    Box::new(dreq.config),
                    cur_rev,
                    now_unix,
                )
                .await
            {
                Ok(summary) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "draft_upserted",
                                &sess.username,
                                &serde_json::json!({
                                    "draft_id": summary.draft_id,
                                    "base_rev_id": summary.base_rev_id,
                                    "action_hash_hex": summary.action_hash_hex,
                                }),
                            );
                        })
                        .await;
                    let mut resp = HttpResponse::json(200, &summary);
                    resp.extra_headers.push(("ETag".to_owned(), summary.etag));
                    (resp, None)
                }
                Err(err) => (err.into_http_response(), None),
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
            match backend.diff_draft(dreq.draft_id, cur_rev).await {
                Ok(rep) => (HttpResponse::json(200, &rep), None),
                Err(err) => (err.into_http_response(), None),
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
            match backend
                .propose_draft(
                    dreq.draft_id,
                    sess.username.clone(),
                    dreq.confirm_ttl_secs,
                    cur_rev,
                    now_unix,
                )
                .await
            {
                Ok(prop) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "draft_four_eyes_proposed",
                                &sess.username,
                                &serde_json::json!({
                                    "proposal_id": prop.proposal_id,
                                    "draft_id": prop.draft_id,
                                    "base_rev_id": prop.base_rev_id,
                                    "action_hash_hex": prop.action_hash_hex,
                                }),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &prop), None)
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/drafts/reject") => {
            let Ok(rreq) = serde_json::from_slice::<DraftRejectReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match backend
                .reject_draft(rreq.proposal_id, sess.username.clone(), rreq.reason.clone())
                .await
            {
                Ok(prop) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "draft_four_eyes_rejected",
                                &sess.username,
                                &serde_json::json!({
                                    "proposal_id": prop.proposal_id,
                                    "draft_id": prop.draft_id,
                                    "reason": rreq.reason,
                                }),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &prop), None)
                }
                Err(err) => (err.into_http_response(), None),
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
            let primary_port = state
                .with_ref(|st| st.dual_bind.active_primary_port())
                .await;
            match backend
                .approve_draft(
                    areq.proposal_id,
                    sess.username.clone(),
                    areq.action_hash_hex,
                    Some(client_ip),
                    cur_rev,
                    now_unix,
                )
                .await
            {
                Ok((outcome, candidate_cfg_opt)) => {
                    let port_tx = candidate_cfg_opt
                        .as_ref()
                        .and_then(|cfg| {
                            compute_port_transition(view.active_config.as_ref(), cfg, primary_port)
                        })
                        .or_else(|| {
                            outcome.candidate_web_port.and_then(|p| {
                                if outcome.dual_port_during_commit_confirm {
                                    Some(PortTransition::DualBind(p))
                                } else if primary_port.is_some() && primary_port != Some(p) {
                                    Some(PortTransition::StageRebindPrimary(p))
                                } else {
                                    None
                                }
                            })
                        });
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "draft_four_eyes_approved",
                                &sess.username,
                                &serde_json::json!({
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                    "pending_commit_id": outcome.pending_commit_id,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({
                                    "event": "policy_staged",
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                })
                                .to_string(),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &outcome), port_tx)
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/policy/simulate") => {
            let Ok(sim) = serde_json::from_slice::<SimulateReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let draft_id = sim.draft_id.clone();
            let candidate_cfg_opt = sim.candidate_config.clone();
            let sim_eval_ts = sim.eval_unix_sec.unwrap_or(now_unix);
            let spec = sim_req_to_spec(sim);

            let resolved_candidate = if let Some(cfg) = candidate_cfg_opt {
                Some(*cfg)
            } else if let Some(did) = draft_id.as_deref().filter(|s| !s.trim().is_empty()) {
                match backend.get_draft(did.trim().to_owned()).await {
                    Ok(d) => Some(d.config),
                    Err(err) => return (err.into_http_response(), None),
                }
            } else {
                None
            };

            if let Some(cand_cfg) = resolved_candidate {
                let sim_ctx = CompileContext {
                    eval_unix_sec: Some(sim_eval_ts),
                    ..CompileContext::default()
                };
                let cand_ir = match compile_policy(&cand_cfg, &sim_ctx) {
                    Ok(ir) => ir,
                    Err(errs) => {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({
                                    "error": format!("ошибка компиляции кандидата для симуляции: {:?}", errs)
                                }),
                            ),
                            None,
                        );
                    }
                };
                let active_trace = backend
                    .simulate_packet(spec.clone(), sim_eval_ts)
                    .await
                    .ok();
                let pkt = sim_spec_to_packet(spec);
                let env = RuntimeEvaluationEnv {
                    dynamic_iface_ips: collect_live_dynamic_iface_ips(&cand_ir.network),
                    revocation_overlay: view.revocation_overlay.clone(),
                    now_unix: Some(sim_eval_ts),
                    ..RuntimeEvaluationEnv::default()
                };
                let candidate_trace = evaluate_packet(&cand_ir, &env, &pkt);
                let verdict_changed = active_trace
                    .as_ref()
                    .is_some_and(|a| a.verdict != candidate_trace.verdict);
                return (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "compare_mode": true,
                            "verdict": candidate_trace.verdict,
                            "matched_rule_id": candidate_trace.matched_rule_id,
                            "active_trace": active_trace,
                            "candidate_trace": candidate_trace,
                            "verdict_changed": verdict_changed,
                        }),
                    ),
                    None,
                );
            }

            match backend.simulate_packet(spec, sim_eval_ts).await {
                Ok(tr) => (HttpResponse::json(200, &tr), None),
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/policy/stage") => {
            let need_four_eyes = state
                .with_ref(|st| {
                    requires_four_eyes_for_stage(
                        view.active_config.as_ref(),
                        Some(&view.revocation_overlay),
                        &st.auth,
                        sess.role,
                    )
                })
                .await;
            if need_four_eyes {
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
            let primary_port = state
                .with_ref(|st| st.dual_bind.active_primary_port())
                .await;
            let port_tx =
                compute_port_transition(view.active_config.as_ref(), &stage.config, primary_port);
            match backend
                .stage_commit_confirm(
                    Box::new(stage.config),
                    stage.expected_base_rev_id,
                    Some(client_ip),
                    stage.confirm_ttl_secs,
                )
                .await
            {
                Ok(outcome) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "policy_staged",
                                &sess.username,
                                &serde_json::json!({
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                    "pending_commit_id": outcome.pending_commit_id,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({
                                    "event": "policy_staged",
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                })
                                .to_string(),
                            );
                        })
                        .await;
                    (HttpResponse::json(200, &outcome), port_tx)
                }
                Err(err) => (err.into_http_response(), None),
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
            let resp = state
                .with_mut(|st| {
                    match st.auth.propose_four_eyes(
                        &sess.username,
                        base_rev,
                        prop_req.config,
                        prop_req.confirm_ttl_secs,
                        now_unix,
                    ) {
                        Ok(prop) => {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "four_eyes_proposed",
                                &sess.username,
                                &serde_json::json!({
                                    "proposal_id": prop.proposal_id,
                                    "base_rev_id": prop.base_rev_id,
                                    "action_digest_hex": prop.action_digest_hex,
                                }),
                            );
                            HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "proposal_id": prop.proposal_id,
                                    "base_rev_id": prop.base_rev_id,
                                    "action_digest_hex": prop.action_digest_hex,
                                    "expires_at_unix": prop.expires_at_unix,
                                }),
                            )
                        }
                        Err(e) => HttpResponse::json(400, &serde_json::json!({"error": e})),
                    }
                })
                .await;
            (resp, None)
        }
        ("POST", "/api/v1/policy/four-eyes/approve") => {
            let Ok(app_req) = serde_json::from_slice::<FourEyesApproveReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let cur_rev = view.active_rev_id.unwrap_or(0);
            let approved = match state
                .with_mut(|st| {
                    st.auth.approve_four_eyes(
                        &app_req.proposal_id,
                        &sess.username,
                        cur_rev,
                        &app_req.action_digest_hex,
                        now_unix,
                    )
                })
                .await
            {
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
            let primary_port = state
                .with_ref(|st| st.dual_bind.active_primary_port())
                .await;
            let port_tx = compute_port_transition(
                view.active_config.as_ref(),
                &approved.config,
                primary_port,
            );
            match backend
                .stage_commit_confirm(
                    Box::new(approved.config),
                    Some(approved.base_rev_id),
                    Some(client_ip),
                    approved.confirm_ttl_secs,
                )
                .await
            {
                Ok(outcome) => {
                    state
                        .with_mut(|st| {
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
                        })
                        .await;
                    (HttpResponse::json(200, &outcome), port_tx)
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/policy/confirm") => {
            let confirm_req = if req.body.iter().all(|b| b.is_ascii_whitespace()) {
                ConfirmPendingReq::default()
            } else {
                match serde_json::from_slice::<ConfirmPendingReq>(&req.body) {
                    Ok(c) => c,
                    Err(_) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                            None,
                        );
                    }
                }
            };
            match backend.confirm_pending(confirm_req.mark_as_golden).await {
                Ok(rev) => {
                    let (promoted_sec, cur_primary) = state
                        .with_mut(|st| {
                            let promoted = if st.dual_bind.active_secondary_port().is_some() {
                                st.dual_bind.promote_secondary_to_primary()
                            } else {
                                false
                            };
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "policy_confirmed",
                                &sess.username,
                                &serde_json::json!({
                                    "confirmed_revision": rev,
                                    "marked_as_golden": confirm_req.mark_as_golden,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({
                                    "event": "policy_confirmed",
                                    "revision": rev,
                                    "marked_as_golden": confirm_req.mark_as_golden,
                                })
                                .to_string(),
                            );
                            (promoted, st.dual_bind.active_primary_port())
                        })
                        .await;
                    let mut post_tx = None;
                    if !promoted_sec && let Some(cur_p) = cur_primary {
                        let target_port = backend.fetch_policy_view().await.ok().and_then(|v| {
                            v.active_config
                                .map(|c| c.cluster_shared.management_auth.web_portal.port)
                                .filter(|&p| p != 0)
                        });
                        if let Some(tp) = target_port
                            && tp != cur_p
                        {
                            post_tx = Some(PortTransition::PostCommitRebindPrimary(tp));
                        }
                    }
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "confirmed_revision": rev,
                                "marked_as_golden": confirm_req.mark_as_golden,
                            }),
                        ),
                        post_tx,
                    )
                }
                Err(err) => {
                    if !backend.has_pending_commit().await {
                        state.with_mut(|st| st.dual_bind.stop_secondary()).await;
                    }
                    (err.into_http_response(), None)
                }
            }
        }
        ("POST", "/api/v1/policy/rollback") => match backend.rollback_pending().await {
            Ok(()) => {
                let (cur_primary, init_primary) = state
                    .with_mut(|st| {
                        st.dual_bind.stop_secondary();
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "policy_rolled_back",
                            &sess.username,
                            &serde_json::json!({ "rolled_back": true }),
                        );
                        let _ = st
                            .sse_tx
                            .send(serde_json::json!({"event": "policy_rolled_back"}).to_string());
                        (
                            st.dual_bind.active_primary_port(),
                            st.dual_bind.initial_primary_port(),
                        )
                    })
                    .await;
                let restore_target = view
                    .active_config
                    .as_ref()
                    .map(|c| c.cluster_shared.management_auth.web_portal.port)
                    .filter(|&p| p != 0)
                    .or(init_primary);
                let post_tx = match (cur_primary, restore_target) {
                    (Some(cur), Some(want)) if cur != want => {
                        Some(PortTransition::PostCommitRebindPrimary(want))
                    }
                    _ => None,
                };
                (
                    HttpResponse::json(200, &serde_json::json!({"rolled_back": true})),
                    post_tx,
                )
            }
            Err(err) => (err.into_http_response(), None),
        },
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
            let cidr_audit = rev.cidr.as_ref().map(|c| c.cidr.to_string());
            let expires_audit = rev.cidr.as_ref().and_then(|c| c.expires_at_unix);
            match backend
                .emergency_revoke(
                    rev.cidr,
                    lbl,
                    rev.subject.clone(),
                    rev.cert_x5t_s256.clone(),
                    rev.key_id.clone(),
                )
                .await
            {
                Ok(()) => {
                    state
                        .with_mut(|st| {
                            if let Some(sub) = &rev.subject {
                                let _ = st.auth.revoke_user_sessions(sub);
                                let _ = st.stream_registry.terminate_user(sub);
                            }
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "emergency_revoke_applied",
                                &sess.username,
                                &serde_json::json!({
                                    "cidr": cidr_audit,
                                    "expires_at_unix": expires_audit,
                                    "label": lbl,
                                    "subject": rev.subject,
                                    "cert_x5t_s256": rev.cert_x5t_s256,
                                    "key_id": rev.key_id,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({"event": "emergency_revocation"}).to_string(),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "revoked_label": lbl,
                                "revoked_subject": rev.subject,
                                "revoked_cert_x5t_s256": rev.cert_x5t_s256,
                                "revoked_key_id": rev.key_id,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/policy/unrevoke") => {
            let Ok(ureq) = serde_json::from_slice::<UnrevokeReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let lbl = match (ureq.rule_uid, ureq.rule_gen) {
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
            if ureq.cidr.is_none()
                && lbl.is_none()
                && ureq.subject.is_none()
                && ureq.cert_x5t_s256.is_none()
                && ureq.key_id.is_none()
            {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "specify at least one entry to un-revoke"}),
                    ),
                    None,
                );
            }
            match backend
                .unrevoke_overlay(
                    ureq.cidr,
                    lbl,
                    ureq.subject.clone(),
                    ureq.cert_x5t_s256.clone(),
                    ureq.key_id.clone(),
                )
                .await
            {
                Ok(removed) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "emergency_revoke_removed",
                                &sess.username,
                                &serde_json::json!({
                                    "removed": removed,
                                    "cidr": ureq.cidr.map(|c| c.to_string()),
                                    "label": lbl,
                                    "subject": ureq.subject,
                                    "cert_x5t_s256": ureq.cert_x5t_s256,
                                    "key_id": ureq.key_id,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({"event": "emergency_revocation"}).to_string(),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "removed": removed,
                                "cidr": ureq.cidr.map(|c| c.to_string()),
                                "label": lbl,
                                "subject": ureq.subject,
                                "cert_x5t_s256": ureq.cert_x5t_s256,
                                "key_id": ureq.key_id,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/backup/export") => {
            let Ok(breq) = serde_json::from_slice::<BackupExportReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let recipient_count = breq.recipients_age1pq.len();
            match backend
                .export_dr_backup(breq.recipients_age1pq, now_unix)
                .await
            {
                Ok(dto) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "dr_backup_exported",
                                &sess.username,
                                &serde_json::json!({
                                    "recipient_count": recipient_count,
                                    "epoch": dto.security_epoch,
                                    "backup_generation": dto.backup_generation,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "age_pq_ciphertext_b64": dto.ciphertext_b64,
                                "epoch": dto.security_epoch,
                                "backup_generation": dto.backup_generation,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/runtime/conntrack") => {
            let params = parse_query_params(query_str);
            let mut filter = ConntrackFilterSpec::default();
            if let Some(raw) = params.get("ct_id").filter(|s| !s.trim().is_empty()) {
                match raw.trim().parse::<u32>() {
                    Ok(v) => filter.ct_id = Some(v),
                    Err(_) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": "invalid ct_id"})),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params.get("src_cidr").filter(|s| !s.trim().is_empty()) {
                match parse_ip_or_cidr_filter(raw) {
                    Ok(net) => filter.src_cidr = Some(net),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params.get("dst_cidr").filter(|s| !s.trim().is_empty()) {
                match parse_ip_or_cidr_filter(raw) {
                    Ok(net) => filter.dst_cidr = Some(net),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params
                .get("l4_proto")
                .or_else(|| params.get("proto"))
                .filter(|s| !s.trim().is_empty())
            {
                match parse_l4_proto_filter(raw) {
                    Ok(p) => filter.l4_proto = Some(p),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params.get("src_port").filter(|s| !s.trim().is_empty()) {
                match raw.trim().parse::<u16>() {
                    Ok(p) => filter.src_port = Some(p),
                    Err(_) => {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({"error": "invalid src_port"}),
                            ),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params.get("dst_port").filter(|s| !s.trim().is_empty()) {
                match raw.trim().parse::<u16>() {
                    Ok(p) => filter.dst_port = Some(p),
                    Err(_) => {
                        return (
                            HttpResponse::json(
                                400,
                                &serde_json::json!({"error": "invalid dst_port"}),
                            ),
                            None,
                        );
                    }
                }
            }
            if let Some(raw) = params.get("mark").filter(|s| !s.trim().is_empty()) {
                match parse_u32_dec_or_hex(raw) {
                    Ok(m) => filter.mark = Some(m),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            let limit = params
                .get("limit")
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 2000);
            match backend.query_conntrack(filter, limit).await {
                Ok((total_matched, entries)) => {
                    let rows: Vec<serde_json::Value> =
                        entries.iter().map(conntrack_entry_to_json).collect();
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "total_matched": total_matched,
                                "returned": rows.len(),
                                "limit": limit,
                                "sessions": rows,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/runtime/conntrack/kill") => {
            let Ok(kreq) = serde_json::from_slice::<ConntrackKillReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let mut filter = ConntrackFilterSpec {
                ct_id: kreq.ct_id,
                src_port: kreq.src_port,
                dst_port: kreq.dst_port,
                l4_proto: kreq.l4_proto,
                ..Default::default()
            };
            if let Some(ref raw) = kreq.src_cidr
                && !raw.trim().is_empty()
            {
                match parse_ip_or_cidr_filter(raw) {
                    Ok(net) => filter.src_cidr = Some(net),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if let Some(ref raw) = kreq.dst_cidr
                && !raw.trim().is_empty()
            {
                match parse_ip_or_cidr_filter(raw) {
                    Ok(net) => filter.dst_cidr = Some(net),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if filter.l4_proto.is_none()
                && let Some(ref raw) = kreq.proto
                && !raw.trim().is_empty()
            {
                match parse_l4_proto_filter(raw) {
                    Ok(p) => filter.l4_proto = Some(p),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if let Some(ref raw) = kreq.mark
                && !raw.trim().is_empty()
            {
                match parse_u32_dec_or_hex(raw) {
                    Ok(m) => filter.mark = Some(m),
                    Err(msg) => {
                        return (
                            HttpResponse::json(400, &serde_json::json!({"error": msg})),
                            None,
                        );
                    }
                }
            }
            if !filter.has_any_selector() {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "укажите минимум один фильтр (ct_id, src_cidr, dst_cidr, proto, src_port, dst_port или mark)"}),
                    ),
                    None,
                );
            }
            let audit_filter = filter.clone();
            match backend.kill_conntrack(filter).await {
                Ok(killed) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "conntrack_sessions_killed",
                                &sess.username,
                                &serde_json::json!({
                                    "killed": killed,
                                    "filter": audit_filter,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "killed": killed,
                                "detail": format!("terminated {killed} conntrack sessions"),
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/system/update/status") => match backend.get_boot_slots().await {
            Ok(dto) => (HttpResponse::json(200, &dto), None),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/system/update/uki") => {
            let Ok(ureq) = serde_json::from_slice::<UpdateInstallUkiReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let ver_audit = ureq.version.clone();
            let has_manifest = ureq
                .manifest_json
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            match backend
                .install_signed_uki(ureq.version, ureq.uki_b64, ureq.manifest_json)
                .await
            {
                Ok((dto, detail)) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "firmware_uki_installed",
                                &sess.username,
                                &serde_json::json!({
                                    "version": ver_audit,
                                    "has_manifest": has_manifest,
                                    "detail": detail,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "installed": true,
                                "detail": detail,
                                "status": dto,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/system/update/stage") => {
            let Ok(sreq) = serde_json::from_slice::<UpdateStageSlotReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let ver_audit = sreq.version.clone();
            match backend.stage_boot_slot(sreq.version).await {
                Ok((dto, detail)) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "firmware_slot_staged",
                                &sess.username,
                                &serde_json::json!({
                                    "version": ver_audit,
                                    "active_slot": dto.slot_state.active_slot.dir_name(),
                                    "tries_remaining": dto.slot_state.tries_remaining,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "staged": true,
                                "detail": detail,
                                "status": dto,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/system/update/confirm") => match backend.confirm_boot_slot().await {
            Ok((dto, detail)) => {
                state
                    .with_mut(|st| {
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "firmware_slot_confirmed",
                            &sess.username,
                            &serde_json::json!({
                                "active_slot": dto.slot_state.active_slot.dir_name(),
                                "active_version": dto.slot_state.active_version,
                            }),
                        );
                    })
                    .await;
                (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "confirmed": true,
                            "detail": detail,
                            "status": dto,
                        }),
                    ),
                    None,
                )
            }
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/system/update/rollback") => match backend.rollback_boot_slot().await {
            Ok((dto, detail)) => {
                state
                    .with_mut(|st| {
                        let _ = st.audit.append_event(
                            now_unix.saturating_mul(1000),
                            0,
                            "firmware_slot_rolled_back",
                            &sess.username,
                            &serde_json::json!({
                                "active_slot": dto.slot_state.active_slot.dir_name(),
                                "active_version": dto.slot_state.active_version,
                            }),
                        );
                    })
                    .await;
                (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "rolled_back": true,
                            "detail": detail,
                            "status": dto,
                        }),
                    ),
                    None,
                )
            }
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/backup/verify") => {
            let Ok(vreq) = serde_json::from_slice::<BackupVerifyReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            match backend
                .verify_dr_backup(
                    vreq.inner_bundle_json,
                    vreq.age_ciphertext_b64,
                    vreq.pq_identity_secret.map(Zeroizing::new),
                    vreq.allow_rma_node_remap,
                    vreq.trusted_device_pubkey,
                    vreq.nic_remap,
                )
                .await
            {
                Ok(report) => (HttpResponse::json(200, &report), None),
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/backup/restore") => {
            let Ok(rreq) = serde_json::from_slice::<BackupRestoreReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            // 1. Сначала верифицируем DR-архив (read-only), чтобы получить канонический bundle_sha256_hex для FIDO2 Step-Up!
            let verify_rep = match backend
                .verify_dr_backup(
                    rreq.inner_bundle_json.clone(),
                    rreq.age_ciphertext_b64.clone(),
                    rreq.pq_identity_secret.clone().map(Zeroizing::new),
                    rreq.allow_rma_node_remap,
                    rreq.trusted_device_pubkey.clone(),
                    rreq.nic_remap.clone(),
                )
                .await
            {
                Ok(rep) => rep,
                Err(err) => return (err.into_http_response(), None),
            };
            // 2. Обязательный FIDO2 Step-Up с криптографической привязкой к `sha256("dr-restore:" + bundle_sha256_hex)`!
            let action_digest = dr_restore_action_digest(&verify_rep.bundle_sha256_hex);
            let step_up_res = state
                .with_mut(|st| {
                    verify_step_up_fido2(
                        st,
                        req,
                        &sess.username,
                        view.active_config.as_ref(),
                        &extra_ports,
                        &action_digest,
                        rreq.step_up_assertion.as_ref(),
                        now_unix,
                    )
                })
                .await;
            if let Err(msg) = step_up_res {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            match backend
                .restore_dr_backup(
                    rreq.inner_bundle_json,
                    rreq.age_ciphertext_b64,
                    rreq.pq_identity_secret.map(Zeroizing::new),
                    rreq.allow_rma_node_remap,
                    rreq.trusted_device_pubkey,
                    rreq.nic_remap,
                    Some(client_ip),
                    rreq.confirm_ttl_secs,
                )
                .await
            {
                Ok((outcome, report)) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "dr_backup_restore_staged",
                                &sess.username,
                                &serde_json::json!({
                                    "bundle_sha256_hex": report.bundle_sha256_hex,
                                    "backup_generation": report.header.backup_generation,
                                    "security_epoch": report.header.security_epoch,
                                    "allow_rma_node_remap": rreq.allow_rma_node_remap,
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                    "pending_commit_id": outcome.pending_commit_id,
                                }),
                            );
                            let _ = st.sse_tx.send(
                                serde_json::json!({
                                    "event": "policy_staged",
                                    "candidate_rev_id": outcome.candidate_rev_id,
                                })
                                .to_string(),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "staged": true,
                                "commit_outcome": outcome,
                                "verify_report": report,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/diag/nftrace") => match backend.drain_nftrace_events().await {
            Ok(dto) => (HttpResponse::json(200, &dto), None),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/diag/nftrace") => {
            let Ok(nreq) = serde_json::from_slice::<NftraceToggleReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if nreq.enabled {
                let Some(filter) = nreq.filter else {
                    return (
                        HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "nftrace требует непустой объект filter (iif/src_ip/dst_ip/l4_proto/dst_port)"}),
                        ),
                        None,
                    );
                };
                if !filter.has_any_selector() {
                    return (
                        HttpResponse::json(
                            400,
                            &serde_json::json!({"error": "nftrace требует минимум один сужающий предикат в filter"}),
                        ),
                        None,
                    );
                }
                let ttl = nreq.ttl_secs.clamp(1, 30);
                let filter_audit = filter.clone();
                match backend.enable_nftrace(ttl, filter).await {
                    Ok(detail) => {
                        state
                            .with_mut(|st| {
                                let _ = st.audit.append_event(
                                    now_unix.saturating_mul(1000),
                                    0,
                                    "diag_nftrace_enabled",
                                    &sess.username,
                                    &serde_json::json!({
                                        "ttl_secs": ttl,
                                        "filter": filter_audit,
                                    }),
                                );
                            })
                            .await;
                        (
                            HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "active": true,
                                    "ttl_secs": ttl,
                                    "filter": filter_audit,
                                    "detail": detail,
                                }),
                            ),
                            None,
                        )
                    }
                    Err(err) => (err.into_http_response(), None),
                }
            } else {
                match backend.disable_nftrace().await {
                    Ok(()) => {
                        state
                            .with_mut(|st| {
                                let _ = st.audit.append_event(
                                    now_unix.saturating_mul(1000),
                                    0,
                                    "diag_nftrace_disabled",
                                    &sess.username,
                                    &serde_json::json!({ "disabled": true }),
                                );
                            })
                            .await;
                        (
                            HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "active": false,
                                    "detail": "nftrace disabled",
                                }),
                            ),
                            None,
                        )
                    }
                    Err(err) => (err.into_http_response(), None),
                }
            }
        }
        ("POST", "/api/v1/system/crypto-shred") => {
            if !matches!(sess.role, AdminRole::Superadmin | AdminRole::BreakGlass) {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "crypto-shred разрешён только Superadmin или BreakGlass"}),
                    ),
                    None,
                );
            }
            let Ok(creq) = serde_json::from_slice::<CryptoShredReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if creq.confirm_phrase.trim() != "CRYPTO-SHRED" {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "требуется точная фраза подтверждения confirm_phrase == \"CRYPTO-SHRED\""}),
                    ),
                    None,
                );
            }
            let reason = creq.incident_reason.trim().to_owned();
            if reason.len() < 8 {
                return (
                    HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "укажите incident_reason (>= 8 символов)"}),
                    ),
                    None,
                );
            }
            let action_digest = crypto_shred_action_digest(&reason);
            let step_up_res = state
                .with_mut(|st| {
                    verify_step_up_fido2(
                        st,
                        req,
                        &sess.username,
                        view.active_config.as_ref(),
                        &extra_ports,
                        &action_digest,
                        creq.step_up_assertion.as_ref(),
                        now_unix,
                    )
                })
                .await;
            if let Err(msg) = step_up_res {
                return (
                    HttpResponse::json(403, &serde_json::json!({"error": msg})),
                    None,
                );
            }
            // Фиксируем событие в аудите ДО уничтожения ключей и перехода в lockdown.
            state
                .with_mut(|st| {
                    let _ = st.audit.append_event(
                        now_unix.saturating_mul(1000),
                        0,
                        "emergency_crypto_shred_triggered",
                        &sess.username,
                        &serde_json::json!({
                            "incident_reason": reason,
                            "role": sess.role,
                        }),
                    );
                })
                .await;
            match backend
                .web_emergency_crypto_shred(sess.username.clone(), reason)
                .await
            {
                Ok(detail) => (
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "shredded": true,
                            "detail": detail,
                        }),
                    ),
                    None,
                ),
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("GET", "/api/v1/runtime/vpn") => match backend.get_vpn_runtime_status().await {
            Ok(dto) => (HttpResponse::json(200, &dto), None),
            Err(err) => (err.into_http_response(), None),
        },
        ("GET", "/api/v1/secrets") => match backend.list_secrets().await {
            Ok(items) => (
                HttpResponse::json(200, &serde_json::json!({ "secrets": items })),
                None,
            ),
            Err(err) => (err.into_http_response(), None),
        },
        ("POST", "/api/v1/secrets") => {
            let Ok(sreq) = serde_json::from_slice::<PutSecretReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let name_clean = sreq.name.trim().to_owned();
            match backend
                .put_secret(name_clean.clone(), Zeroizing::new(sreq.value))
                .await
            {
                Ok(meta) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "secret_stored",
                                &sess.username,
                                &serde_json::json!({
                                    "secret_name": meta.name,
                                    "size_bytes": meta.size_bytes,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "stored": true,
                                "secret_ref": format!("secret:{}", meta.name),
                                "secret": meta,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/secrets/delete") => {
            let Ok(dreq) = serde_json::from_slice::<DeleteSecretReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            let name_clean = dreq.name.trim().to_owned();
            match backend.delete_secret(name_clean.clone()).await {
                Ok(deleted) => {
                    state
                        .with_mut(|st| {
                            let _ = st.audit.append_event(
                                now_unix.saturating_mul(1000),
                                0,
                                "secret_deleted",
                                &sess.username,
                                &serde_json::json!({
                                    "secret_name": name_clean,
                                    "deleted": deleted,
                                }),
                            );
                        })
                        .await;
                    (
                        HttpResponse::json(
                            200,
                            &serde_json::json!({
                                "deleted": deleted,
                                "name": name_clean,
                            }),
                        ),
                        None,
                    )
                }
                Err(err) => (err.into_http_response(), None),
            }
        }
        ("POST", "/api/v1/vpn/wireguard/keygen") => {
            let Ok(wreq) = serde_json::from_slice::<WgKeygenReq>(&req.body) else {
                return (
                    HttpResponse::json(400, &serde_json::json!({"error": "invalid json"})),
                    None,
                );
            };
            if wreq
                .store_secret_name
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && !crate::auth::role_has_permission(sess.role, Permission::ConfirmRollback)
            {
                return (
                    HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "сохранение серверного ключа WireGuard в vault требует права ConfirmRollback"}),
                    ),
                    None,
                );
            }
            let stored_name_audit = wreq.store_secret_name.clone();
            match backend
                .generate_wg_key_material(
                    wreq.store_secret_name,
                    wreq.generate_client_keypair,
                    wreq.generate_psk,
                    wreq.tunnel_interface,
                )
                .await
            {
                Ok(mat) => {
                    if stored_name_audit
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                    {
                        state
                            .with_mut(|st| {
                                let _ = st.audit.append_event(
                                    now_unix.saturating_mul(1000),
                                    0,
                                    "wireguard_server_key_generated",
                                    &sess.username,
                                    &serde_json::json!({
                                        "secret_ref": mat.secret_ref,
                                        "server_public_key_b64": mat.server_public_key_b64,
                                    }),
                                );
                            })
                            .await;
                    }
                    (HttpResponse::json(200, &mat), None)
                }
                Err(err) => (err.into_http_response(), None),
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

#[allow(clippy::too_many_arguments)]
fn handle_preauth_post<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    mtls: Option<&PresentedMtlsIdentity>,
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    extra_ports: &[u16],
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
                        "otpauth://totp/RustFirewall:admin?secret={totp_b32}&issuer=RustFirewall&algorithm=SHA1&digits=6&period=30"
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
            let role = st.auth.user_role(&body.username);
            if !check_strict_mtls_for_preauth(active_cfg, role, &body.username, mtls)
                || !check_login_user_policy(active_cfg, overlay, &body.username, client_ip)
            {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "authentication failed"}),
                );
            }
            // Выполняем PBKDF2 ДО проверки zero_password_after_oobe, чтобы время ответа не раскрывало статус аккаунта!
            let (salt, expected_hash, account_exists) =
                st.auth.prepare_pbkdf2_verify(&body.username);
            let pbkdf_ok = AuthManager::verify_pbkdf2_raw(&salt, &expected_hash, &body.password)
                && account_exists;
            if password_login_blocked_after_oobe(active_cfg, &st.auth, &body.username) {
                return HttpResponse::json(
                    403,
                    &serde_json::json!({"error": "password login disabled after FIDO2 enrollment"}),
                );
            }
            match st.auth.finish_login_mfa_preverified(
                &body.username,
                pbkdf_ok,
                &body.totp_code,
                presented_x5t.map(str::to_owned),
                now_unix,
            ) {
                Ok(sess) => {
                    st.rate_limiter.clear_bucket(client_ip);
                    if let Some(p) = &st.auth_store_path {
                        let _ = st.auth.save_to_disk(p);
                    }
                    let dpop_mode = active_cfg.map_or("disabled", |c| {
                        p2_mode_str(c.cluster_shared.management_auth.dpop_p2_mode)
                    });
                    let dbsc_mode = active_cfg.map_or("disabled", |c| {
                        p2_mode_str(c.cluster_shared.management_auth.dbsc_p2_mode)
                    });
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "csrf_token": sess.csrf_token,
                            "username": sess.username,
                            "dpop_mode": dpop_mode,
                            "dbsc_mode": dbsc_mode,
                        }),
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
            let has_valid_session = extract_session_cookie(&req.headers)
                .and_then(|sid| st.auth.get_session(&sid, now_unix))
                .is_some_and(|s| {
                    s.username == body.username
                        && s.bound_x5t_s256.as_deref().is_none_or(|bound| {
                            presented_x5t
                                .is_some_and(|px| bool::from(bound.as_bytes().ct_eq(px.as_bytes())))
                        })
                });
            if !has_valid_session {
                if body.action_digest_hex.is_some() {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    return HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "step-up action_digest_hex requires active session"}),
                    );
                }
                if st.challenge_limiter.is_blocked(client_ip, now_unix) {
                    return HttpResponse::json(
                        429,
                        &serde_json::json!({"error": "webauthn challenge rate limit exceeded"}),
                    );
                }
                st.challenge_limiter.record_failure(client_ip, now_unix);
            }
            let role = st.auth.user_role(&body.username);
            if !check_strict_mtls_for_preauth(active_cfg, role, &body.username, mtls)
                || !check_login_user_policy(active_cfg, overlay, &body.username, client_ip)
            {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "authentication failed"}),
                );
            }
            let (trusted_rp_id, _) = match resolve_trusted_rp_and_origin(
                req,
                active_cfg,
                &st.auth.webauthn_policy,
                extra_ports,
            ) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match st.auth.issue_webauthn_challenge_ext(
                &body.username,
                body.action_digest_hex,
                Some(client_ip),
                has_valid_session,
                now_unix,
            ) {
                Ok(challenge) => {
                    let allow_credentials: Vec<String> = if has_valid_session {
                        st.auth
                            .accounts
                            .get(&body.username)
                            .map(|acc| {
                                acc.webauthn_credentials
                                    .iter()
                                    .map(|c| c.credential_id_b64.clone())
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "challenge": challenge,
                            "rp_id": trusted_rp_id,
                            "timeout_ms": 120_000,
                            "allow_credentials": allow_credentials,
                        }),
                    )
                }
                Err(e) => HttpResponse::json(429, &serde_json::json!({"error": e})),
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
            let role = st.auth.user_role(&body.username);
            if !check_strict_mtls_for_preauth(active_cfg, role, &body.username, mtls)
                || !check_login_user_policy(active_cfg, overlay, &body.username, client_ip)
            {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    401,
                    &serde_json::json!({"error": "authentication failed"}),
                );
            }
            let (trusted_rp_id, trusted_origin) = match resolve_trusted_rp_and_origin(
                req,
                active_cfg,
                &st.auth.webauthn_policy,
                extra_ports,
            ) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match st.auth.verify_webauthn_assertion_with_rp(
                &body,
                None,
                Some((trusted_rp_id.as_str(), trusted_origin.as_str())),
                presented_x5t.map(str::to_owned),
                now_unix,
            ) {
                Ok(sess) => {
                    st.rate_limiter.clear_bucket(client_ip);
                    if let Some(p) = &st.auth_store_path {
                        let _ = st.auth.save_to_disk(p);
                    }
                    let dpop_mode = active_cfg.map_or("disabled", |c| {
                        p2_mode_str(c.cluster_shared.management_auth.dpop_p2_mode)
                    });
                    let dbsc_mode = active_cfg.map_or("disabled", |c| {
                        p2_mode_str(c.cluster_shared.management_auth.dbsc_p2_mode)
                    });
                    let mut resp = HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "csrf_token": sess.csrf_token,
                            "username": sess.username,
                            "dpop_mode": dpop_mode,
                            "dbsc_mode": dbsc_mode,
                        }),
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

fn authenticate_and_check_csrf<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    req: &HttpRequest,
    mtls: Option<&PresentedMtlsIdentity>,
    active_cfg: Option<&FirewallConfig>,
    extra_ports: &[u16],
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
    let is_read_only_method = req.method.eq_ignore_ascii_case("GET")
        || req.method.eq_ignore_ascii_case("HEAD")
        || req.method.eq_ignore_ascii_case("OPTIONS");
    let allowed_origins = if is_read_only_method {
        Vec::new()
    } else {
        trusted_origin_strings(active_cfg, &st.auth.webauthn_policy, extra_ports)
    };
    if !validate_double_csrf_with_origins(
        &req.method,
        sec_fetch,
        origin,
        host,
        csrf_hdr,
        &sess.csrf_token,
        &allowed_origins,
    ) {
        return Err(HttpResponse::json(
            403,
            &serde_json::json!({"error": "csrf validation failed"}),
        ));
    }
    Ok(sess)
}

fn handle_logout<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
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

async fn handle_webauthn_register<B: ControlPlaneBackend>(
    state: &mut StateAccess<'_, B>,
    req: &HttpRequest,
    client_ip: IpAddr,
    actor: &str,
    active_cfg: Option<&FirewallConfig>,
    extra_ports: &[u16],
    now_unix: u64,
) -> HttpResponse {
    if state
        .with_ref(|st| st.rate_limiter.is_blocked(client_ip, now_unix))
        .await
    {
        return HttpResponse::json(
            429,
            &serde_json::json!({"error": "rate limit exceeded for source subnet"}),
        );
    }

    let Ok(body) = serde_json::from_slice::<WebAuthnRegisterReq>(&req.body) else {
        state
            .with_mut(|st| st.rate_limiter.record_failure(client_ip, now_unix))
            .await;
        return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
    };
    let target_user = body.username.as_deref().unwrap_or(actor);
    if target_user != actor {
        return HttpResponse::json(
            403,
            &serde_json::json!({"error": "регистрация FIDO2 ключа разрешена только для собственной учётной записи"}),
        );
    }

    enum RegisterStepUpPrep {
        AlreadyVerifiedByFido2((String, String)),
        NeedPbkdf2 {
            trusted: (String, String),
            salt: [u8; 16],
            expected_hash: [u8; 32],
            account_exists: bool,
            password: String,
            totp_code: String,
        },
    }

    let prep = state
        .with_mut(|st| {
            let trusted = resolve_trusted_rp_and_origin(
                req,
                active_cfg,
                &st.auth.webauthn_policy,
                extra_ports,
            )?;

            // Обязательное Step-Up подтверждение перед добавлением нового FIDO2-ключа:
            // - если у пользователя уже есть FIDO2-ключи -> криптографический step_up_assertion;
            // - если это первый ключ после OOBE -> повторная проверка Пароль + одноразовый TOTP (PBKDF2 вне Mutex!).
            if st.auth.user_has_webauthn(actor) {
                let step_up_digest = webauthn_register_step_up_action_digest(actor);
                if let Err(msg) = verify_step_up_fido2(
                    st,
                    req,
                    actor,
                    active_cfg,
                    extra_ports,
                    &step_up_digest,
                    body.step_up_assertion.as_ref(),
                    now_unix,
                ) {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    return Err(HttpResponse::json(403, &serde_json::json!({"error": msg})));
                }
                Ok(RegisterStepUpPrep::AlreadyVerifiedByFido2(trusted))
            } else {
                let (Some(pwd), Some(totp)) =
                    (body.current_password.as_deref(), body.totp_code.as_deref())
                else {
                    st.rate_limiter.record_failure(client_ip, now_unix);
                    return Err(HttpResponse::json(
                        403,
                        &serde_json::json!({"error": "для первичной регистрации FIDO2 ключа требуется повторное подтверждение (current_password + totp_code)"}),
                    ));
                };
                let (salt, expected_hash, account_exists) = st.auth.prepare_pbkdf2_verify(actor);
                Ok(RegisterStepUpPrep::NeedPbkdf2 {
                    trusted,
                    salt,
                    expected_hash,
                    account_exists,
                    password: pwd.to_owned(),
                    totp_code: totp.to_owned(),
                })
            }
        })
        .await;

    let (trusted_rp_id, trusted_origin, pbkdf2_totp_check) = match prep {
        Ok(RegisterStepUpPrep::AlreadyVerifiedByFido2((rp, orig))) => (rp, orig, None),
        Ok(RegisterStepUpPrep::NeedPbkdf2 {
            trusted: (rp, orig),
            salt,
            expected_hash,
            account_exists,
            password,
            totp_code,
        }) => {
            let pbkdf_ok = tokio::task::spawn_blocking(move || {
                AuthManager::verify_pbkdf2_raw(&salt, &expected_hash, &password)
            })
            .await
            .unwrap_or(false)
                && account_exists;
            (rp, orig, Some((pbkdf_ok, totp_code)))
        }
        Err(resp) => return resp,
    };

    state
        .with_mut(|st| {
            if let Some((pbkdf_ok, totp_code)) = pbkdf2_totp_check
                && st
                    .auth
                    .finish_password_totp_reauth_preverified(actor, pbkdf_ok, &totp_code, now_unix)
                    .is_err()
            {
                st.rate_limiter.record_failure(client_ip, now_unix);
                return HttpResponse::json(
                    403,
                    &serde_json::json!({"error": "step-up re-authentication (password+TOTP) failed"}),
                );
            }

            let create_digest = webauthn_create_action_digest(actor);
            let cred = match st.auth.verify_and_register_webauthn_attestation(
                actor,
                &body.attestation_object_b64,
                &body.client_data_json_b64,
                Some(&create_digest),
                Some((trusted_rp_id.as_str(), trusted_origin.as_str())),
                now_unix,
            ) {
                Ok(c) => c,
                Err(e) => return HttpResponse::json(400, &serde_json::json!({"error": e})),
            };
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
                "webauthn_register",
                actor,
                &serde_json::json!({
                    "target_user": actor,
                    "credential_id_b64": cred.credential_id_b64,
                    "algorithm": cred.algorithm,
                }),
            );
            HttpResponse::json(
                200,
                &serde_json::json!({
                    "registered": true,
                    "username": actor,
                    "credential_id_b64": cred.credential_id_b64,
                    "algorithm": cred.algorithm,
                }),
            )
        })
        .await
}

fn check_provision_four_eyes_guard(
    auth: &AuthManager,
    actor_role: AdminRole,
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    body: &ProvisionUserReq,
) -> Result<(), HttpResponse> {
    if actor_role == AdminRole::BreakGlass {
        return Ok(());
    }
    let uname = body.username.trim();
    let active_approvers = auth.authenticatable_approver_count(active_cfg, overlay);
    if active_approvers >= 2
        && matches!(body.role, AdminRole::Superadmin | AdminRole::SecurityAdmin)
        && !auth.accounts.contains_key(uname)
    {
        // При уже активном кворуме Four-Eyes запрещаем одностороннее создание «подставного» approver-аккаунта,
        // не утверждённого заранее в `management_auth.users` активной политики!
        let declared_approver = active_cfg.is_some_and(|cfg| {
            cfg.cluster_shared.management_auth.users.iter().any(|u| {
                u.id == uname
                    && u.enabled
                    && matches!(u.role, AdminRole::Superadmin | AdminRole::SecurityAdmin)
            })
        });
        if !declared_approver {
            return Err(HttpResponse::json(
                409,
                &serde_json::json!({
                    "error": "при активном Four-Eyes новый approver обязан быть предварительно утверждён в management_auth.users через Four-Eyes (или создан через BreakGlass)"
                }),
            ));
        }
    }
    Ok(())
}

fn resolve_should_issue_client_cert<B: ControlPlaneBackend>(
    backend: &B,
    active_cfg: Option<&FirewallConfig>,
    requested: Option<bool>,
) -> bool {
    match requested {
        Some(v) => v,
        None => {
            let strict_mtls = active_cfg.is_some_and(|c| {
                c.cluster_shared.management_auth.web_portal.auth_profile
                    == firewall_config::WebAuthProfile::StrictMtlsFido2
            });
            strict_mtls && backend.supports_client_ca()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_provision_admin_user<B: ControlPlaneBackend>(
    state: &mut StateAccess<'_, B>,
    backend: &B,
    req: &HttpRequest,
    actor: &str,
    actor_role: AdminRole,
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    now_unix: u64,
) -> HttpResponse {
    let Ok(body) = parse_strict_json::<ProvisionUserReq>(&req.body) else {
        return HttpResponse::json(400, &serde_json::json!({"error": "invalid json"}));
    };
    let uname = body.username.trim();
    if uname.is_empty()
        || uname.len() > 64
        || !uname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return HttpResponse::json(
            400,
            &serde_json::json!({"error": "имя пользователя должно быть длиной 1..=64 из ASCII [a-zA-Z0-9_.-]"}),
        );
    }

    let should_issue_cert = match state
        .with_ref(|st| {
            check_provision_four_eyes_guard(&st.auth, actor_role, active_cfg, overlay, &body)?;
            if let Some(existing) = st.auth.accounts.get(uname) {
                let was_active_super = existing.enabled && existing.role == AdminRole::Superadmin;
                let stays_active_super = body.enabled && body.role == AdminRole::Superadmin;
                let other_super = st
                    .auth
                    .accounts
                    .values()
                    .any(|a| a.username != uname && a.enabled && a.role == AdminRole::Superadmin);
                if was_active_super && !stays_active_super && !other_super {
                    return Err(HttpResponse::json(
                        400,
                        &serde_json::json!({"error": "нельзя отключить или понизить последнего активного Superadmin"}),
                    ));
                }
            } else if body.password.is_none() {
                return Err(HttpResponse::json(
                    400,
                    &serde_json::json!({"error": "для создания нового администратора требуется пароль (>= 12 символов)"}),
                ));
            }
            Ok(resolve_should_issue_client_cert(
                backend,
                active_cfg,
                body.issue_client_cert,
            ))
        })
        .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let salt_and_hash = if let Some(pwd) = body.password.clone() {
        match tokio::task::spawn_blocking(move || AuthManager::derive_password_hash(&pwd)).await {
            Ok(Ok(pair)) => Some(pair),
            Ok(Err(e)) => return HttpResponse::json(400, &serde_json::json!({"error": e})),
            Err(_) => {
                return HttpResponse::json(
                    500,
                    &serde_json::json!({"error": "pbkdf2 worker failed"}),
                );
            }
        }
    } else {
        None
    };

    // Выпускаем клиентский сертификат ДО изменения `auth_store.json`, чтобы сбой CA/RPC
    // не оставлял полусозданную учётную запись в памяти или на диске.
    let issued_cert_json = if should_issue_cert {
        match backend
            .issue_management_client_cert(uname.to_owned(), body.cert_ttl_days, now_unix)
            .await
        {
            Ok(c) => Some(serde_json::to_value(&c).unwrap_or_default()),
            Err(err) => return err.into_http_response(),
        }
    } else {
        None
    };

    let totp_b32 = match state
        .with_mut(|st| {
            let totp = match st.auth.provision_or_update_user_prehashed(
                uname,
                body.role,
                body.enabled,
                salt_and_hash,
                body.rotate_totp,
            ) {
                Ok(v) => v,
                Err(e) => return Err(HttpResponse::json(400, &serde_json::json!({"error": e}))),
            };
            if !body.enabled {
                st.stream_registry.terminate_user(uname);
            }
            if issued_cert_json.is_some() {
                st.auth.set_user_has_client_cert(uname, true);
            }
            if let Some(p) = &st.auth_store_path
                && let Err(e) = st.auth.save_to_disk(p)
            {
                return Err(HttpResponse::json(
                    500,
                    &serde_json::json!({"error": format!("failed to persist auth store: {e}")}),
                ));
            }
            let _ = st.audit.append_event(
                now_unix.saturating_mul(1000),
                0,
                "admin_user_provisioned",
                actor,
                &serde_json::json!({
                    "target_user": uname,
                    "role": body.role,
                    "enabled": body.enabled,
                    "issued_client_cert": issued_cert_json.is_some(),
                }),
            );
            Ok(totp)
        })
        .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let otpauth_uri = totp_b32.as_ref().map(|b32| {
        format!(
            "otpauth://totp/RustFirewall:{uname}?secret={b32}&issuer=RustFirewall&algorithm=SHA1&digits=6&period=30"
        )
    });
    HttpResponse::json(
        200,
        &serde_json::json!({
            "username": uname,
            "role": body.role,
            "enabled": body.enabled,
            "totp_secret_base32": totp_b32,
            "otpauth_uri": otpauth_uri,
            "client_cert": issued_cert_json,
        }),
    )
}
fn handle_delete_admin_user<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    actor: &str,
    actor_role: AdminRole,
    target_username: &str,
    active_cfg: Option<&FirewallConfig>,
    overlay: Option<&RevocationOverlayV1>,
    now_unix: u64,
) -> HttpResponse {
    if target_username.trim() == actor {
        return HttpResponse::json(
            400,
            &serde_json::json!({"error": "нельзя удалить собственную активную учётную запись"}),
        );
    }
    // Защита от одностороннего снятия кворума Four-Eyes одним Superadmin:
    // если до удаления было >= 2 approver-ов, а после удаления останется < 2 — отклоняем (кроме BreakGlass)!
    if actor_role != AdminRole::BreakGlass {
        let before = st.auth.authenticatable_approver_count(active_cfg, overlay);
        if before >= 2 {
            let mut simulated_ov = overlay.cloned().unwrap_or_default();
            simulated_ov
                .revoked_subjects
                .push(target_username.trim().to_owned());
            let after = st
                .auth
                .authenticatable_approver_count(active_cfg, Some(&simulated_ov));
            if after < 2 {
                return HttpResponse::json(
                    409,
                    &serde_json::json!({
                        "error": "удаление администратора отключит кворум Four-Eyes; требуется BreakGlass или предварительное обновление management_auth.users через Four-Eyes"
                    }),
                );
            }
        }
    }
    if let Err(e) = st.auth.delete_user(actor, target_username) {
        return HttpResponse::json(400, &serde_json::json!({"error": e}));
    }
    st.stream_registry.terminate_user(target_username);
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
        "admin_user_deleted",
        actor,
        &serde_json::json!({ "target_user": target_username }),
    );
    HttpResponse::json(
        200,
        &serde_json::json!({ "deleted": true, "username": target_username }),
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
    let required_perm = if method_upper == "DELETE" && path.starts_with("/api/v1/auth/users/") {
        Some(Permission::ManageAuth)
    } else if method_upper == "GET" && path.starts_with("/api/v1/drafts/") {
        Some(Permission::ReadStatus)
    } else if method_upper == "DELETE" && path.starts_with("/api/v1/drafts/") {
        Some(Permission::StagePolicy)
    } else if method_upper == "GET" && path.starts_with("/api/v1/revisions/") {
        Some(Permission::ReadStatus)
    } else if method_upper == "POST"
        && path.starts_with("/api/v1/revisions/")
        && path.ends_with("/stage-restore")
    {
        Some(Permission::StagePolicy)
    } else if method_upper == "POST"
        && path.starts_with("/api/v1/revisions/")
        && path.ends_with("/mark-golden")
    {
        Some(Permission::ConfirmRollback)
    } else {
        match (method_upper, path) {
            ("GET", "/api/v1/status")
            | ("GET", "/api/v1/policy/active")
            | ("GET", "/api/v1/runtime/status")
            | ("GET", "/api/v1/runtime/vpn")
            | ("GET", "/api/v1/runtime/neighbors")
            | ("GET", "/api/v1/system/update/status")
            | ("GET", "/api/v1/revisions")
            | ("GET", "/api/v1/network/host-interfaces")
            | ("POST", "/api/v1/auth/dbsc/challenge")
            | ("POST", "/api/v1/auth/dbsc/register")
            | ("POST", "/api/v1/auth/dbsc/refresh")
            | ("POST", "/api/v1/auth/webauthn/register")
            | ("GET", "/api/v1/auth/webauthn/credentials")
            | ("POST", "/api/v1/auth/webauthn/credentials/delete")
            | ("GET", "/api/v1/auth/mtls/ca.pem") => Some(Permission::ReadStatus),
            ("GET", "/api/v1/auth/users")
            | ("POST", "/api/v1/auth/users")
            | ("POST", "/api/v1/auth/users/delete")
            | ("POST", "/api/v1/auth/mtls/issue")
            | ("POST", "/api/v1/system/update/uki")
            | ("POST", "/api/v1/system/update/stage")
            | ("POST", "/api/v1/system/update/confirm")
            | ("POST", "/api/v1/system/update/rollback")
            | ("POST", "/api/v1/backup/restore")
            | ("POST", "/api/v1/system/crypto-shred") => Some(Permission::ManageAuth),
            ("GET", "/api/v1/metrics")
            | ("GET", "/api/v1/telemetry/live")
            | ("GET", "/api/v1/telemetry/interfaces")
            | ("GET", "/api/v1/runtime/rule-counters") => Some(Permission::ReadMetrics),
            ("GET", "/api/v1/audit")
            | ("POST", "/api/v1/logs/decisions")
            | ("GET", "/api/v1/runtime/conntrack")
            | ("GET", "/api/v1/diag/nftrace")
            | ("GET", "/api/v1/diag/bundle")
            | ("GET", "/api/v1/diag/self-check")
            | ("POST", "/api/v1/diag/probe")
            | ("POST", "/api/v1/diag/looking-glass/traceroute")
            | ("POST", "/api/v1/diag/looking-glass/dns")
            | ("GET", "/api/v1/diag/looking-glass/routes")
            | ("POST", "/api/v1/diag/looking-glass/bird")
            | ("GET", "/api/v1/diag/pcap/banner")
            | ("GET", "/api/v1/diag/pcap/export")
            | ("GET", "/api/v1/diag/pcapng")
            | ("POST", "/api/v1/diag/pcap/frames")
            | ("GET", "/api/v1/diag/pwru") => Some(Permission::ReadDiag),
            ("POST", "/api/v1/diag/pwru")
            | ("POST", "/api/v1/diag/nftrace")
            | ("GET", "/api/v1/secrets")
            | ("POST", "/api/v1/vpn/wireguard/keygen") => Some(Permission::StagePolicy),
            ("POST", "/api/v1/diag/pcap/full-payload")
            | ("DELETE", "/api/v1/diag/pcap/full-payload") => Some(Permission::ManageAuth),
            ("GET", "/api/v1/drafts") | ("POST", "/api/v1/drafts/diff") => {
                Some(Permission::ReadStatus)
            }
            ("POST", "/api/v1/policy/simulate") | ("POST", "/api/v1/policy/validate") => {
                Some(Permission::Simulate)
            }
            ("POST", "/api/v1/policy/stage")
            | ("POST", "/api/v1/policy/four-eyes/propose")
            | ("POST", "/api/v1/drafts")
            | ("POST", "/api/v1/drafts/propose")
            | ("POST", "/api/v1/drafts/reject") => Some(Permission::StagePolicy),
            ("POST", "/api/v1/policy/four-eyes/approve") | ("POST", "/api/v1/drafts/approve") => {
                Some(Permission::ApproveFourEyes)
            }
            ("POST", "/api/v1/policy/confirm")
            | ("POST", "/api/v1/policy/rollback")
            | ("POST", "/api/v1/secrets")
            | ("POST", "/api/v1/secrets/delete") => Some(Permission::ConfirmRollback),
            ("POST", "/api/v1/policy/revoke")
            | ("POST", "/api/v1/policy/unrevoke")
            | ("POST", "/api/v1/runtime/conntrack/kill")
            | ("POST", "/api/v1/runtime/dhcp/lease/delete")
            | ("POST", "/api/v1/ha/force-promote") => Some(Permission::EmergencyRevoke),
            ("POST", "/api/v1/backup/export") | ("POST", "/api/v1/backup/verify") => {
                Some(Permission::BackupExport)
            }
            _ => None,
        }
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

fn build_status_response<B: ControlPlaneBackend>(
    st: &ApiServerState<B>,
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
    let slot_state: BootSlotState = view
        .slot_state
        .clone()
        .or_else(|| st.slot_manager.load().ok())
        .unwrap_or_default();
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
            "role": sess.role,
            "csrf_token": sess.csrf_token,
            "active_revision": view.active_rev_id.unwrap_or(0),
            "has_active_config": view.active_config.is_some(),
            "session_mtls_bound": sess.bound_x5t_s256.is_some(),
            "pending_commit_id": view.pending_commit_id,
            "pending_ttl_sec": pending_ttl,
            "node_id": node_id,
            "slot_state": slot_state,
            "ha_state": ha_state,
            "p2": p2_summary,
        }),
    )
}

fn build_metrics_response<B: ControlPlaneBackend>(
    st: &ApiServerState<B>,
    view: &PolicyView,
    rt_opt: Option<&AgentRuntimeStatusDto>,
    uptime_secs: u64,
    conntrack_entries: u64,
    conntrack_max: u64,
) -> HttpResponse {
    let file_dropped = read_live_telemetry_file().map_or(0, |f| f.dropped_events_total);
    let dp = rt_opt.map(|r| &r.dataplane);
    let interfaces: Vec<InterfacePrometheusMetric> = st
        .iface_rates
        .latest()
        .into_iter()
        .filter(|i| i.name != "lo")
        .map(|i| InterfacePrometheusMetric {
            name: i.name,
            carrier_up: i.carrier == Some(true) || i.operstate == "up",
            rx_bytes: i.rx_bytes,
            tx_bytes: i.tx_bytes,
            rx_packets: i.rx_packets,
            tx_packets: i.tx_packets,
            rx_bps: i.rx_bps,
            tx_bps: i.tx_bps,
            rx_dropped: i.rx_dropped,
            tx_dropped: i.tx_dropped,
        })
        .collect();
    let snap = TelemetryMetricsSnapshot {
        active_revision: view.active_rev_id.unwrap_or(0),
        dropped_events_total: st.dropped_events_total.max(file_dropped),
        audit_entries_total: st.audit.total_appended(),
        revoked_rules_total: u64::try_from(view.revoked_ct_labels_len).unwrap_or(0),
        commit_confirm_pending: view.pending_commit_id.is_some(),
        nftrace_active: dp.is_some_and(|d| d.nftrace_active),
        uptime_secs,
        conntrack_entries,
        conntrack_max,
        xdp_attached_interfaces: dp
            .map_or(0, |d| u64::try_from(d.xdp_attached_ifaces).unwrap_or(0)),
        xdp_pass_packets_total: dp.map_or(0, |d| d.xdp_pass_packets),
        xdp_drop_v4_packets_total: dp.map_or(0, |d| d.xdp_drop_v4_packets),
        xdp_drop_v6_packets_total: dp.map_or(0, |d| d.xdp_drop_v6_packets),
        ips_nfq_active: dp.is_some_and(|d| d.ips_nfq_active),
        ips_nfq_queues: dp.map_or(0, |d| u64::try_from(d.ips_nfq_queues).unwrap_or(0)),
        interfaces,
    };
    HttpResponse::text(200, "text/plain; version=0.0.4", snap.render_prometheus())
}

fn build_live_telemetry_response<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    view: &PolicyView,
    now_unix: u64,
) -> HttpResponse {
    let file_metrics = read_live_telemetry_file();
    let needs_proc_fallback = file_metrics
        .as_ref()
        .is_none_or(|f| f.mem_total_kb.is_none() || f.mem_available_kb.is_none());
    let proc_health = needs_proc_fallback.then(|| collect_system_health(Path::new("/proc"), 0));
    let banner = st.pcap_ring.banner_status(now_unix);

    let ring_events = file_metrics.as_ref().map_or(0, |f| f.ring_events);
    let dropped_events_total = st
        .dropped_events_total
        .max(file_metrics.as_ref().map_or(0, |f| f.dropped_events_total));
    let top_sources = file_metrics
        .as_ref()
        .map(|f| f.top_sources.clone())
        .unwrap_or_default();
    let per_core_softirq_delta_x10 = file_metrics
        .as_ref()
        .map(|f| f.per_core_softirq_delta_x10.clone())
        .unwrap_or_default();
    let mem_total_kb = file_metrics
        .as_ref()
        .and_then(|f| f.mem_total_kb)
        .or_else(|| proc_health.as_ref().map(|h| h.mem_total_kb))
        .unwrap_or(0);
    let mem_available_kb = file_metrics
        .as_ref()
        .and_then(|f| f.mem_available_kb)
        .or_else(|| proc_health.as_ref().map(|h| h.mem_available_kb))
        .unwrap_or(0);
    let psi_cpu_some_avg10_x100 = file_metrics
        .as_ref()
        .and_then(|f| f.psi_cpu_some_avg10_x100)
        .or_else(|| proc_health.as_ref().map(|h| h.psi_cpu_some_avg10_x100))
        .unwrap_or(0);
    let psi_mem_some_avg10_x100 = file_metrics
        .as_ref()
        .and_then(|f| f.psi_mem_some_avg10_x100)
        .or_else(|| proc_health.as_ref().map(|h| h.psi_mem_some_avg10_x100))
        .unwrap_or(0);

    let flash_write_kb_per_sec = file_metrics
        .as_ref()
        .and_then(|f| f.flash_write_kb_per_sec)
        .or_else(|| proc_health.as_ref().map(|h| h.flash_write_kb_per_sec))
        .unwrap_or(0);

    HttpResponse::json(
        200,
        &serde_json::json!({
            "active_revision": view.active_rev_id.unwrap_or(0),
            "ring_events": ring_events,
            "dropped_events_total": dropped_events_total,
            "audit_entries": st.audit.total_appended(),
            "pcap_packets": banner.packet_count,
            "pcap_used_bytes": banner.used_bytes,
            "revoked_cidrs": view.revocation_overlay.revoked_cidrs.len(),
            "revoked_labels": view.revoked_ct_labels_len,
            "mem_total_kb": mem_total_kb,
            "mem_available_kb": mem_available_kb,
            "psi_cpu_some_avg10_x100": psi_cpu_some_avg10_x100,
            "psi_mem_some_avg10_x100": psi_mem_some_avg10_x100,
            "flash_write_kb_per_sec": flash_write_kb_per_sec,
            "per_core_softirq_delta_x10": per_core_softirq_delta_x10,
            "top_sources": top_sources,
        }),
    )
}

fn build_ssrf_policy_from_config(active_cfg: Option<&FirewallConfig>) -> SsrfPolicy {
    let mut policy = SsrfPolicy {
        gateway_ips: Vec::new(),
        vrf_mgmt_cidrs: Vec::new(),
        allow_rfc1918: false,
    };
    if let Some(cfg) = active_cfg {
        for iface in &cfg.node_local.interfaces {
            let is_mgmt = iface.zone.as_deref() == Some("mgmt")
                || iface.master_vrf.as_deref() == Some("vrf-mgmt")
                || matches!(iface.kind, firewall_config::InterfaceKind::VrfMgmt);
            for addr in &iface.node_addresses {
                policy.gateway_ips.push(addr.addr());
                if is_mgmt {
                    policy.vrf_mgmt_cidrs.push(*addr);
                }
            }
            for vip in &iface.floating_vips {
                policy.gateway_ips.push(vip.address.addr());
                if is_mgmt {
                    policy.vrf_mgmt_cidrs.push(vip.address);
                }
            }
        }
        policy.vrf_mgmt_cidrs.extend(
            cfg.cluster_shared
                .management_auth
                .web_portal
                .allowed_cidrs
                .iter()
                .copied(),
        );
    }
    policy
}

fn build_self_check_report(active_cfg: Option<FirewallConfig>) -> firewall_diag::SelfCheckReport {
    let proc_sys = Path::new("/proc/sys");
    let plan = active_cfg
        .as_ref()
        .and_then(|cfg| compile_policy(cfg, &CompileContext::default()).ok())
        .map_or_else(plan_boot_lockdown, |ir| {
            let ram_mb = read_total_ram_mb();
            plan_policy_sysctls(&ir, ram_mb)
        });
    let expected: Vec<(String, String)> = plan.entries.into_iter().take(32).collect();
    let mut report = run_sysctl_self_check(proc_sys, &expected);
    let br_check = check_bridge_netfilter_disabled(proc_sys);
    if !br_check.passed {
        report.overall_ok = false;
    }
    report.checks.push(br_check);
    report
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn read_sysfs_uevent_fields(dir: &Path) -> (Option<String>, Option<String>) {
    let Ok(raw) = fs::read_to_string(dir.join("device/uevent")) else {
        return (None, None);
    };
    let mut driver = None;
    let mut pci = None;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("DRIVER=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                driver = Some(trimmed.to_owned());
            }
        } else if let Some(val) = line.strip_prefix("PCI_SLOT_NAME=") {
            pci = normalize_pci_match(val);
        }
    }
    (driver, pci)
}

fn collect_host_sysfs_interfaces() -> Vec<HostInterfaceDto> {
    let net_root = Path::new("/sys/class/net");
    let Ok(entries) = fs::read_dir(net_root) else {
        return Vec::new();
    };

    let mut link_kinds: BTreeMap<String, String> = BTreeMap::new();
    let mut addrs_by_ifindex: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut dyn_addrs_by_ifindex: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut perm_addrs_by_ifindex: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut v4_gw_by_ifname: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut v6_gw_by_ifname: BTreeMap<String, (u32, String)> = BTreeMap::new();
    if let Ok(mut rt) = RtNetlinkClient::open() {
        if let Ok(links) = rt.list_links() {
            for (name, info) in links {
                if let Some(k) = info.info_kind {
                    link_kinds.insert(name, k);
                }
            }
        }
        if let Ok(addrs) = rt.list_addresses() {
            for a in addrs {
                if a.scope != RT_SCOPE_UNIVERSE {
                    continue;
                }
                let s = a.address.to_string();
                let entry = addrs_by_ifindex.entry(a.ifindex).or_default();
                if !entry.contains(&s) {
                    entry.push(s.clone());
                }
                if (a.flags & IFA_F_PERMANENT) == 0 {
                    let dyn_entry = dyn_addrs_by_ifindex.entry(a.ifindex).or_default();
                    if !dyn_entry.contains(&s) {
                        dyn_entry.push(s);
                    }
                } else {
                    let perm_entry = perm_addrs_by_ifindex.entry(a.ifindex).or_default();
                    if !perm_entry.contains(&s) {
                        perm_entry.push(s);
                    }
                }
            }
        }
        if let Ok(routes) = rt.dump_routes(None) {
            for r in routes {
                if r.route_type != "unicast" {
                    continue;
                }
                let (Some(ifname), Some(gw)) = (r.interface, r.gateway) else {
                    continue;
                };
                if r.family == "ipv4" && r.destination == "0.0.0.0/0" {
                    let replace = v4_gw_by_ifname
                        .get(&ifname)
                        .is_none_or(|(best_m, _)| r.metric < *best_m);
                    if replace {
                        v4_gw_by_ifname.insert(ifname, (r.metric, gw.to_string()));
                    }
                } else if r.family == "ipv6" && r.destination == "::/0" {
                    let replace = v6_gw_by_ifname
                        .get(&ifname)
                        .is_none_or(|(best_m, _)| r.metric < *best_m);
                    if replace {
                        v6_gw_by_ifname.insert(ifname, (r.metric, gw.to_string()));
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name.contains('/') || name.contains("..") {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() || !dir.join("ifindex").exists() {
            continue;
        }
        let ifindex = read_sysfs_trimmed(&dir.join("ifindex")).and_then(|v| v.parse::<u32>().ok());
        let is_virtual = fs::canonicalize(&dir)
            .map(|p| p.to_string_lossy().contains("/devices/virtual/"))
            .unwrap_or(true);
        let mac = read_sysfs_trimmed(&dir.join("address"))
            .unwrap_or_else(|| "00:00:00:00:00:00".to_owned());
        let operstate =
            read_sysfs_trimmed(&dir.join("operstate")).unwrap_or_else(|| "unknown".to_owned());
        let carrier = read_sysfs_trimmed(&dir.join("carrier")).and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
        let speed_mbps = read_sysfs_trimmed(&dir.join("speed"))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&s| s > 0);
        let mtu = read_sysfs_trimmed(&dir.join("mtu")).and_then(|v| v.parse::<u32>().ok());
        let rx_bytes = read_sysfs_trimmed(&dir.join("statistics/rx_bytes"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let tx_bytes = read_sysfs_trimmed(&dir.join("statistics/tx_bytes"))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let (driver, pci_address) = read_sysfs_uevent_fields(&dir);
        let master = fs::read_link(dir.join("master"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let link_kind = link_kinds.get(&name).cloned().unwrap_or_else(|| {
            if name == "lo" {
                "loopback".to_owned()
            } else if !is_virtual {
                "physical".to_owned()
            } else {
                "virtual".to_owned()
            }
        });
        let addresses = ifindex
            .and_then(|idx| addrs_by_ifindex.get(&idx).cloned())
            .unwrap_or_default();
        let dynamic_addresses = ifindex
            .and_then(|idx| dyn_addrs_by_ifindex.get(&idx).cloned())
            .unwrap_or_default();
        let permanent_addresses = ifindex
            .and_then(|idx| perm_addrs_by_ifindex.get(&idx).cloned())
            .unwrap_or_default();
        let ipv4_gateway = v4_gw_by_ifname.get(&name).map(|(_, gw)| gw.clone());
        let ipv6_gateway = v6_gw_by_ifname.get(&name).map(|(_, gw)| gw.clone());
        out.push(HostInterfaceDto {
            name,
            ifindex,
            mac,
            operstate,
            carrier,
            speed_mbps,
            mtu,
            is_virtual,
            link_kind,
            driver,
            pci_address,
            master,
            addresses,
            dynamic_addresses,
            permanent_addresses,
            ipv4_gateway,
            ipv6_gateway,
            rx_bytes,
            tx_bytes,
        });
    }
    out.sort_by(|a, b| {
        a.is_virtual
            .cmp(&b.is_virtual)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn collect_host_interface_warnings(
    ir: &PolicyIr,
    host_ifaces: &[HostInterfaceDto],
) -> Vec<HostInterfaceWarningDto> {
    let available_phys: Vec<&str> = host_ifaces
        .iter()
        .filter(|h| !h.is_virtual && h.name != "lo")
        .map(|h| h.name.as_str())
        .collect();
    let avail_list = if available_phys.is_empty() {
        "none detected".to_owned()
    } else {
        available_phys.join(", ")
    };

    let mut warnings = Vec::new();
    for ci in &ir.network.ordered_interfaces {
        if ci.kind != InterfaceKind::Physical {
            continue;
        }
        let matched = if let Some(ref hw) = ci.pci_or_mac_match {
            host_ifaces.iter().any(|h| {
                h.mac.eq_ignore_ascii_case(hw)
                    || h.pci_address
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(hw))
            })
        } else {
            host_ifaces.iter().any(|h| h.name == ci.name)
        };
        if !matched {
            let detail = match &ci.pci_or_mac_match {
                Some(hw) => format!(
                    "Physical interface '{}' (hardware match '{}') does not match any detected NIC on this host (available physical NICs: {avail_list}).",
                    ci.name, hw
                ),
                None => format!(
                    "Physical interface '{}' does not exist on this host (available physical NICs: {avail_list}).",
                    ci.name
                ),
            };
            warnings.push(HostInterfaceWarningDto {
                interface: ci.name.clone(),
                message: detail,
            });
        }
    }
    warnings
}

fn build_diag_response<B: ControlPlaneBackend>(
    st: &mut ApiServerState<B>,
    view: &PolicyView,
    now_unix: u64,
    revisions: Option<&RevisionRingSummaryDto>,
    runtime_status: Option<&AgentRuntimeStatusDto>,
    self_check: Option<&firewall_diag::SelfCheckReport>,
) -> HttpResponse {
    let pcap_banner = st.pcap_ring.banner_status(now_unix);
    let pcap_len = st.pcap_ring.export_pcapng_bytes(now_unix).len();
    let status_doc = serde_json::json!({
        "node_id": view.active_config.as_ref().map(|c| c.node_local.node_id.clone()),
        "active_revision": view.active_rev_id,
        "pending_commit_id": view.pending_commit_id,
        "pcapng_headers_only_bytes": pcap_len,
        "revocation_epoch": view.revocation_overlay.security_epoch,
        "audit_total_appended": st.audit.total_appended(),
        "audit_historical_loaded": st.audit.historical_entries().len(),
    });
    let active_policy_doc = view
        .active_config
        .as_ref()
        .and_then(|c| serde_json::to_value(c).ok())
        .unwrap_or(serde_json::Value::Null);
    let overlay_doc =
        serde_json::to_value(&view.revocation_overlay).unwrap_or(serde_json::Value::Null);
    let revisions_doc = revisions
        .and_then(|r| serde_json::to_value(r).ok())
        .unwrap_or(serde_json::Value::Null);
    let runtime_doc = runtime_status
        .and_then(|r| serde_json::to_value(r).ok())
        .unwrap_or(serde_json::Value::Null);
    let self_check_doc = self_check
        .and_then(|s| serde_json::to_value(s).ok())
        .unwrap_or(serde_json::Value::Null);
    let pcap_banner_doc = serde_json::to_value(&pcap_banner).unwrap_or(serde_json::Value::Null);
    let audit_entries: Vec<serde_json::Value> = st
        .audit
        .recent_entries(500)
        .into_iter()
        .map(|rec| {
            let payload_json = serde_json::from_slice::<serde_json::Value>(&rec.entry.payload_jcs)
                .unwrap_or_else(|_| {
                    serde_json::Value::String(
                        String::from_utf8_lossy(&rec.entry.payload_jcs).into_owned(),
                    )
                });
            serde_json::json!({
                "seq": rec.entry.seq,
                "boot_epoch": rec.entry.boot_epoch,
                "timestamp_utc_ms": rec.entry.timestamp_utc_ms,
                "event_kind": rec.entry.event_kind,
                "actor": rec.entry.actor,
                "payload": payload_json,
                "crc32c": rec.crc32c,
            })
        })
        .collect();
    let audit_doc = serde_json::json!({
        "crc32c_valid": st.audit.verify_crc32c_all(),
        "entries": audit_entries,
    });
    let bundle = build_sanitized_support_bundle(
        &format!("unix:{now_unix}"),
        &[
            ("status.json", &status_doc),
            ("active_policy.json", &active_policy_doc),
            ("revocation_overlay.json", &overlay_doc),
            ("revisions.json", &revisions_doc),
            ("runtime_status.json", &runtime_doc),
            ("self_check.json", &self_check_doc),
            ("pcap_banner.json", &pcap_banner_doc),
            ("audit_recent.json", &audit_doc),
        ],
        &[],
        st.crypto_pan.as_ref(),
    );
    HttpResponse::json(200, &bundle)
}

fn sim_spec_to_packet(spec: SimPacketSpec) -> SimulatedPacket {
    SimulatedPacket {
        ingress_iface: spec.ingress_iface,
        vrf_name: spec.vrf_name,
        src_ip: spec.src_ip,
        dst_ip: spec.dst_ip,
        proto: spec.proto,
        src_port: spec.src_port,
        dst_port: spec.dst_port,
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
    let proto = match sim
        .proto
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("udp") => PROTO_UDP,
        Some("sctp") => 132,
        Some("icmp") => PROTO_ICMP,
        Some("icmpv6") => PROTO_ICMPV6,
        _ => PROTO_TCP,
    };
    let is_icmp = matches!(proto, PROTO_ICMP | PROTO_ICMPV6);
    let src_port = if is_icmp {
        None
    } else {
        Some(sim.src_port.unwrap_or(45000))
    };
    let dst_port = if is_icmp { None } else { sim.dst_port };
    let vrf_name = sim
        .vrf_name
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    SimPacketSpec {
        ingress_iface: sim.ingress_iface,
        vrf_name,
        src_ip: sim.src_ip,
        dst_ip: sim.dst_ip,
        proto,
        src_port,
        dst_port,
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
pub async fn serve_tls_with_listener<B: ControlPlaneBackend>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<ApiServerState<B>>>,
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
                peer.ip().to_canonical(),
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
pub async fn serve_http_with_listener<B: ControlPlaneBackend>(
    listener: TcpListener,
    state: Arc<Mutex<ApiServerState<B>>>,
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
                peer.ip().to_canonical(),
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
pub async fn serve_http<B: ControlPlaneBackend>(
    listen_addr: &str,
    state: Arc<Mutex<ApiServerState<B>>>,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let my_euid = rustix::process::geteuid().as_raw();
            if meta.uid() != my_euid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "запрещено удалять существующий api-mtls.sock чужого владельца UID={} (ожидался {my_euid})",
                        meta.uid()
                    ),
                ));
            }
        }
        fs::remove_file(sock_path)?;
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
pub async fn serve_mtls_uds_with_listener<B: ControlPlaneBackend>(
    listener: UnixListener,
    allowed_uids: Vec<u32>,
    state: Arc<Mutex<ApiServerState<B>>>,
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
pub async fn serve_mtls_uds<B: ControlPlaneBackend>(
    sock_path: &Path,
    allowed_uids: Vec<u32>,
    state: Arc<Mutex<ApiServerState<B>>>,
) -> Result<(), std::io::Error> {
    let listener = bind_mtls_uds(sock_path)?;
    serve_mtls_uds_with_listener(listener, allowed_uids, state).await
}

async fn write_http_response_and_close<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &HttpResponse,
    io_timeout: Duration,
) {
    let bytes = resp.to_http_bytes();
    let _ = tokio::time::timeout(io_timeout, async {
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        let _ = stream.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await;
}

async fn handle_connection_ext<S: AsyncRead + AsyncWrite + Unpin, B: ControlPlaneBackend>(
    mut stream: S,
    peer_ip: IpAddr,
    require_mtls_cert_header: bool,
    tls_peer_cert_der: Option<Vec<u8>>,
    mut req_permit: Option<OwnedSemaphorePermit>,
    sse_sem: Arc<Semaphore>,
    state: Arc<Mutex<ApiServerState<B>>>,
) -> Result<(), std::io::Error> {
    let io_timeout = Duration::from_secs(HTTP_IO_TIMEOUT_SECS);
    let req = match tokio::time::timeout(io_timeout, read_http1_request(&mut stream)).await {
        Ok(Ok(Some(r))) => r,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(code)) => {
            let resp = HttpResponse::json(code, &serde_json::json!({"error": "malformed request"}));
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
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
        write_http_response_and_close(&mut stream, &resp, io_timeout).await;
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

    let backend = { state.lock().await.backend.clone() };
    let verified_mtls: Option<PresentedMtlsIdentity> = if let Some(b64_cert) = cert_b64_to_verify {
        match backend.verify_client_cert(b64_cert, now).await {
            Ok(id) => id,
            Err(err) => {
                let resp = err.into_http_response();
                write_http_response_and_close(&mut stream, &resp, io_timeout).await;
                return Ok(());
            }
        }
    } else if require_mtls_cert_header {
        if backend.supports_client_ca() {
            let resp = HttpResponse::json(
                401,
                &serde_json::json!({"error": "mTLS client cert required"}),
            );
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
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
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
            return Ok(());
        };
        // Освобождаем слот обычного HTTP-запроса ДО перехода в долгоживущий цикл SSE!
        drop(req_permit.take());
        let sfs = header_ci(&req.headers, "sec-fetch-site");
        if !validate_read_sec_fetch(sfs) {
            let resp =
                HttpResponse::json(403, &serde_json::json!({"error": "cross-site SSE denied"}));
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
            return Ok(());
        }
        let Some(sid) = extract_session_cookie(&req.headers) else {
            let resp = HttpResponse::json(401, &serde_json::json!({"error": "session required"}));
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
            return Ok(());
        };

        let sess_opt = {
            let mut guard = state.lock().await;
            guard.auth.get_and_touch_session(
                &sid,
                verified_mtls.as_ref().map(|m| m.x5t_s256.as_str()),
                now,
            )
        };
        let Some(mut sess) = sess_opt else {
            let resp = HttpResponse::json(401, &serde_json::json!({"error": "invalid session"}));
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
            return Ok(());
        };

        // Проверка StrictMtlsFido2 + DBSC + DPoP + RBAC + RevocationOverlayV1 + allowed_source_cidrs ДО открытия SSE!
        let view = match backend.fetch_policy_view().await {
            Ok(v) => v,
            Err(err) => {
                let resp = err.into_http_response();
                write_http_response_and_close(&mut stream, &resp, io_timeout).await;
                return Ok(());
            }
        };
        let active_cfg = view.active_config;
        let overlay = view.revocation_overlay;

        if let Some(cfg) = active_cfg.as_ref() {
            let mut guard = state.lock().await;
            guard.auth.sync_from_firewall_config(cfg);
        }
        if let Err(resp) =
            check_strict_mtls_policy(active_cfg.as_ref(), &sess, verified_mtls.as_ref())
        {
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
            return Ok(());
        }
        {
            let mut guard = state.lock().await;
            let extra_ports = collect_trusted_ports(&guard.dual_bind, view.pending_web_port);
            if let Err(resp) = enforce_p2_dbsc_and_dpop(
                &mut guard.auth,
                &req,
                &mut sess,
                verified_mtls.as_ref(),
                active_cfg.as_ref(),
                &extra_ports,
                now,
            ) {
                write_http_response_and_close(&mut stream, &resp, io_timeout).await;
                return Ok(());
            }
        }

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
            write_http_response_and_close(&mut stream, &resp, io_timeout).await;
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
        let mut decision_tick = tokio::time::interval(Duration::from_secs(2));
        decision_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut seen_event_keys: BTreeSet<String> = BTreeSet::new();
        let mut seen_event_order: VecDeque<String> = VecDeque::new();
        for ev in collect_merged_security_events_raw(&backend).await {
            let key = security_event_dedup_key(&ev);
            if seen_event_keys.insert(key.clone()) {
                seen_event_order.push_back(key);
                if seen_event_order.len() > 2048
                    && let Some(old) = seen_event_order.pop_front()
                {
                    seen_event_keys.remove(&old);
                }
            }
        }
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
                _ = decision_tick.tick() => {
                    let mut fresh = Vec::new();
                    for ev in collect_merged_security_events_raw(&backend).await.into_iter().rev() {
                        let key = security_event_dedup_key(&ev);
                        if seen_event_keys.insert(key.clone()) {
                            seen_event_order.push_back(key);
                            if seen_event_order.len() > 2048
                                && let Some(old) = seen_event_order.pop_front()
                            {
                                seen_event_keys.remove(&old);
                            }
                            fresh.push(ev);
                        }
                    }
                    if !fresh.is_empty() {
                        {
                            let guard = state.lock().await;
                            if let Some(cp) = guard.crypto_pan.as_ref() {
                                anonymize_security_events(&mut fresh, cp);
                            }
                        }
                        let mut failed = false;
                        for ev in fresh.into_iter().take(32) {
                            let payload = serde_json::json!({
                                "event": "security_decision",
                                "decision": ev,
                            });
                            let frame = format!("data: {payload}\n\n");
                            let write_res = tokio::time::timeout(write_timeout, async {
                                stream.write_all(frame.as_bytes()).await?;
                                stream.flush().await
                            })
                            .await;
                            if !matches!(write_res, Ok(Ok(()))) {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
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

    let mut access = StateAccess::Shared(&state);
    let (resp, port_transition) =
        route_http_request(&mut access, &req, peer_ip, verified_mtls.as_ref(), now).await;

    let mut final_resp = resp;
    match port_transition {
        Some(PortTransition::DualBind(sec_port)) => {
            if let Err(e) = ensure_secondary_for_state(Arc::clone(&state), sec_port).await {
                let has_live_primary = state.lock().await.dual_bind.active_primary_port().is_some();
                eprintln!(
                    "firewall-api: не удалось открыть Dual-Bind слушатель на порту {sec_port}: {e}"
                );
                if has_live_primary {
                    let rollback_res =
                        rollback_staged_after_dual_bind_failure(Arc::clone(&state)).await;
                    final_resp = HttpResponse::json(
                        500,
                        &serde_json::json!({
                            "error": format!("не удалось открыть Dual-Bind слушатель на новом порту {sec_port}: {e}; кандидат откачен для предотвращения самоблокировки"),
                            "rollback_ok": rollback_res.is_ok(),
                            "rollback_error": rollback_res.err(),
                        }),
                    );
                }
            }
        }
        Some(PortTransition::StageRebindPrimary(new_port)) => {
            if let Err(e) = rebind_primary_for_state(Arc::clone(&state), new_port).await {
                let has_live_primary = state.lock().await.dual_bind.active_primary_port().is_some();
                eprintln!(
                    "firewall-api: не удалось перепривязать основной слушатель на порт {new_port}: {e}"
                );
                if has_live_primary {
                    let rollback_res =
                        rollback_staged_after_dual_bind_failure(Arc::clone(&state)).await;
                    final_resp = HttpResponse::json(
                        500,
                        &serde_json::json!({
                            "error": format!("не удалось перепривязать слушатель на новый порт {new_port}: {e}; кандидат откачен для предотвращения самоблокировки"),
                            "rollback_ok": rollback_res.is_ok(),
                            "rollback_error": rollback_res.err(),
                        }),
                    );
                }
            }
        }
        Some(PortTransition::PostCommitRebindPrimary(target_port)) => {
            if let Err(e) = rebind_primary_for_state(Arc::clone(&state), target_port).await {
                eprintln!(
                    "firewall-api: ошибка перепривязки основного слушателя на порт {target_port}: {e}"
                );
            }
        }
        None => {}
    }

    write_http_response_and_close(&mut stream, &final_resp, io_timeout).await;
    Ok(())
}

async fn rollback_staged_after_dual_bind_failure<B: ControlPlaneBackend>(
    state: Arc<Mutex<ApiServerState<B>>>,
) -> Result<(), String> {
    let backend = {
        let mut guard = state.lock().await;
        guard.dual_bind.stop_secondary();
        guard.backend.clone()
    };
    backend.rollback_pending().await.map_err(|e| match e {
        BackendError::BadRequest(m)
        | BackendError::Unauthorized(m)
        | BackendError::Forbidden(m)
        | BackendError::NotFound(m)
        | BackendError::Conflict(m)
        | BackendError::PreconditionFailed(m)
        | BackendError::Unavailable(m)
        | BackendError::Internal(m) => m,
    })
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
    let version = parts.next().ok_or(400u16)?;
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
        if key == "host" {
            if headers.contains_key("host") || val.is_empty() {
                // RFC 9112 §3.2: дубликат или пустой Host запрещён
                return Err(400);
            }
            headers.insert(key, val);
        } else if key == "content-length" {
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

    if version.eq_ignore_ascii_case("HTTP/1.1")
        && !headers.get("host").is_some_and(|h| !h.is_empty())
    {
        return Err(400);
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

fn security_event_dedup_key(ev: &SecurityEvent) -> String {
    format!(
        "{}|{}|{}|{}|{:?}|{:?}|{}|{:?}|{:?}",
        ev.timestamp_utc_ms,
        ev.src_ip,
        ev.dst_ip,
        ev.proto,
        ev.src_port,
        ev.dst_port,
        ev.verdict,
        ev.rule_id,
        ev.reason
    )
}

async fn collect_merged_security_events_raw<B: ControlPlaneBackend>(
    backend: &B,
) -> Vec<SecurityEvent> {
    let mut merged = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(file_metrics) = read_live_telemetry_file() {
        for ev in file_metrics.recent_events {
            if seen.insert(security_event_dedup_key(&ev)) {
                merged.push(ev);
            }
        }
    }
    if let Ok(rt) = backend.get_runtime_status().await {
        for ev in rt.dataplane.recent_security_events {
            if seen.insert(security_event_dedup_key(&ev)) {
                merged.push(ev);
            }
        }
    }
    merged.sort_by_key(|a| std::cmp::Reverse(a.timestamp_utc_ms));
    merged
}

fn anonymize_security_events(events: &mut [SecurityEvent], cp: &CryptoPan) {
    for ev in events {
        if let Ok(src) = cp.anonymize_ip(ev.src_ip) {
            ev.src_ip = src;
        }
        if let Ok(dst) = cp.anonymize_ip(ev.dst_ip) {
            ev.dst_ip = dst;
        }
    }
}

fn parse_dns_qtype(raw: &str) -> Result<(u16, String), String> {
    let up = raw.trim().to_ascii_uppercase();
    let code = match up.as_str() {
        "" | "A" => DNS_TYPE_A,
        "NS" => DNS_TYPE_NS,
        "CNAME" => DNS_TYPE_CNAME,
        "SOA" => DNS_TYPE_SOA,
        "PTR" => DNS_TYPE_PTR,
        "MX" => DNS_TYPE_MX,
        "TXT" => 16,
        "AAAA" => DNS_TYPE_AAAA,
        "SRV" => DNS_TYPE_SRV,
        "DS" => DNS_TYPE_DS,
        "RRSIG" => DNS_TYPE_RRSIG,
        "DNSKEY" => DNS_TYPE_DNSKEY,
        "SVCB" => DNS_TYPE_SVCB,
        "HTTPS" => DNS_TYPE_HTTPS,
        "CAA" => 257,
        other => match other.parse::<u16>() {
            Ok(v) if v >= 1 => v,
            _ => {
                return Err(format!(
                    "unsupported DNS qtype '{raw}' (use A, AAAA, CNAME, MX, NS, TXT, SOA, PTR, SRV, DS, DNSKEY, RRSIG, HTTPS, CAA, or numeric 1..=65535)"
                ));
            }
        },
    };
    Ok((code, dns_rr_type_name(code)))
}

fn dns_rr_type_name(rtype: u16) -> String {
    match rtype {
        DNS_TYPE_A => "A".to_owned(),
        DNS_TYPE_NS => "NS".to_owned(),
        DNS_TYPE_CNAME => "CNAME".to_owned(),
        DNS_TYPE_SOA => "SOA".to_owned(),
        DNS_TYPE_PTR => "PTR".to_owned(),
        DNS_TYPE_MX => "MX".to_owned(),
        16 => "TXT".to_owned(),
        DNS_TYPE_AAAA => "AAAA".to_owned(),
        DNS_TYPE_SRV => "SRV".to_owned(),
        DNS_TYPE_DS => "DS".to_owned(),
        DNS_TYPE_RRSIG => "RRSIG".to_owned(),
        DNS_TYPE_DNSKEY => "DNSKEY".to_owned(),
        DNS_TYPE_SVCB => "SVCB".to_owned(),
        DNS_TYPE_HTTPS => "HTTPS".to_owned(),
        257 => "CAA".to_owned(),
        DNS_TYPE_OPT => "OPT".to_owned(),
        other => format!("TYPE{other}"),
    }
}

fn dns_rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

fn format_dns_rr_summary(rr: &ParsedDnsRr) -> serde_json::Value {
    let data = match rr.rtype {
        DNS_TYPE_A if rr.rdata.len() == 4 => {
            Ipv4Addr::new(rr.rdata[0], rr.rdata[1], rr.rdata[2], rr.rdata[3]).to_string()
        }
        DNS_TYPE_AAAA if rr.rdata.len() == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&rr.rdata);
            Ipv6Addr::from(b).to_string()
        }
        DNS_TYPE_CNAME | DNS_TYPE_NS | DNS_TYPE_PTR => decode_uncompressed_dns_name(&rr.rdata, 0)
            .map_or_else(|| hex::encode(&rr.rdata), |(name, _)| name),
        DNS_TYPE_MX if rr.rdata.len() >= 3 => {
            let pref = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
            let exch = decode_uncompressed_dns_name(&rr.rdata, 2)
                .map_or_else(|| hex::encode(&rr.rdata[2..]), |(n, _)| n);
            format!("{pref} {exch}")
        }
        16 => {
            // TXT record: one or more <len><bytes> chunks
            let mut parts = Vec::new();
            let mut pos = 0usize;
            while pos < rr.rdata.len() {
                let len = usize::from(rr.rdata[pos]);
                pos += 1;
                if pos + len > rr.rdata.len() {
                    break;
                }
                parts.push(String::from_utf8_lossy(&rr.rdata[pos..pos + len]).into_owned());
                pos += len;
            }
            if parts.is_empty() {
                hex::encode(&rr.rdata)
            } else {
                parts.join(" ")
            }
        }
        DNS_TYPE_SOA => parse_soa_rdata(&rr.rdata).map_or_else(
            || hex::encode(&rr.rdata),
            |s| {
                format!(
                    "{} {} serial={} refresh={} retry={} expire={} min={}",
                    s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
                )
            },
        ),
        DNS_TYPE_SRV if rr.rdata.len() >= 7 => {
            let prio = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
            let weight = u16::from_be_bytes([rr.rdata[2], rr.rdata[3]]);
            let port = u16::from_be_bytes([rr.rdata[4], rr.rdata[5]]);
            let target = decode_uncompressed_dns_name(&rr.rdata, 6)
                .map_or_else(|| hex::encode(&rr.rdata[6..]), |(n, _)| n);
            format!("{prio} {weight} {port} {target}")
        }
        DNS_TYPE_DS => parse_ds_rdata(&rr.rdata).map_or_else(
            || hex::encode(&rr.rdata),
            |ds| {
                format!(
                    "key_tag={} alg={} digest_type={} {}",
                    ds.key_tag,
                    ds.algorithm,
                    ds.digest_type,
                    hex::encode(&ds.digest)
                )
            },
        ),
        DNS_TYPE_DNSKEY => parse_dnskey_rdata(&rr.rdata).map_or_else(
            || hex::encode(&rr.rdata),
            |dk| {
                format!(
                    "flags={} proto={} alg={} key_len={}",
                    dk.flags,
                    dk.protocol,
                    dk.algorithm,
                    dk.public_key.len()
                )
            },
        ),
        DNS_TYPE_RRSIG => parse_rrsig_rdata(&rr.rdata).map_or_else(
            || hex::encode(&rr.rdata),
            |sig| {
                format!(
                    "covered={} alg={} key_tag={} signer={}",
                    dns_rr_type_name(sig.type_covered),
                    sig.algorithm,
                    sig.key_tag,
                    sig.signer_name
                )
            },
        ),
        _ => format!("hex:{}", hex::encode(&rr.rdata)),
    };
    serde_json::json!({
        "name": rr.name,
        "type": dns_rr_type_name(rr.rtype),
        "rtype": rr.rtype,
        "ttl": rr.ttl,
        "data": data,
    })
}

async fn run_dns_looking_glass(
    req: DnsLookingGlassReq,
    active_cfg: Option<&FirewallConfig>,
    policy: &SsrfPolicy,
) -> Result<serde_json::Value, (u16, String)> {
    let qname = req.qname.trim().trim_end_matches('.').to_ascii_lowercase();
    if qname.is_empty()
        || qname.len() > 253
        || !qname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err((
            400,
            "invalid DNS qname (allowed ASCII labels 1..=253)".to_owned(),
        ));
    }
    let (qtype, qtype_label) = parse_dns_qtype(&req.qtype).map_err(|e| (400, e))?;
    let mode = req.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "upstream" | "rust_recursor") {
        return Err((
            400,
            "unsupported mode: expected 'upstream' or 'rust_recursor'".to_owned(),
        ));
    }

    let timeout = Duration::from_millis(req.timeout_ms.clamp(250, 8_000));
    let mut txid_bytes = [0u8; 2];
    let _ = aws_lc_rs::rand::fill(&mut txid_bytes);
    let txid = u16::from_be_bytes(txid_bytes);
    let mut wire_query = build_iterative_edns0_query(txid, &qname, qtype, req.dnssec_do);
    // Set RD=1 for standard recursive lookup (SafeRustRecursor also accepts RD=1).
    if wire_query.len() >= 4 {
        wire_query[2..4].copy_from_slice(&DNS_FLAG_RD.to_be_bytes());
    }

    let started = Instant::now();
    let (resp_wire, server_label, truncated_tcp_fallback, recursor_stats_json) =
        if mode == "rust_recursor" {
            let rec_cfg = active_cfg
                .map(|c| c.cluster_shared.ti_and_dns.dns_proxy.rust_recursor.clone())
                .unwrap_or_default();
            let recursor = SafeRustRecursor::new(rec_cfg);
            let (raw, stats) = tokio::time::timeout(
                timeout,
                recursor.resolve_iterative(&wire_query, Some(current_unix_sec())),
            )
            .await
            .map_err(|_| (504, "rust_recursor DNS lookup timed out".to_owned()))?
            .map_err(|e| (502, format!("rust_recursor lookup failed: {e}")))?;
            let stats_val = serde_json::json!({
                "total_queries_sent": stats.total_queries_sent,
                "dnssec_validated": stats.dnssec_validated,
                "blocked_by_rpz_ns": stats.blocked_by_rpz_ns,
                "rejected_out_of_bailiwick_glue": stats.rejected_out_of_bailiwick_glue,
            });
            (
                raw,
                "rust_recursor(iterative)".to_owned(),
                false,
                Some(stats_val),
            )
        } else {
            let target_addr: SocketAddr = if let Some(raw_srv) = req
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(sa) = raw_srv.parse::<SocketAddr>() {
                    if sa.port() == 0 {
                        return Err((400, "DNS server port must be 1..=65535".to_owned()));
                    }
                    validate_probe_ip(sa.ip(), policy).map_err(|e| (403, e))?;
                    sa
                } else if let Ok(ip) = raw_srv.parse::<IpAddr>() {
                    validate_probe_ip(ip, policy).map_err(|e| (403, e))?;
                    SocketAddr::new(ip, 53)
                } else {
                    resolve_and_pin_target_async(raw_srv, 53, policy)
                        .await
                        .map_err(|e| {
                            let code = if e.starts_with("SSRF blocked") {
                                403
                            } else {
                                400
                            };
                            (code, e)
                        })?
                }
            } else {
                let default_srv = active_cfg
                    .map(|c| {
                        c.cluster_shared
                            .ti_and_dns
                            .dns_proxy
                            .unbound_upstream
                            .clone()
                    })
                    .unwrap_or_else(|| "127.0.0.1:5353".to_owned());
                default_srv
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353))
            };

            let bind_addr: SocketAddr = match target_addr {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let sock = UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| (500, format!("UDP bind failed: {e}")))?;
            sock.connect(target_addr)
                .await
                .map_err(|e| (502, format!("UDP connect to {target_addr} failed: {e}")))?;
            sock.send(&wire_query)
                .await
                .map_err(|e| (502, format!("UDP send failed: {e}")))?;
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
                .await
                .map_err(|_| {
                    (
                        504,
                        format!(
                            "DNS upstream {target_addr} timed out after {} ms",
                            timeout.as_millis()
                        ),
                    )
                })?
                .map_err(|e| (502, format!("UDP recv failed: {e}")))?;
            let mut raw = buf[..n].to_vec();
            let mut used_tcp = false;
            if let Some(parsed_udp) = parse_full_dns_packet(&raw)
                && (parsed_udp.header.flags & DNS_FLAG_TC) != 0
                && let Ok(Ok(tcp_raw)) =
                    tokio::time::timeout(timeout, query_tcp_dns(target_addr, &wire_query)).await
            {
                raw = tcp_raw;
                used_tcp = true;
            }
            (raw, target_addr.to_string(), used_tcp, None)
        };

    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let parsed = parse_full_dns_packet(&resp_wire)
        .ok_or_else(|| (502, "failed to parse DNS wire response".to_owned()))?;
    let flags = parsed.header.flags;
    let rcode = flags & 0x000F;
    let ad = (flags & DNS_FLAG_AD) != 0;
    let cd = (flags & DNS_FLAG_CD) != 0;
    let aa = (flags & DNS_FLAG_AA) != 0;
    let tc = (flags & DNS_FLAG_TC) != 0;
    let rd = (flags & DNS_FLAG_RD) != 0;
    let ra = (flags & DNS_FLAG_RA) != 0;
    let ede = extract_ede_option(&resp_wire);
    let has_rrsig = parsed.answers.iter().any(|r| r.rtype == DNS_TYPE_RRSIG)
        || parsed.authorities.iter().any(|r| r.rtype == DNS_TYPE_RRSIG);
    let dnssec_status = if ede.as_ref().is_some_and(|e| {
        e.info_code == 6 || e.info_code == 7 || e.info_code == 9 || e.info_code == 10
    }) {
        "bogus"
    } else if ad {
        "secure"
    } else if has_rrsig {
        "signed_unvalidated"
    } else {
        "insecure_or_unsigned"
    };

    let answers: Vec<serde_json::Value> = parsed
        .answers
        .iter()
        .filter(|rr| rr.rtype != DNS_TYPE_OPT)
        .map(format_dns_rr_summary)
        .collect();
    let authorities: Vec<serde_json::Value> = parsed
        .authorities
        .iter()
        .filter(|rr| rr.rtype != DNS_TYPE_OPT)
        .map(format_dns_rr_summary)
        .collect();
    let additionals: Vec<serde_json::Value> = parsed
        .additionals
        .iter()
        .filter(|rr| rr.rtype != DNS_TYPE_OPT)
        .map(format_dns_rr_summary)
        .collect();

    Ok(serde_json::json!({
        "qname": qname,
        "qtype": qtype_label,
        "mode": mode,
        "server": server_label,
        "latency_ms": latency_ms,
        "truncated_tcp_fallback": truncated_tcp_fallback,
        "rcode": rcode,
        "rcode_name": dns_rcode_name(rcode),
        "flags": {
            "aa": aa,
            "tc": tc,
            "rd": rd,
            "ra": ra,
            "ad": ad,
            "cd": cd,
            "do_dnssec_ok": req.dnssec_do,
        },
        "dnssec_status": dnssec_status,
        "ede": ede.map(|e| serde_json::json!({
            "code": e.info_code,
            "text": e.extra_text,
        })),
        "answers": answers,
        "authorities": authorities,
        "additionals": additionals,
        "recursor_stats": recursor_stats_json,
    }))
}
