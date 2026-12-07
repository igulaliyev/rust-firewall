//! Безопасный UDS RPC-сервер и клиент `firewall-agent` (`/run/firewall/agent.sock`)
//! с проверкой `SO_PEERCRED`, ограничением кадра `<= 8 МиБ`, таймаутом 15 с и лимитом подключений.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader as StdBufReader, Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_config::{
    AdminRole, AuthChannel, DrNicRemapSpec, FirewallConfig, InterfaceKind, RevisionStore,
    RevocationOverlayV1, RevokedCidrEntry, SshMode, SystemSlot, apply_dr_nic_remap,
    empty_test_config,
};
use firewall_crypto::{
    DeviceKeyStore, HardwareSecurityModule, HybridPublicKey, NV_INDEX_BACKUP_GENERATION,
    NV_INDEX_REVISION_EPOCH, RESTORE_SCHEMA_VERSION_V1, RestoreBundleHeader, RestoreBundlePayload,
    RestoreVerifyPolicy, SealedBlob, decrypt_age_layer_offline, seal_dr_backup,
    verify_and_open_restore_bundle_with_policy,
};
use firewall_diag::SsrfPolicy;
use firewall_ha::{ForcePromoteRequest, HaNodeState, HaStateMachine};
use firewall_netlink::{
    ConntrackEntrySummary, ConntrackFilterSpec, NftraceEvent, NftraceFilter, WgDeviceRuntimeStatus,
    WgPeerRuntimeStatus,
};
use firewall_privileged::{
    DiagTelemetryDto, IPC_IO_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNS, MAX_IPC_FRAME_BYTES,
    PrivilegedRuntimeStatusDto, Stage7PrivilegedData, VpnRuntimeStatusDto, resolve_allowed_uids,
};
use firewall_services::BirdLookingGlassQuery;
use firewall_telemetry::sd_notify;
use firewall_ti_ingestor::{
    HttpsFetchOutcome, HttpsFetchRequest, build_tls13_client_config, fetch_feed_https_anti_ssrf,
    load_system_root_cert_store, post_json_https_anti_ssrf,
};
use firewall_update::{
    BootHealthAction, BootSlotState, SlotManager, verify_stream_sha256,
    verify_update_manifest_for_upgrade,
};
use ipnet::IpNet;
use packet_core::{FlowDirection, PROTO_TCP, SimulatedConnState, SimulatedPacket, TcpFlags};
use policy_core::{EvaluationTrace, RuntimeEvaluationEnv, evaluate_packet};
use policy_ir::CtRuleLabel;
use rustix::net::sockopt::socket_peercred;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::error::AgentError;
use crate::multi_draft::{
    AsyncFourEyesProposal, DraftSummary, NamedDraft, SemanticDiffReport,
    build_semantic_diff_for_candidate,
};
use crate::posture_ssf::{
    PerNodeSsfTracker, PostureFeedEngine, SignedPostureEnvelope, SsfVerifyAlg,
};
use crate::saga::{
    CommitOutcome, DataplaneExecutor, PolicyOrchestrator, derive_wg_public_key_b64_from_ref_in_dir,
    detect_local_ha_standby, generate_wg_preshared_key, generate_wg_x25519_keypair,
    is_safe_secret_name,
};
use crate::time_floor::current_unix_sec;

/// Сериализуемая спецификация пакета для RPC-симуляции `AgentRequest::SimulatePacket`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimPacketSpec {
    pub ingress_iface: String,
    #[serde(default)]
    pub vrf_name: Option<String>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dst_port: Option<u16>,
}

impl SimPacketSpec {
    fn into_simulated_packet(self) -> SimulatedPacket {
        SimulatedPacket {
            ingress_iface: self.ingress_iface,
            vrf_name: self.vrf_name,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            proto: self.proto,
            src_port: self.src_port,
            dst_port: self.dst_port,
            tcp_flags: (self.proto == PROTO_TCP).then_some(TcpFlags(TcpFlags::SYN)),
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
}

const fn default_true_ipc() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSnapshot {
    pub slot: SystemSlot,
    pub active_rev_id: Option<u64>,
    pub pending_commit_id: Option<String>,
    pub pending_expires_at_unix: Option<u64>,
    #[serde(default)]
    pub active_web_port: Option<u16>,
    #[serde(default)]
    pub pending_web_port: Option<u16>,
    #[serde(default = "default_true_ipc")]
    pub pending_dual_bind: bool,
    pub revocation_epoch: u64,
    pub active_config: Option<FirewallConfig>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels: Vec<CtRuleLabel>,
    pub device_pubkey: HybridPublicKey,
    #[serde(default)]
    pub client_ca_cert_der: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_state: Option<BootSlotState>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedClientCertDto {
    pub common_name: String,
    pub serial_hex: String,
    pub x5t_s256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

mod zeroizing_str_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        v.as_str().serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        let raw = String::deserialize(d)?;
        Ok(Zeroizing::new(raw))
    }
}

mod zeroizing_opt_str_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        v: &Option<Zeroizing<String>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(inner) => inner.as_str().serialize(s),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        let raw = Option::<String>::deserialize(d)?;
        Ok(raw.map(Zeroizing::new))
    }
}

/// Максимальный сырой размер загружаемого через API UKI `.efi` файла (3 МиБ, чтобы base64 JSON помещался в 4 МиБ лимит HTTP).
pub const MAX_UPLOAD_UKI_BYTES: usize = 3 * 1024 * 1024;
/// Максимальный размер одного секрета в локальном хранилище `/run/firewall-secrets`.
pub const MAX_SECRET_VALUE_BYTES: usize = 8192;

/// Метаданные одного установленного `.efi` UKI-артефакта в ESP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UkiArtifactDto {
    pub filename: String,
    pub size_bytes: u64,
}

/// Полное состояние A/B слотов прошивки, установленных UKI-образов и текущей security epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSlotsStatusDto {
    pub slot_state: BootSlotState,
    #[serde(default)]
    pub installed_uki_files: Vec<String>,
    #[serde(default)]
    pub installed_uki_artifacts: Vec<UkiArtifactDto>,
    pub current_security_epoch: u64,
}

/// Краткий снимок интерфейса из DR-архива для мастера RMA NIC Remap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrBackupIfacePreviewDto {
    pub name: String,
    pub kind: InterfaceKind,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub pci_or_mac_match: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// Отчёт криптографической верификации DR-архива + Semantic Diff до применения restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrBackupVerifyReportDto {
    pub header: RestoreBundleHeader,
    pub bundle_sha256_hex: String,
    pub has_encrypted_secrets: bool,
    pub requires_nic_remap: bool,
    #[serde(default)]
    pub backup_interfaces: Vec<DrBackupIfacePreviewDto>,
    pub diff_report: SemanticDiffReport,
}

/// Метаданные секрета в хранилище `/run/firewall-secrets` (значение никогда не возвращается в API).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadataDto {
    pub name: String,
    pub size_bytes: u64,
    pub modified_unix: u64,
}

/// Результат генерации криптографического материала WireGuard X25519 / PSK.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WgGeneratedMaterialDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_public_key_b64: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "zeroizing_opt_str_serde"
    )]
    pub client_private_key_b64: Option<Zeroizing<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_public_key_b64: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "zeroizing_opt_str_serde"
    )]
    pub preshared_key_b64: Option<Zeroizing<String>>,
}

/// Текущее состояние и накопленные события `nftrace` (`DIAG-02`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftraceStatusDto {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<NftraceFilter>,
    #[serde(default)]
    pub events: Vec<NftraceEvent>,
}

/// Выпущенный клиентский сертификат управления (mTLS) для нового администратора.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuedClientCertDto {
    pub common_name: String,
    pub serial_hex: String,
    pub cert_der_b64: String,
    #[serde(with = "zeroizing_str_serde")]
    pub private_key_pkcs8_der_b64: Zeroizing<String>,
    pub x5t_s256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootAuditKeyDto {
    pub boot_epoch: u64,
    pub initial_key_b64: String,
}

/// Запись одной подписанной ревизии в кольце ревизий (`RevisionStore`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionEntryDto {
    pub rev_id: u64,
    pub security_epoch: u64,
    pub slot: SystemSlot,
    pub author: String,
    pub reason: String,
    pub created_at_utc: String,
    pub is_active: bool,
    pub is_golden: bool,
    pub is_lkg: bool,
}

/// Сводка кольца подписанных ревизий (`Active` / `Golden` / `LKG-1..4` / история).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRingSummaryDto {
    pub slot: String,
    pub active_rev_id: Option<u64>,
    pub golden_rev_id: Option<u64>,
    pub lkg_rev_ids: Vec<u64>,
    pub security_epoch: u64,
    pub revisions: Vec<RevisionEntryDto>,
}

/// Формирует верифицированную сводку кольца ревизий слота без возврата секретов.
#[must_use]
pub fn build_revision_ring_summary(
    store: &RevisionStore,
    pubkey: &HybridPublicKey,
    min_revision_epoch: u64,
) -> RevisionRingSummaryDto {
    let slot_name = store.slot().dir_name().to_owned();
    let Ok(index) = store.load_index_verified(pubkey) else {
        return RevisionRingSummaryDto {
            slot: slot_name,
            ..Default::default()
        };
    };

    let mut ordered_ids: Vec<u64> = Vec::new();
    let mut seen = BTreeSet::new();
    for id in index
        .history_rev_ids
        .iter()
        .rev()
        .chain(index.lkg_rev_ids.iter())
        .chain(index.golden_rev_id.iter())
        .chain(index.active_rev_id.iter())
    {
        if seen.insert(*id) {
            ordered_ids.push(*id);
        }
    }
    ordered_ids.sort_unstable_by(|a, b| b.cmp(a));

    let mut revisions = Vec::with_capacity(ordered_ids.len());
    for rev_id in ordered_ids {
        if let Ok((hdr, _)) = store.load_verified_revision(rev_id, pubkey, min_revision_epoch) {
            revisions.push(RevisionEntryDto {
                rev_id: hdr.rev_id,
                security_epoch: hdr.security_epoch,
                slot: hdr.slot,
                author: hdr.author,
                reason: hdr.reason,
                created_at_utc: hdr.created_at_utc,
                is_active: index.active_rev_id == Some(rev_id),
                is_golden: index.golden_rev_id == Some(rev_id),
                is_lkg: index.lkg_rev_ids.contains(&rev_id),
            });
        }
    }

    RevisionRingSummaryDto {
        slot: slot_name,
        active_rev_id: index.active_rev_id,
        golden_rev_id: index.golden_rev_id,
        lkg_rev_ids: index.lkg_rev_ids,
        security_epoch: index.security_epoch,
        revisions,
    }
}

fn default_dataplane_mode() -> String {
    "unknown".to_owned()
}

/// Живой недеструктивный снимок runtime-состояния агента и датаплейна для `GET /api/v1/runtime/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRuntimeStatusDto {
    pub dataplane: PrivilegedRuntimeStatusDto,
    #[serde(default = "default_dataplane_mode")]
    pub dataplane_mode: String,
    #[serde(default)]
    pub posture_quarantine_count: usize,
    #[serde(default)]
    pub ssf_seen_jtis_count: usize,
    #[serde(default)]
    pub revoked_subjects_count: usize,
    #[serde(default)]
    pub revoked_cidrs_count: usize,
}

impl Default for AgentRuntimeStatusDto {
    fn default() -> Self {
        Self {
            dataplane: PrivilegedRuntimeStatusDto::default(),
            dataplane_mode: default_dataplane_mode(),
            posture_quarantine_count: 0,
            ssf_seen_jtis_count: 0,
            revoked_subjects_count: 0,
            revoked_cidrs_count: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    Ping,
    GetStatus,
    GetSnapshot,
    StageCommitConfirm {
        config: Box<FirewallConfig>,
        #[serde(default)]
        expected_base_rev_id: Option<u64>,
        #[serde(default)]
        admin_source_ip: Option<IpAddr>,
        #[serde(default = "default_confirm_ttl")]
        confirm_ttl_secs: u64,
        /// `true`, если вызывающий сервис (`firewall-api`) уже проверил политику Four-Eyes.
        /// Для прямых вызовов CLI (`false`) агент блокирует односторонний `apply` при `>= 2` активных админах.
        #[serde(default)]
        four_eyes_verified: bool,
    },
    ConfirmPending {
        #[serde(default)]
        mark_as_golden: bool,
    },
    RollbackPending,
    EmergencyRevoke {
        #[serde(default)]
        cidr: Option<RevokedCidrEntry>,
        #[serde(default)]
        label: Option<CtRuleLabel>,
        #[serde(default)]
        subject: Option<String>,
        #[serde(default)]
        cert_x5t_s256: Option<String>,
        #[serde(default)]
        key_id: Option<String>,
    },
    UnrevokeOverlayEntry {
        #[serde(default)]
        cidr: Option<IpNet>,
        #[serde(default)]
        label: Option<CtRuleLabel>,
        #[serde(default)]
        subject: Option<String>,
        #[serde(default)]
        cert_x5t_s256: Option<String>,
        #[serde(default)]
        key_id: Option<String>,
    },
    SimulatePacket {
        packet: SimPacketSpec,
    },
    HealthCheck,
    ExportDrBackup {
        #[serde(default)]
        sanitized: bool,
        recipients: Vec<String>,
    },
    VerifyClientCert {
        cert_der_b64: String,
        now_unix: u64,
    },
    IssueManagementClientCert {
        common_name: String,
        #[serde(default = "default_cert_ttl_days")]
        ttl_days: u32,
    },
    DeriveBootAuditKey,
    AuthorizeSshCommand {
        peer_ip: IpAddr,
        username: String,
        subcommand: String,
        #[serde(default)]
        is_emergency_revoke: bool,
    },
    CryptoShred {
        #[serde(default)]
        luks2_header_path: Option<String>,
    },
    ListDrafts,
    GetDraft {
        draft_id: String,
    },
    DeleteDraft {
        draft_id: String,
    },
    ListRevisions,
    GetRevisionConfig {
        rev_id: u64,
    },
    MarkGoldenRevision {
        rev_id: u64,
    },
    UpsertDraft {
        draft_id: String,
        name: String,
        author: String,
        base_rev_id: u64,
        #[serde(default)]
        if_match_etag: Option<String>,
        config: Box<FirewallConfig>,
    },
    DiffDraft {
        draft_id: String,
    },
    ProposeDraft {
        draft_id: String,
        proposer: String,
        #[serde(default = "default_confirm_ttl")]
        confirm_ttl_secs: u64,
    },
    ApproveDraft {
        proposal_id: String,
        approver: String,
        action_hash_hex: String,
        #[serde(default)]
        admin_source_ip: Option<IpAddr>,
    },
    RejectDraft {
        proposal_id: String,
        actor: String,
        #[serde(default)]
        reason: String,
    },
    /// P2: Приём подписанного `SignedPostureEnvelope` (`Ed25519 + ML-DSA-65`) -> `@posture_quarantine` + conntrack flush.
    IngestPostureEnvelope {
        envelope: Box<SignedPostureEnvelope>,
        #[serde(default)]
        ed25519_pubkey_b64: Option<String>,
        #[serde(default)]
        mldsa65_pubkey_b64: Option<String>,
    },
    /// P2: Приём ответа `OpenID SSF Poll` (`RFC 8936`) -> немедленный отзыв субъектов и `reload_sshd`.
    IngestSsfPoll {
        body_json: String,
        #[serde(default)]
        ed25519_pubkey_b64: Option<String>,
        #[serde(default)]
        expected_issuer: Option<String>,
        #[serde(default)]
        expected_audience: Option<String>,
    },
    /// P2 `DIAG-05`: Включает `pwru` (`raw_tracepoint kfree_skb`) в брокере строго на `<= 30с`.
    EnablePwruTrace {
        ttl_secs: u64,
        #[serde(default)]
        reason_filter: u32,
    },
    /// P2 `DIAG-05`: Немедленно отключает `pwru`.
    DisablePwruTrace,
    /// P2: Дренирует диагностические события (`pwru`, `NFLOG` L3/L4 кадры, счётчики XDP) из брокера.
    DrainDiagTelemetry,
    /// P2: Дренирует ТОЛЬКО кадры `NFLOG` (`diag_pcap_frames`) без разрушения буфера `pwru`.
    DrainPcapFrames,
    /// P2 `DIAG-04`: Управляет режимом `FullPayload` PCAP в брокере.
    SetPcapFullPayload {
        enabled: bool,
        #[serde(default)]
        ttl_secs: u64,
    },
    /// P2: Аварийный ручной `ha force-promote` (перенаправляется в `/run/firewall-ha/control.sock` или fallback в брокер).
    HaForcePromote {
        incident_reason: String,
    },
    /// Недеструктивный снимок runtime-состояния датаплейна, Posture и SSF.
    GetRuntimeStatus,
    /// Stage 6: Поиск активных сессий `conntrack` по фильтру.
    QueryConntrack {
        #[serde(default)]
        filter: ConntrackFilterSpec,
        #[serde(default = "default_ct_limit_agent")]
        limit: usize,
    },
    /// Stage 6: Хирургический обрыв сессий `conntrack` по непустому фильтру.
    KillConntrack {
        filter: ConntrackFilterSpec,
    },
    /// Stage 6: Состояние A/B слотов прошивки и установленных UKI-артефактов.
    GetBootSlots,
    /// Stage 6: Установка подписанного Type #2 UKI `.efi` в неактивный fallback-слот (с проверкой манифеста).
    InstallSignedUki {
        #[serde(default)]
        version: String,
        uki_b64: String,
        #[serde(default)]
        manifest_json: Option<String>,
    },
    /// Stage 6: Переключение A/B слота на установленную версию с 3 попытками загрузки (`pending_upgrade = true`).
    StageBootSlot {
        version: String,
    },
    /// Stage 6: Подтверждение здоровой загрузки текущего слота (`boot-complete`).
    ConfirmBootSlot,
    /// Stage 6: Отмена/откат неподтверждённого A/B обновления обратно на fallback-слот.
    RollbackBootSlot,
    /// Stage 6: Верификация DR-архива (Ed25519 + ML-DSA-65, anti-rollback, опциональный RMA remap) и Semantic Diff.
    VerifyDrBackup {
        #[serde(default)]
        inner_bundle_json: Option<String>,
        #[serde(default)]
        age_ciphertext_b64: Option<String>,
        #[serde(default, with = "zeroizing_opt_str_serde")]
        pq_identity_secret: Option<Zeroizing<String>>,
        #[serde(default)]
        allow_rma_node_remap: bool,
        #[serde(default)]
        trusted_device_pubkey: Option<HybridPublicKey>,
        #[serde(default)]
        nic_remap: Option<DrNicRemapSpec>,
    },
    /// Stage 6: Применение верифицированного DR-архива через безопасный `stage_commit_confirm` (после FIDO2 Step-Up в `firewall-api`).
    RestoreDrBackup {
        #[serde(default)]
        inner_bundle_json: Option<String>,
        #[serde(default)]
        age_ciphertext_b64: Option<String>,
        #[serde(default, with = "zeroizing_opt_str_serde")]
        pq_identity_secret: Option<Zeroizing<String>>,
        #[serde(default)]
        allow_rma_node_remap: bool,
        #[serde(default)]
        trusted_device_pubkey: Option<HybridPublicKey>,
        #[serde(default)]
        nic_remap: Option<DrNicRemapSpec>,
        #[serde(default)]
        admin_source_ip: Option<IpAddr>,
        #[serde(default = "default_confirm_ttl")]
        confirm_ttl_secs: u64,
    },
    /// Stage 6: Активация `nftrace` (`DIAG-02`) с обязательным узким фильтром и TTL `<= 30с`.
    EnableNftrace {
        ttl_secs: u64,
        filter: NftraceFilter,
    },
    /// Stage 6: Принудительное отключение `nftrace`.
    DisableNftrace,
    /// Stage 6: Получение накопленных декодированных событий `nftrace`.
    DrainNftraceEvents,
    /// Stage 6: Аварийный аппаратный `Crypto-Shred` из Web UI (строго после FIDO2 Step-Up в `firewall-api`, без произвольного `luks2_header_path`).
    WebEmergencyCryptoShred {
        actor: String,
        incident_reason: String,
    },
    /// Stage 6: Живой снимок VPN (`WireGuard` GENL + `strongSwan` VICI `list-sas` + derived server pubkeys).
    GetVpnRuntimeStatus,
    /// Stage 6: Список метаданных секретов в `/run/firewall-secrets` (без значений).
    ListSecrets,
    /// Stage 6: Атомарная запись секрета (`0600`, без симлинков) в `/run/firewall-secrets`.
    PutSecret {
        name: String,
        #[serde(with = "zeroizing_str_serde")]
        value: Zeroizing<String>,
    },
    /// Stage 6: Удаление секрета из `/run/firewall-secrets`.
    DeleteSecret {
        name: String,
    },
    /// Stage 6: Генерация X25519 ключей / PSK WireGuard (`aws-lc-rs`) с опциональным сохранением серверного ключа в vault.
    GenerateWireguardKeyMaterial {
        #[serde(default)]
        store_secret_name: Option<String>,
        #[serde(default)]
        generate_client_keypair: bool,
        #[serde(default)]
        generate_psk: bool,
        #[serde(default)]
        tunnel_interface: Option<String>,
    },
    /// Stage 7: Счётчики срабатываний правил `nftables` (`NFT_MSG_GETRULE`).
    GetRuleCounters,
    /// Stage 7: Живые таблицы соседей (`ARP` / `NDP` / `Bridge FDB`).
    GetNeighbors,
    /// Stage 7: Принудительное удаление аренды `Kea DHCPv4/v6`.
    DeleteDhcpLease {
        ip: IpAddr,
    },
    /// Stage 7: Таблицы маршрутов ядра и правила RPDB (`RTM_GETROUTE` + `RTM_GETRULE`).
    GetKernelRouting {
        #[serde(default)]
        table_filter: Option<u32>,
    },
    /// Stage 7: Pure-Rust Traceroute / MTR по закреплённому IP (`anti-SSRF`).
    RunTraceroute {
        target_ip: IpAddr,
        #[serde(default)]
        target_label: String,
        #[serde(default = "default_tr_max_hops")]
        max_hops: u8,
        #[serde(default = "default_tr_probes")]
        probes_per_hop: u8,
        #[serde(default = "default_tr_timeout_ms")]
        timeout_ms: u64,
    },
    /// Stage 7: Типизированный read-only BIRD 2 Looking Glass (`bird.ctl`).
    QueryBirdLookingGlass {
        query: BirdLookingGlassQuery,
    },
}

const fn default_tr_max_hops() -> u8 {
    16
}
const fn default_tr_probes() -> u8 {
    2
}
const fn default_tr_timeout_ms() -> u64 {
    400
}

const fn default_ct_limit_agent() -> usize {
    200
}

const fn default_confirm_ttl() -> u64 {
    120
}

const fn default_cert_ttl_days() -> u32 {
    365
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum AgentResponse {
    Ok {
        detail: String,
        #[serde(default)]
        active_rev_id: Option<u64>,
        #[serde(default)]
        pending_commit_id: Option<String>,
        #[serde(default)]
        active_web_port: Option<u16>,
        #[serde(default)]
        pending_web_port: Option<u16>,
        #[serde(default = "default_true_ipc")]
        pending_dual_bind: bool,
        #[serde(default)]
        revocation_epoch: u64,
        #[serde(default)]
        commit_outcome: Option<Box<CommitOutcome>>,
        #[serde(default)]
        trace: Option<Box<EvaluationTrace>>,
        #[serde(default)]
        snapshot: Option<Box<AgentSnapshot>>,
        #[serde(default)]
        backup_b64: Option<String>,
        #[serde(default)]
        backup_generation: Option<u64>,
        #[serde(default)]
        verified_cert: Option<Box<VerifiedClientCertDto>>,
        #[serde(default)]
        issued_cert: Option<Box<IssuedClientCertDto>>,
        #[serde(default)]
        boot_audit_key: Option<Box<BootAuditKeyDto>>,
        #[serde(default)]
        drafts: Option<Vec<DraftSummary>>,
        #[serde(default)]
        draft: Option<Box<NamedDraft>>,
        #[serde(default)]
        diff_report: Option<Box<SemanticDiffReport>>,
        #[serde(default)]
        proposal: Option<Box<AsyncFourEyesProposal>>,
        #[serde(default)]
        proposals: Option<Vec<AsyncFourEyesProposal>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backup_security_epoch: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diag_telemetry: Option<Box<DiagTelemetryDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ha_state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slot_state: Option<BootSlotState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revoked_subjects: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime_status: Option<Box<AgentRuntimeStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revisions: Option<Box<RevisionRingSummaryDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision_config: Option<Box<FirewallConfig>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conntrack_entries: Option<Vec<ConntrackEntrySummary>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conntrack_total: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conntrack_killed: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        boot_slots: Option<Box<BootSlotsStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dr_verify: Option<Box<DrBackupVerifyReportDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nftrace: Option<Box<NftraceStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vpn_status: Option<Box<VpnRuntimeStatusDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secrets: Option<Vec<SecretMetadataDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wg_material: Option<Box<WgGeneratedMaterialDto>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stage7_data: Option<Box<Stage7PrivilegedData>>,
    },
    Error {
        message: String,
    },
}

/// Разделяемое состояние демона `firewall-agent` (единого владельца TPM 2.0, Keystore и Saga).
pub struct AgentDaemonState<E: DataplaneExecutor + Send + 'static> {
    pub orchestrator: PolicyOrchestrator,
    pub keystore: DeviceKeyStore,
    pub hsm: Box<dyn HardwareSecurityModule + Send>,
    pub executor: E,
    /// Момент последнего вывода ключа аудита `K_0` (для защиты TPM NV от износа; сам `K_0` никогда не кэшируется в RAM!).
    pub last_audit_key_derivation: Option<Instant>,
}

pub struct AgentServerConfig {
    pub socket_path: PathBuf,
    pub allowed_uids: Vec<u32>,
}

#[derive(Clone, Copy, Debug)]
struct PeerUidCache {
    fwapi_uid: u32,
    fwcli_uid: u32,
    fwha_uid: u32,
}

impl PeerUidCache {
    fn load() -> Self {
        let passwd_text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        Self {
            fwapi_uid: lookup_uid_in_passwd(&passwd_text, "_fwapi", 941),
            fwcli_uid: lookup_uid_in_passwd(&passwd_text, "_fwcli", 943),
            fwha_uid: lookup_uid_in_passwd(&passwd_text, "_fwha", 946),
        }
    }
}

fn lookup_uid_in_passwd(passwd_text: &str, uname: &str, fallback_uid: u32) -> u32 {
    for line in passwd_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        if let (Some(name), Some(_pw), Some(uid_str)) =
            (fields.next(), fields.next(), fields.next())
            && name == uname
            && let Ok(uid) = uid_str.parse::<u32>()
        {
            return uid;
        }
    }
    fallback_uid
}

#[derive(Clone)]
struct CachedAgentSnapshot {
    state_dir: PathBuf,
    snapshot: AgentSnapshot,
    healthy: bool,
    health_detail: String,
    drafts: Vec<DraftSummary>,
    proposals: Vec<AsyncFourEyesProposal>,
    named_drafts: BTreeMap<String, NamedDraft>,
}

impl CachedAgentSnapshot {
    fn from_state<E: DataplaneExecutor + Send + 'static>(st: &AgentDaemonState<E>) -> Self {
        let orch = &st.orchestrator;
        let act_port = active_web_port(orch);
        let pend_port = pending_web_port(orch);
        let pend_dual = pending_dual_bind(orch);
        let snapshot = AgentSnapshot {
            slot: orch.slot,
            active_rev_id: orch.active_rev_id,
            pending_commit_id: orch
                .pending
                .as_ref()
                .map(|p| p.barrier.pending_commit_id.clone()),
            pending_expires_at_unix: orch.pending.as_ref().map(|p| p.barrier.expires_at_unix_sec),
            active_web_port: act_port,
            pending_web_port: pend_port,
            pending_dual_bind: pend_dual,
            revocation_epoch: orch.revocation_overlay.security_epoch,
            active_config: orch.active_config.clone(),
            revocation_overlay: orch.revocation_overlay.clone(),
            revoked_ct_labels: orch.revoked_ct_labels.iter().copied().collect(),
            device_pubkey: st.keystore.device_signer().public_key(),
            client_ca_cert_der: st.keystore.client_ca().ca_cert_der().to_vec(),
            slot_state: Some(orch.load_slot_state()),
        };
        let healthy =
            orch.pending.is_none() && (orch.active_ir.is_some() || orch.active_rev_id.is_none());
        let health_detail = if healthy {
            if orch.active_ir.is_some() {
                "healthy".to_owned()
            } else {
                "healthy (oobe)".to_owned()
            }
        } else {
            format!(
                "unhealthy: active_ir={}, active_rev_id={:?}, pending={}",
                orch.active_ir.is_some(),
                orch.active_rev_id,
                orch.pending.is_some()
            )
        };
        let drafts = orch.drafts.list_drafts();
        let mut named_drafts = BTreeMap::new();
        for summary in &drafts {
            if let Some(d) = orch.drafts.get_draft(&summary.draft_id) {
                named_drafts.insert(summary.draft_id.clone(), d.clone());
            }
        }
        Self {
            state_dir: orch.state_dir.clone(),
            snapshot,
            healthy,
            health_detail,
            drafts,
            proposals: orch.drafts.list_proposals(),
            named_drafts,
        }
    }

    fn fresh_slot_state(&self) -> BootSlotState {
        build_agent_slot_manager(&self.state_dir)
            .load()
            .unwrap_or_default()
    }

    fn base_ok(&self, detail: String) -> AgentResponse {
        AgentResponse::Ok {
            detail,
            active_rev_id: self.snapshot.active_rev_id,
            pending_commit_id: self.snapshot.pending_commit_id.clone(),
            active_web_port: self.snapshot.active_web_port,
            pending_web_port: self.snapshot.pending_web_port,
            pending_dual_bind: self.snapshot.pending_dual_bind,
            revocation_epoch: self.snapshot.revocation_epoch,
            commit_outcome: None,
            trace: None,
            snapshot: None,
            backup_b64: None,
            backup_generation: None,
            verified_cert: None,
            issued_cert: None,
            boot_audit_key: None,
            drafts: None,
            draft: None,
            diff_report: None,
            proposal: None,
            proposals: None,
            backup_security_epoch: None,
            diag_telemetry: None,
            ha_state: None,
            slot_state: Some(self.fresh_slot_state()),
            revoked_subjects: None,
            runtime_status: None,
            revisions: None,
            revision_config: None,
            conntrack_entries: None,
            conntrack_total: None,
            conntrack_killed: None,
            boot_slots: None,
            dr_verify: None,
            nftrace: None,
            vpn_status: None,
            secrets: None,
            wg_material: None,
            stage7_data: None,
        }
    }
}

#[derive(Default)]
struct RuntimeSecurityWatchers {
    posture_engine: Option<PostureFeedEngine>,
    posture_key_sig: Option<(String, String)>,
    ssf_tracker: Option<PerNodeSsfTracker>,
    ti_cidrs_mtime: Option<SystemTime>,
    posture_etag: Option<String>,
    last_posture_poll: Option<Instant>,
    last_ssf_poll: Option<Instant>,
    last_ha_standby: Option<bool>,
    rosenpass_psk_digests: BTreeMap<(String, String), [u8; 32]>,
}

/// Матрица разграничения полномочий RPC-методов `agent.sock` по `SO_PEERCRED` UID клиента:
/// - `CryptoShred`: исключительно `root` (UID 0);
/// - `DeriveBootAuditKey` / `IssueManagementClientCert`: только `root` или `_fwapi` (никогда `_fwcli`);
/// - `_fwcli`: строго ограниченный набор SSH ForceCommand-методов (без `HaForcePromote`, требующего FIDO2 Step-Up);
/// - `_fwapi`: запрещены `CryptoShred` и `AuthorizeSshCommand`.
pub fn authorize_agent_request_for_uid(req: &AgentRequest, peer_uid: u32) -> Result<(), String> {
    let cache = PeerUidCache::load();
    authorize_agent_request_with_cache(req, peer_uid, cache)
}

fn authorize_agent_request_with_cache(
    req: &AgentRequest,
    peer_uid: u32,
    uids: PeerUidCache,
) -> Result<(), String> {
    let fwapi_uid = uids.fwapi_uid;
    let fwcli_uid = uids.fwcli_uid;

    #[cfg(not(feature = "appliance-release"))]
    let is_dev_self = peer_uid == rustix::process::geteuid().as_raw();
    #[cfg(feature = "appliance-release")]
    let is_dev_self = false;

    if matches!(req, AgentRequest::CryptoShred { .. }) {
        let allowed =
            peer_uid == 0 || (is_dev_self && peer_uid != fwapi_uid && peer_uid != fwcli_uid);
        if !allowed {
            return Err(format!(
                "операция CryptoShred на agent.sock разрешена строго UID=0 (получен UID={peer_uid})"
            ));
        }
        return Ok(());
    }

    if matches!(
        req,
        AgentRequest::DeriveBootAuditKey
            | AgentRequest::IssueManagementClientCert { .. }
            | AgentRequest::WebEmergencyCryptoShred { .. }
    ) {
        let allowed =
            peer_uid == 0 || peer_uid == fwapi_uid || (is_dev_self && peer_uid != fwcli_uid);
        if !allowed {
            return Err(format!(
                "операция на agent.sock разрешена только root/_fwapi (получен UID={peer_uid})"
            ));
        }
        return Ok(());
    }

    if peer_uid == fwcli_uid && peer_uid != 0 {
        let allowed_for_cli = matches!(
            req,
            AgentRequest::Ping
                | AgentRequest::GetStatus
                | AgentRequest::GetRuntimeStatus
                | AgentRequest::HealthCheck
                | AgentRequest::AuthorizeSshCommand { .. }
                | AgentRequest::ConfirmPending { .. }
                | AgentRequest::RollbackPending
                | AgentRequest::EmergencyRevoke { .. }
                | AgentRequest::ListDrafts
        );
        if !allowed_for_cli {
            return Err(format!(
                "UID={peer_uid} (_fwcli) не имеет полномочий на данную операцию agent.sock"
            ));
        }
    }

    if peer_uid == fwapi_uid
        && peer_uid != 0
        && matches!(req, AgentRequest::AuthorizeSshCommand { .. })
    {
        return Err(format!(
            "UID={peer_uid} (_fwapi) не имеет полномочий на AuthorizeSshCommand"
        ));
    }

    Ok(())
}

/// Запускает неблокирующий UDS-сервер `firewall-agent` с кэшем read-only снимков (`RwLock`),
/// вынесением тяжёлых Netlink/HSM/disk операций в `spawn_blocking`, независимым `WATCHDOG=1`,
/// тикером автоотката `commit-confirm`, наблюдателем `/run/firewall-ti/cidrs.json` и HTTPS-поллером Posture.
pub async fn run_agent_server<E: DataplaneExecutor + Send + 'static>(
    cfg: AgentServerConfig,
    state: Arc<Mutex<AgentDaemonState<E>>>,
) -> Result<(), AgentError> {
    if let Some(parent) = cfg.socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&cfg.socket_path) {
        if meta.file_type().is_symlink() {
            return Err(AgentError::SagaState(format!(
                "запрещено связывать agent.sock поверх симлинка {}",
                cfg.socket_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let my_euid = rustix::process::geteuid().as_raw();
            if meta.uid() != my_euid {
                return Err(AgentError::SagaState(format!(
                    "запрещено удалять существующий agent.sock чужого владельца UID={} (ожидался {my_euid})",
                    meta.uid()
                )));
            }
        }
        std::fs::remove_file(&cfg.socket_path)?;
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660))?;
    }

    let uid_cache = PeerUidCache::load();
    let initial_cache = {
        let guard = state.lock().await;
        CachedAgentSnapshot::from_state(&guard)
    };
    let read_cache = Arc::new(RwLock::new(initial_cache));
    let watchers = Arc::new(std::sync::Mutex::new(RuntimeSecurityWatchers::default()));
    let mutation_started_at = Arc::new(AtomicU64::new(0));

    // Независимая задача systemd WATCHDOG=1 (каждые 5с): НЕ ждёт мьютекс саги,
    // но прекращает уведомление при зависании мутации > 180с (обнаружение deadlock).
    let wd_started_at = Arc::clone(&mutation_started_at);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let started = wd_started_at.load(Ordering::Acquire);
            let wedged = started != 0 && current_unix_sec().saturating_sub(started) > 180;
            if !wedged {
                let _ = sd_notify("WATCHDOG=1");
            }
        }
    });

    // Фоновый тикер (1с): автооткат просроченного commit-confirm + поллинг TI CIDRs + HTTPS Posture Feed.
    let ticker_state = Arc::clone(&state);
    let ticker_cache = Arc::clone(&read_cache);
    let ticker_watchers = Arc::clone(&watchers);
    let ticker_started_at = Arc::clone(&mutation_started_at);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;
        let tls_cfg_opt = build_tls13_client_config(load_system_root_cert_store()).ok();
        loop {
            tick.tick().await;
            tick_count = tick_count.wrapping_add(1);

            let has_pending = ticker_cache
                .read()
                .ok()
                .is_some_and(|c| c.snapshot.pending_commit_id.is_some());
            if has_pending {
                let guard = Arc::clone(&ticker_state).lock_owned().await;
                let cache_bg = Arc::clone(&ticker_cache);
                let started_bg = Arc::clone(&ticker_started_at);
                started_bg.store(current_unix_sec().max(1), Ordering::Release);
                let _ = tokio::task::spawn_blocking(move || {
                    let mut guard = guard;
                    let AgentDaemonState {
                        orchestrator,
                        keystore,
                        hsm,
                        executor,
                        ..
                    } = &mut *guard;
                    if orchestrator
                        .check_and_expire_pending(keystore.device_signer(), hsm.as_mut(), executor)
                        .unwrap_or(false)
                    {
                        refresh_cached_snapshot(&cache_bg, &guard);
                    }
                    started_bg.store(0, Ordering::Release);
                })
                .await;
            }

            // Ежесекундно отслеживаем смену роли HA в `/run/firewall-ha/status.json`:
            // при переходе Active <-> Standby перегенерируем `bird.conf` и реконсилируем политики/службы.
            poll_ha_role_transition(
                &ticker_state,
                &ticker_cache,
                &ticker_watchers,
                &ticker_started_at,
            )
            .await;

            // Каждые 3с проверяем обновлённый `/run/firewall-ti/cidrs.json` (по mtime без лишних перекомпиляций)
            if tick_count % 3 == 0 {
                poll_ti_cidrs_snapshot(
                    &ticker_state,
                    &ticker_cache,
                    &ticker_watchers,
                    &ticker_started_at,
                )
                .await;
            }

            // Каждые 10с отслеживаем ротацию постквантовых PSK `/run/rosenpass/<peer_id>.psk` (~2 мин)
            // и обновляем пиров WireGuard in-place (`replace_peers = false`) без разрыва туннелей.
            if tick_count % 10 == 0 {
                poll_rosenpass_psk_rotations(&ticker_state, &ticker_watchers, &ticker_started_at)
                    .await;
            }

            // Каждые 30с проверяем переходы временных окон `ScheduleObjectConfig` и при необходимости
            // перекомпилируем активную политику со сбросом conntrack для Immediate-правил.
            if tick_count % 30 == 0 {
                let should_check_schedules = ticker_cache.read().ok().is_some_and(|c| {
                    c.snapshot.pending_commit_id.is_none()
                        && c.snapshot
                            .active_config
                            .as_ref()
                            .is_some_and(|cfg| !cfg.cluster_shared.objects.schedules.is_empty())
                });
                if should_check_schedules {
                    let guard = Arc::clone(&ticker_state).lock_owned().await;
                    let cache_bg = Arc::clone(&ticker_cache);
                    let started_bg = Arc::clone(&ticker_started_at);
                    started_bg.store(current_unix_sec().max(1), Ordering::Release);
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut guard = guard;
                        let AgentDaemonState {
                            orchestrator,
                            executor,
                            ..
                        } = &mut *guard;
                        if orchestrator
                            .reconcile_schedule_transitions(executor)
                            .unwrap_or(false)
                        {
                            refresh_cached_snapshot(&cache_bg, &guard);
                        }
                        started_bg.store(0, Ordering::Release);
                    })
                    .await;
                }
            }

            // Каждые 5с проверяем необходимость HTTPS-запроса Posture Feed и OpenID SSF Poll (сетевой I/O строго вне мьютекса!)
            if tick_count % 5 == 0
                && let Some(ref tls_cfg) = tls_cfg_opt
            {
                poll_https_posture_feed(
                    &ticker_state,
                    &ticker_cache,
                    &ticker_watchers,
                    &ticker_started_at,
                    Arc::clone(tls_cfg),
                )
                .await;
                poll_https_ssf_stream(
                    &ticker_state,
                    &ticker_cache,
                    &ticker_watchers,
                    &ticker_started_at,
                    Arc::clone(tls_cfg),
                )
                .await;
            }
        }
    });

    let _ = sd_notify("READY=1");

    let allowed_uids = Arc::new(cfg.allowed_uids);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNS));

    loop {
        let permit = Arc::clone(&conn_sem)
            .acquire_owned()
            .await
            .map_err(|e| AgentError::SagaState(format!("agent semaphore: {e}")))?;
        let (stream, _) = listener.accept().await?;
        let uids = Arc::clone(&allowed_uids);
        let st = Arc::clone(&state);
        let rc = Arc::clone(&read_cache);
        let wt = Arc::clone(&watchers);
        let ms = Arc::clone(&mutation_started_at);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_agent_client(stream, &uids, uid_cache, st, rc, wt, ms).await;
        });
    }
}

fn refresh_cached_snapshot<E: DataplaneExecutor + Send + 'static>(
    cache: &RwLock<CachedAgentSnapshot>,
    st: &AgentDaemonState<E>,
) {
    let next = CachedAgentSnapshot::from_state(st);
    if let Ok(mut w) = cache.write() {
        *w = next;
    }
}

async fn handle_agent_client<E: DataplaneExecutor + Send + 'static>(
    stream: UnixStream,
    allowed_uids: &[u32],
    uid_cache: PeerUidCache,
    state: Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: Arc<RwLock<CachedAgentSnapshot>>,
    watchers: Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: Arc<AtomicU64>,
) -> Result<(), AgentError> {
    let ucred = socket_peercred(&stream).map_err(std::io::Error::from)?;
    let peer_uid = ucred.uid.as_raw();
    if !allowed_uids.contains(&peer_uid) {
        return Err(AgentError::Broker(format!(
            "отказано SO_PEERCRED на agent.sock: UID={peer_uid}"
        )));
    }

    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let io_timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);

    loop {
        let mut raw_buf = Vec::new();
        let read_res = tokio::time::timeout(
            io_timeout,
            (&mut reader)
                .take((MAX_IPC_FRAME_BYTES + 1) as u64)
                .read_until(b'\n', &mut raw_buf),
        )
        .await;

        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(AgentError::Io(e)),
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if raw_buf.len() > MAX_IPC_FRAME_BYTES {
            let resp = AgentResponse::Error {
                message: "превышен лимит кадра agent.sock (8 МиБ)".to_owned(),
            };
            let _ = write_agent_response(&mut wr, &resp, io_timeout).await;
            break;
        }
        let Ok(line) = String::from_utf8(raw_buf) else {
            let resp = AgentResponse::Error {
                message: "некорректный UTF-8 в запросе к agent.sock".to_owned(),
            };
            write_agent_response(&mut wr, &resp, io_timeout).await?;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<AgentRequest>(trimmed) {
            Ok(req) => {
                handle_agent_request_nonblocking(
                    req,
                    peer_uid,
                    uid_cache,
                    &state,
                    &read_cache,
                    &watchers,
                    &mutation_started_at,
                )
                .await
            }
            Err(e) => AgentResponse::Error {
                message: format!("ошибка разбора AgentRequest JSON: {e}"),
            },
        };
        write_agent_response(&mut wr, &resp, io_timeout).await?;
    }

    Ok(())
}

/// Обрабатывает read-only RPC мгновенно из `RwLock<CachedAgentSnapshot>` без блокировки на саге,
/// а мутации и тяжёлые операции переносит в `tokio::task::spawn_blocking`.
async fn handle_agent_request_nonblocking<E: DataplaneExecutor + Send + 'static>(
    req: AgentRequest,
    peer_uid: u32,
    uid_cache: PeerUidCache,
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: &Arc<RwLock<CachedAgentSnapshot>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
) -> AgentResponse {
    if let Err(message) = authorize_agent_request_with_cache(&req, peer_uid, uid_cache) {
        return AgentResponse::Error { message };
    }

    // Wait-free fast-path для read-only операций (не ждут в очереди за commit-confirm / HSM / Netlink!)
    if let Some(resp) = try_serve_readonly_from_cache(&req, read_cache) {
        return resp;
    }

    let owned_guard = Arc::clone(state).lock_owned().await;
    let cache_bg = Arc::clone(read_cache);
    let watchers_bg = Arc::clone(watchers);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);

    let res = tokio::task::spawn_blocking(move || {
        let mut guard = owned_guard;
        let resp = process_agent_request_sync(req, &mut guard, &watchers_bg, uid_cache.fwha_uid);
        refresh_cached_snapshot(&cache_bg, &guard);
        started_bg.store(0, Ordering::Release);
        resp
    })
    .await;

    match res {
        Ok(resp) => resp,
        Err(e) => {
            mutation_started_at.store(0, Ordering::Release);
            AgentResponse::Error {
                message: format!("agent blocking worker error: {e}"),
            }
        }
    }
}

fn try_serve_readonly_from_cache(
    req: &AgentRequest,
    read_cache: &RwLock<CachedAgentSnapshot>,
) -> Option<AgentResponse> {
    let cache = read_cache.read().ok()?;
    match req {
        AgentRequest::Ping => Some(cache.base_ok("pong".to_owned())),
        AgentRequest::GetStatus => Some(cache.base_ok("ok".to_owned())),
        AgentRequest::GetSnapshot => {
            let mut resp = cache.base_ok("snapshot".to_owned());
            let mut snap = cache.snapshot.clone();
            snap.slot_state = Some(cache.fresh_slot_state());
            if let AgentResponse::Ok { snapshot, .. } = &mut resp {
                *snapshot = Some(Box::new(snap));
            }
            Some(resp)
        }
        AgentRequest::HealthCheck => {
            if cache.healthy {
                Some(cache.base_ok(cache.health_detail.clone()))
            } else {
                Some(AgentResponse::Error {
                    message: cache.health_detail.clone(),
                })
            }
        }
        AgentRequest::AuthorizeSshCommand {
            peer_ip,
            username,
            subcommand,
            is_emergency_revoke,
        } => match authorize_ssh_command_from_snapshot(
            &cache.snapshot,
            *peer_ip,
            username,
            subcommand,
            *is_emergency_revoke,
        ) {
            Ok(detail) => Some(cache.base_ok(detail)),
            Err(message) => Some(AgentResponse::Error { message }),
        },
        AgentRequest::ListDrafts => {
            let mut resp = cache.base_ok("drafts listed".to_owned());
            if let AgentResponse::Ok {
                drafts, proposals, ..
            } = &mut resp
            {
                *drafts = Some(cache.drafts.clone());
                *proposals = Some(cache.proposals.clone());
            }
            Some(resp)
        }
        AgentRequest::GetDraft { draft_id } => match cache.named_drafts.get(draft_id) {
            Some(d) => {
                let mut resp = cache.base_ok("draft found".to_owned());
                if let AgentResponse::Ok { draft, .. } = &mut resp {
                    *draft = Some(Box::new(d.clone()));
                }
                Some(resp)
            }
            None => Some(AgentResponse::Error {
                message: format!("черновик '{draft_id}' не найден"),
            }),
        },
        _ => None,
    }
}

#[cfg(test)]
pub(crate) async fn handle_agent_request<E: DataplaneExecutor + Send + 'static>(
    req: AgentRequest,
    peer_uid: u32,
    state: &Arc<Mutex<AgentDaemonState<E>>>,
) -> AgentResponse {
    let uid_cache = PeerUidCache::load();
    if let Err(message) = authorize_agent_request_with_cache(&req, peer_uid, uid_cache) {
        return AgentResponse::Error { message };
    }
    let watchers = Arc::new(std::sync::Mutex::new(RuntimeSecurityWatchers::default()));
    let mut guard = state.lock().await;
    process_agent_request_sync(req, &mut guard, &watchers, uid_cache.fwha_uid)
}

fn process_agent_request_sync<E: DataplaneExecutor + Send + 'static>(
    req: AgentRequest,
    guard: &mut AgentDaemonState<E>,
    watchers: &std::sync::Mutex<RuntimeSecurityWatchers>,
    fwha_uid: u32,
) -> AgentResponse {
    let AgentDaemonState {
        orchestrator,
        keystore,
        hsm,
        executor,
        last_audit_key_derivation,
    } = guard;

    match req {
        AgentRequest::Ping => ok_status(orchestrator, "pong", None, None),
        AgentRequest::GetStatus => ok_status(orchestrator, "ok", None, None),
        AgentRequest::GetSnapshot => {
            let act_port = active_web_port(orchestrator);
            let pend_port = pending_web_port(orchestrator);
            let pend_dual = pending_dual_bind(orchestrator);
            let snap = AgentSnapshot {
                slot: orchestrator.slot,
                active_rev_id: orchestrator.active_rev_id,
                pending_commit_id: orchestrator
                    .pending
                    .as_ref()
                    .map(|p| p.barrier.pending_commit_id.clone()),
                pending_expires_at_unix: orchestrator
                    .pending
                    .as_ref()
                    .map(|p| p.barrier.expires_at_unix_sec),
                active_web_port: act_port,
                pending_web_port: pend_port,
                pending_dual_bind: pend_dual,
                revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                active_config: orchestrator.active_config.clone(),
                revocation_overlay: orchestrator.revocation_overlay.clone(),
                revoked_ct_labels: orchestrator.revoked_ct_labels.iter().copied().collect(),
                device_pubkey: keystore.device_signer().public_key(),
                client_ca_cert_der: keystore.client_ca().ca_cert_der().to_vec(),
                slot_state: Some(orchestrator.load_slot_state()),
            };
            let mut resp = ok_status(orchestrator, "snapshot", None, None);
            if let AgentResponse::Ok { snapshot, .. } = &mut resp {
                *snapshot = Some(Box::new(snap));
            }
            resp
        }
        AgentRequest::HealthCheck => {
            if orchestrator.pending.is_none()
                && (orchestrator.active_ir.is_some() || orchestrator.active_rev_id.is_none())
            {
                let msg = if orchestrator.active_ir.is_some() {
                    "healthy"
                } else {
                    "healthy (oobe)"
                };
                ok_status(orchestrator, msg, None, None)
            } else {
                AgentResponse::Error {
                    message: format!(
                        "unhealthy: active_ir={}, active_rev_id={:?}, pending={}",
                        orchestrator.active_ir.is_some(),
                        orchestrator.active_rev_id,
                        orchestrator.pending.is_some()
                    ),
                }
            }
        }
        AgentRequest::StageCommitConfirm {
            config,
            expected_base_rev_id,
            admin_source_ip,
            confirm_ttl_secs,
            four_eyes_verified,
        } => {
            if !four_eyes_verified && let Some(active_cfg) = &orchestrator.active_config {
                let active_approvers = active_cfg
                    .cluster_shared
                    .management_auth
                    .users
                    .iter()
                    .filter(|u| {
                        u.enabled
                            && matches!(
                                u.role,
                                firewall_config::AdminRole::Superadmin
                                    | firewall_config::AdminRole::SecurityAdmin
                            )
                            && !orchestrator.revocation_overlay.is_subject_revoked(&u.id)
                    })
                    .count();
                if active_approvers >= 2 {
                    return AgentResponse::Error {
                        message: "Four-Eyes обязателен при >= 2 активных администраторах: односторонний CLI apply запрещён (используйте Web/API Four-Eyes approve)".to_owned(),
                    };
                }
            }
            match orchestrator.stage_commit_confirm(
                &config,
                expected_base_rev_id,
                admin_source_ip,
                confirm_ttl_secs,
                &[],
                keystore.device_signer(),
                executor,
            ) {
                Ok(outcome) => ok_status(
                    orchestrator,
                    "candidate staged; confirm required",
                    Some(outcome),
                    None,
                ),
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::ConfirmPending { mark_as_golden } => match orchestrator.confirm_pending(
            keystore.device_signer(),
            hsm.as_mut(),
            executor,
            mark_as_golden,
        ) {
            Ok(rev) => ok_status(orchestrator, &format!("confirmed rev {rev}"), None, None),
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::RollbackPending => {
            match orchestrator.rollback_pending(keystore.device_signer(), hsm.as_mut(), executor) {
                Ok(()) => ok_status(orchestrator, "rolled back pending commit", None, None),
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::EmergencyRevoke {
            cidr,
            label,
            subject,
            cert_x5t_s256,
            key_id,
        } => {
            if let Some(sub) = subject {
                if let Err(e) = orchestrator.emergency_revoke_subject(
                    &sub,
                    keystore.device_signer(),
                    hsm.as_mut(),
                ) {
                    return AgentResponse::Error {
                        message: e.to_string(),
                    };
                }
                if orchestrator.sshd_runtime_dir.is_some() {
                    let _ = executor.reload_sshd();
                }
            }
            if cert_x5t_s256.is_some() || key_id.is_some() {
                if let Err(e) = orchestrator.emergency_revoke_cert_and_key(
                    cert_x5t_s256.as_deref(),
                    key_id.as_deref(),
                    keystore.device_signer(),
                    hsm.as_mut(),
                ) {
                    return AgentResponse::Error {
                        message: e.to_string(),
                    };
                }
                if key_id.is_some() && orchestrator.sshd_runtime_dir.is_some() {
                    let _ = executor.reload_sshd();
                }
            }
            if cidr.is_some() || label.is_some() {
                if let Err(e) = orchestrator.emergency_revoke_cidr_and_label(
                    cidr,
                    label,
                    keystore.device_signer(),
                    hsm.as_mut(),
                    executor,
                ) {
                    return AgentResponse::Error {
                        message: e.to_string(),
                    };
                }
            }
            ok_status(orchestrator, "revocation applied", None, None)
        }
        AgentRequest::UnrevokeOverlayEntry {
            cidr,
            label,
            subject,
            cert_x5t_s256,
            key_id,
        } => match orchestrator.unrevoke_overlay_entry(
            cidr,
            label,
            subject.as_deref(),
            cert_x5t_s256.as_deref(),
            key_id.as_deref(),
            keystore.device_signer(),
            hsm.as_mut(),
            executor,
        ) {
            Ok(removed) => {
                if removed
                    && (subject.is_some() || key_id.is_some())
                    && orchestrator.sshd_runtime_dir.is_some()
                {
                    let _ = executor.reload_sshd();
                }
                ok_status(
                    orchestrator,
                    if removed {
                        "revocation entry removed"
                    } else {
                        "revocation entry not found"
                    },
                    None,
                    None,
                )
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::SimulatePacket { packet } => {
            let Some(ir) = &orchestrator.active_ir else {
                return AgentResponse::Error {
                    message: "нет активной скомпилированной политики".to_owned(),
                };
            };
            let env = RuntimeEvaluationEnv {
                dynamic_iface_ips: firewall_netlink::collect_live_dynamic_iface_ips(&ir.network),
                revocation_overlay: orchestrator.revocation_overlay.clone(),
                revoked_ct_labels: orchestrator.revoked_ct_labels.clone(),
                emergency_edl_deny: orchestrator.ti_edl_deny_cidrs.clone(),
                posture_quarantine: orchestrator.posture_quarantine_cidrs.clone(),
                now_unix: Some(current_unix_sec()),
                ..Default::default()
            };
            let sim_pkt = packet.into_simulated_packet();
            let trace = evaluate_packet(ir, &env, &sim_pkt);
            ok_status(orchestrator, "simulated", None, Some(trace))
        }
        AgentRequest::ExportDrBackup {
            sanitized,
            recipients,
        } => {
            let cfg = orchestrator
                .active_config
                .clone()
                .unwrap_or_else(|| empty_test_config("fw-oobe", "default-cluster"));
            let effective_recipients =
                if !cfg.cluster_shared.backup.recipient_public_keys.is_empty() {
                    if cfg!(not(feature = "appliance-release")) && !recipients.is_empty() {
                        recipients
                    } else {
                        cfg.cluster_shared.backup.recipient_public_keys.clone()
                    }
                } else {
                    recipients
                };
            let rev_epoch = match hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH) {
                Ok(v) => v,
                Err(e) => {
                    return AgentResponse::Error {
                        message: format!("TPM NV revision epoch: {e}"),
                    };
                }
            };
            let backup_gen = match hsm.increment_nv_counter(NV_INDEX_BACKUP_GENERATION) {
                Ok(v) => v,
                Err(e) => {
                    return AgentResponse::Error {
                        message: format!("TPM NV backup generation: {e}"),
                    };
                }
            };
            let mut core_val = match serde_json::to_value(&cfg) {
                Ok(v) => v,
                Err(e) => {
                    return AgentResponse::Error {
                        message: format!("serialize config for DR backup: {e}"),
                    };
                }
            };
            if sanitized {
                scrub_sensitive_json_fields(&mut core_val);
            }
            let hdr = RestoreBundleHeader {
                cluster_id: cfg.cluster_shared.cluster_id.clone(),
                node_id: cfg.node_local.node_id.clone(),
                security_epoch: rev_epoch,
                backup_generation: backup_gen,
                schema_version: RESTORE_SCHEMA_VERSION_V1,
                created_at_utc: format!("unix:{}", current_unix_sec()),
            };
            let payload = RestoreBundlePayload {
                core_config_json: core_val,
                secrets_bundle: None,
            };
            match seal_dr_backup(
                keystore.device_signer(),
                &hdr,
                &payload,
                &effective_recipients,
            ) {
                Ok(cipher) => {
                    let mut resp = ok_status(
                        orchestrator,
                        if sanitized {
                            "DR backup (sanitized) sealed with Ed25519+ML-DSA-65 and age1pq1"
                        } else {
                            "DR backup sealed with Ed25519+ML-DSA-65 and age1pq1"
                        },
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        backup_b64,
                        backup_generation,
                        backup_security_epoch,
                        ..
                    } = &mut resp
                    {
                        *backup_b64 = Some(B64.encode(cipher));
                        *backup_generation = Some(backup_gen);
                        *backup_security_epoch = Some(rev_epoch);
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::VerifyClientCert {
            cert_der_b64,
            now_unix,
        } => {
            if cert_der_b64.len() > 64 * 1024 {
                return AgentResponse::Error {
                    message: "превышен размер cert_der_b64".to_owned(),
                };
            }
            let der = match B64.decode(cert_der_b64.trim()) {
                Ok(d) => d,
                Err(e) => {
                    return AgentResponse::Error {
                        message: format!("invalid cert_der_b64: {e}"),
                    };
                }
            };
            let verified = match keystore.client_ca().verify_client_cert_der(&der, now_unix) {
                Ok(v) => v,
                Err(e) => {
                    return AgentResponse::Error {
                        message: e.to_string(),
                    };
                }
            };
            if orchestrator
                .revocation_overlay
                .is_cert_revoked(&verified.x5t_s256)
                || orchestrator
                    .revocation_overlay
                    .is_subject_revoked(&verified.common_name)
            {
                return AgentResponse::Error {
                    message: "клиентский сертификат или субъект отозван в RevocationOverlayV1"
                        .to_owned(),
                };
            }
            let mut resp = ok_status(orchestrator, "client certificate verified", None, None);
            if let AgentResponse::Ok { verified_cert, .. } = &mut resp {
                *verified_cert = Some(Box::new(VerifiedClientCertDto {
                    common_name: verified.common_name,
                    serial_hex: verified.serial_hex,
                    x5t_s256: verified.x5t_s256,
                    not_before_unix: verified.not_before_unix,
                    not_after_unix: verified.not_after_unix,
                }));
            }
            resp
        }
        AgentRequest::IssueManagementClientCert {
            common_name,
            ttl_days,
        } => {
            let cn = common_name.trim();
            if cn.is_empty()
                || cn.len() > 64
                || !cn
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return AgentResponse::Error {
                    message: "недопустимый common_name для клиентского сертификата".to_owned(),
                };
            }
            let ttl_secs = u64::from(ttl_days.clamp(1, 825)).saturating_mul(86_400);
            match keystore
                .client_ca()
                .issue_client_cert(cn, current_unix_sec(), ttl_secs)
            {
                Ok(issued) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("client certificate issued for '{cn}'"),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { issued_cert, .. } = &mut resp {
                        *issued_cert = Some(Box::new(IssuedClientCertDto {
                            common_name: issued.common_name,
                            serial_hex: issued.serial_hex,
                            cert_der_b64: B64.encode(&issued.cert_der),
                            private_key_pkcs8_der_b64: Zeroizing::new(
                                B64.encode(issued.private_key_pkcs8_der.as_slice()),
                            ),
                            x5t_s256: issued.x5t_s256,
                            not_before_unix: issued.not_before_unix,
                            not_after_unix: issued.not_after_unix,
                        }));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: format!("issue client cert failed: {e}"),
                },
            }
        }
        AgentRequest::DeriveBootAuditKey => {
            // Защита TPM NV от износа: не чаще одного нового epoch-ключа раз в 2 секунды;
            // сам начальный ключ K_0 НИКОГДА не кэшируется в RAM агента (forward secrecy)!
            if let Some(prev) = *last_audit_key_derivation
                && prev.elapsed() < Duration::from_secs(2)
            {
                return AgentResponse::Error {
                    message: "DeriveBootAuditKey ограничен cooldown 2s для защиты TPM NV"
                        .to_owned(),
                };
            }
            match keystore.derive_boot_audit_key(hsm.as_mut()) {
                Ok((boot_epoch, key)) => {
                    *last_audit_key_derivation = Some(Instant::now());
                    let initial_key_b64 = B64.encode(&key[..]);
                    drop(key);
                    let mut resp = ok_status(orchestrator, "derived boot audit key", None, None);
                    if let AgentResponse::Ok { boot_audit_key, .. } = &mut resp {
                        *boot_audit_key = Some(Box::new(BootAuditKeyDto {
                            boot_epoch,
                            initial_key_b64,
                        }));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: format!("derive boot audit key: {e}"),
                },
            }
        }
        AgentRequest::AuthorizeSshCommand {
            peer_ip,
            username,
            subcommand,
            is_emergency_revoke,
        } => match authorize_ssh_command(
            orchestrator,
            peer_ip,
            &username,
            &subcommand,
            is_emergency_revoke,
        ) {
            Ok(detail) => ok_status(orchestrator, &detail, None, None),
            Err(msg) => AgentResponse::Error { message: msg },
        },
        AgentRequest::CryptoShred { luks2_header_path } => execute_crypto_shred_flow(
            orchestrator,
            keystore,
            hsm.as_mut(),
            executor,
            luks2_header_path.as_deref(),
            "hardware TPM crypto-shred and LUKS2 header wipe completed; boot lockdown active",
        ),
        AgentRequest::ListDrafts => {
            let mut resp = ok_status(orchestrator, "drafts listed", None, None);
            if let AgentResponse::Ok {
                drafts, proposals, ..
            } = &mut resp
            {
                *drafts = Some(orchestrator.drafts.list_drafts());
                *proposals = Some(orchestrator.drafts.list_proposals());
            }
            resp
        }
        AgentRequest::GetDraft { draft_id } => match orchestrator.drafts.get_draft(&draft_id) {
            Some(d) => {
                let mut resp = ok_status(orchestrator, "draft found", None, None);
                if let AgentResponse::Ok { draft, .. } = &mut resp {
                    *draft = Some(Box::new(d.clone()));
                }
                resp
            }
            None => AgentResponse::Error {
                message: format!("черновик '{draft_id}' не найден"),
            },
        },
        AgentRequest::DeleteDraft { draft_id } => {
            match orchestrator.drafts.delete_draft(&draft_id) {
                Ok(()) => ok_status(
                    orchestrator,
                    &format!("draft '{draft_id}' deleted"),
                    None,
                    None,
                ),
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::ListRevisions => {
            let min_rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            let summary = build_revision_ring_summary(
                &orchestrator.store,
                &keystore.device_signer().public_key(),
                min_rev_epoch,
            );
            let mut resp = ok_status(orchestrator, "revisions listed", None, None);
            if let AgentResponse::Ok { revisions, .. } = &mut resp {
                *revisions = Some(Box::new(summary));
            }
            resp
        }
        AgentRequest::GetRevisionConfig { rev_id } => {
            let min_rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            match orchestrator.store.load_verified_revision(
                rev_id,
                &keystore.device_signer().public_key(),
                min_rev_epoch,
            ) {
                Ok((_hdr, cfg)) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("revision #{rev_id} loaded"),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        revision_config, ..
                    } = &mut resp
                    {
                        *revision_config = Some(Box::new(cfg));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: format!("не удалось загрузить ревизию #{rev_id}: {e}"),
                },
            }
        }
        AgentRequest::MarkGoldenRevision { rev_id } => {
            let min_rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            match orchestrator.store.mark_revision_golden(
                rev_id,
                keystore.device_signer(),
                min_rev_epoch,
            ) {
                Ok(()) => ok_status(
                    orchestrator,
                    &format!("revision #{rev_id} marked as golden"),
                    None,
                    None,
                ),
                Err(e) => AgentResponse::Error {
                    message: format!("не удалось пометить ревизию #{rev_id} как Golden: {e}"),
                },
            }
        }
        AgentRequest::UpsertDraft {
            draft_id,
            name,
            author,
            base_rev_id,
            if_match_etag,
            config,
        } => {
            let active_rev = orchestrator.active_rev_id.unwrap_or(0);
            match orchestrator.drafts.upsert_draft(
                &draft_id,
                &name,
                &author,
                base_rev_id,
                if_match_etag.as_deref(),
                *config,
                active_rev,
                current_unix_sec(),
            ) {
                Ok(summary) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("draft '{}' saved", summary.draft_id),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { drafts, .. } = &mut resp {
                        *drafts = Some(vec![summary]);
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::DiffDraft { draft_id } => {
            let active_rev = orchestrator.active_rev_id.unwrap_or(0);
            match orchestrator.drafts.semantic_diff_and_canary(
                &draft_id,
                orchestrator.active_config.as_ref(),
                active_rev,
            ) {
                Ok(report) => {
                    let mut resp = ok_status(
                        orchestrator,
                        "semantic diff and canary complete",
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { diff_report, .. } = &mut resp {
                        *diff_report = Some(Box::new(report));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::ProposeDraft {
            draft_id,
            proposer,
            confirm_ttl_secs,
        } => {
            let active_rev = orchestrator.active_rev_id.unwrap_or(0);
            match orchestrator.drafts.propose_async_four_eyes(
                &draft_id,
                &proposer,
                confirm_ttl_secs,
                active_rev,
                current_unix_sec(),
            ) {
                Ok(prop) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("four-eyes proposal '{}' created", prop.proposal_id),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { proposal, .. } = &mut resp {
                        *proposal = Some(Box::new(prop));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::ApproveDraft {
            proposal_id,
            approver,
            action_hash_hex,
            admin_source_ip,
        } => {
            let active_rev = orchestrator.active_rev_id.unwrap_or(0);
            match orchestrator.drafts.approve_async_four_eyes(
                &proposal_id,
                &approver,
                &action_hash_hex,
                active_rev,
                current_unix_sec(),
            ) {
                Ok((prop, cfg)) => match orchestrator.stage_commit_confirm(
                    &cfg,
                    Some(active_rev),
                    admin_source_ip,
                    prop.confirm_ttl_secs,
                    &[],
                    keystore.device_signer(),
                    executor,
                ) {
                    Ok(outcome) => {
                        let mut resp = ok_status(
                            orchestrator,
                            &format!(
                                "four-eyes proposal '{}' approved and staged for commit-confirm",
                                prop.proposal_id
                            ),
                            Some(outcome),
                            None,
                        );
                        if let AgentResponse::Ok { proposal, .. } = &mut resp {
                            *proposal = Some(Box::new(prop));
                        }
                        resp
                    }
                    Err(e) => AgentResponse::Error {
                        message: e.to_string(),
                    },
                },
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::RejectDraft {
            proposal_id,
            actor,
            reason,
        } => match orchestrator
            .drafts
            .reject_async_four_eyes(&proposal_id, &actor, &reason)
        {
            Ok(prop) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("four-eyes proposal '{}' rejected", prop.proposal_id),
                    None,
                    None,
                );
                if let AgentResponse::Ok { proposal, .. } = &mut resp {
                    *proposal = Some(Box::new(prop));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::IngestPostureEnvelope {
            envelope,
            ed25519_pubkey_b64,
            mldsa65_pubkey_b64,
        } => apply_signed_posture_envelope(
            orchestrator,
            executor,
            watchers,
            &envelope,
            ed25519_pubkey_b64.as_deref(),
            mldsa65_pubkey_b64.as_deref(),
        ),
        AgentRequest::IngestSsfPoll {
            body_json,
            ed25519_pubkey_b64,
            expected_issuer,
            expected_audience,
        } => {
            let normalized_body = normalize_ssf_payload_json(&body_json);
            let mut w = watchers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let node_id = orchestrator
                .active_config
                .as_ref()
                .map_or_else(|| "node-a".to_owned(), |c| c.node_local.node_id.clone());
            let stream_id = select_ssf_stream_id(orchestrator.active_config.as_ref(), &node_id);
            let ed_b64 = ed25519_pubkey_b64.or_else(|| {
                orchestrator
                    .active_config
                    .as_ref()
                    .map(|c| c.cluster_shared.xdr_posture.ed25519_pubkey_b64.clone())
                    .filter(|s| !s.is_empty())
            });
            let eff_iss = expected_issuer.or_else(|| {
                orchestrator
                    .active_config
                    .as_ref()
                    .map(|c| c.cluster_shared.xdr_posture.ssf_issuer.clone())
                    .filter(|s| !s.is_empty())
            });
            let eff_aud = expected_audience.or_else(|| {
                orchestrator
                    .active_config
                    .as_ref()
                    .map(|c| c.cluster_shared.xdr_posture.ssf_audience.clone())
                    .filter(|s| !s.is_empty())
            });
            if w.ssf_tracker.is_none() || ed_b64.is_some() {
                let mut tracker = PerNodeSsfTracker::new(stream_id);
                if let Some(pk_b64) = ed_b64
                    && let Ok(pk_bytes) = B64.decode(pk_b64.trim())
                {
                    tracker =
                        tracker.with_verifier(SsfVerifyAlg::Ed25519, pk_bytes, eff_iss, eff_aud);
                }
                w.ssf_tracker = Some(tracker);
            }
            let events = match w
                .ssf_tracker
                .as_mut()
                .map(|t| t.process_poll_response_json(normalized_body.as_bytes()))
            {
                Some(Ok(evs)) => evs,
                Some(Err(e)) => return AgentResponse::Error { message: e },
                None => Vec::new(),
            };
            drop(w);
            let mut revoked_list = Vec::new();
            for ev in events {
                if orchestrator
                    .emergency_revoke_subject(&ev.subject, keystore.device_signer(), hsm.as_mut())
                    .is_ok()
                {
                    revoked_list.push(ev.subject);
                }
            }
            if !revoked_list.is_empty() && orchestrator.sshd_runtime_dir.is_some() {
                let _ = executor.reload_sshd();
            }
            let mut resp = ok_status(
                orchestrator,
                &format!(
                    "SSF poll processed: revoked_subjects={}",
                    revoked_list.len()
                ),
                None,
                None,
            );
            if let AgentResponse::Ok {
                revoked_subjects, ..
            } = &mut resp
            {
                *revoked_subjects = Some(revoked_list);
            }
            resp
        }
        AgentRequest::EnablePwruTrace {
            ttl_secs,
            reason_filter,
        } => match executor.enable_pwru_trace(ttl_secs, reason_filter) {
            Ok(detail) => ok_status(orchestrator, &detail, None, None),
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::DisablePwruTrace => match executor.disable_pwru_trace() {
            Ok(()) => ok_status(orchestrator, "pwru trace disabled", None, None),
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::DrainDiagTelemetry => match executor.drain_diag_telemetry() {
            Ok(dto) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!(
                        "drained pwru={} frames={}",
                        dto.pwru_events.len(),
                        dto.captured_frames.len()
                    ),
                    None,
                    None,
                );
                if let AgentResponse::Ok { diag_telemetry, .. } = &mut resp {
                    *diag_telemetry = Some(Box::new(dto));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::GetRuntimeStatus => {
            let dataplane = executor.get_runtime_status().unwrap_or_default();
            let (posture_q, ssf_jtis) = {
                let w = watchers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    w.posture_engine
                        .as_ref()
                        .map_or(0, PostureFeedEngine::quarantine_count),
                    w.ssf_tracker
                        .as_ref()
                        .map_or(0, PerNodeSsfTracker::seen_jtis_len),
                )
            };
            let dto = AgentRuntimeStatusDto {
                dataplane,
                dataplane_mode: executor.dataplane_mode().to_owned(),
                posture_quarantine_count: posture_q,
                ssf_seen_jtis_count: ssf_jtis,
                revoked_subjects_count: orchestrator.revocation_overlay.revoked_subjects.len(),
                revoked_cidrs_count: orchestrator.revocation_overlay.revoked_cidrs.len(),
            };
            let mut resp = ok_status(orchestrator, "runtime status", None, None);
            if let AgentResponse::Ok { runtime_status, .. } = &mut resp {
                *runtime_status = Some(Box::new(dto));
            }
            resp
        }
        AgentRequest::DrainPcapFrames => match executor.drain_pcap_frames() {
            Ok(dto) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("drained pcap_frames={}", dto.captured_frames.len()),
                    None,
                    None,
                );
                if let AgentResponse::Ok { diag_telemetry, .. } = &mut resp {
                    *diag_telemetry = Some(Box::new(dto));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::SetPcapFullPayload { enabled, ttl_secs } => {
            match executor.set_pcap_full_payload(enabled, ttl_secs) {
                Ok(()) => ok_status(
                    orchestrator,
                    if enabled {
                        "pcap full_payload enabled"
                    } else {
                        "pcap full_payload disabled"
                    },
                    None,
                    None,
                ),
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::HaForcePromote { incident_reason } => {
            let reason = incident_reason.trim();
            if reason.len() < 8 {
                return AgentResponse::Error {
                    message: "400 Bad Request: укажите incident_reason (>= 8 символов)".to_owned(),
                };
            }
            let ha_ctrl_sock = std::env::var_os("FIREWALL_HA_CONTROL_SOCK")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/firewall-ha/control.sock"));
            if let Ok(meta) = std::fs::symlink_metadata(&ha_ctrl_sock)
                && !meta.file_type().is_symlink()
            {
                match forward_force_promote_to_ha_daemon(&ha_ctrl_sock, reason, fwha_uid) {
                    Ok((detail, state_str)) => {
                        let _ = orchestrator.reconcile_ha_role_transition(executor);
                        if let Ok(mut w) = watchers.lock() {
                            w.last_ha_standby = Some(false);
                        }
                        let mut resp = ok_status(orchestrator, &detail, None, None);
                        if let AgentResponse::Ok { ha_state, .. } = &mut resp {
                            *ha_state = Some(state_str);
                        }
                        return resp;
                    }
                    Err(e) => return AgentResponse::Error { message: e },
                }
            }
            // Fallback, когда локальный `firewall-ha` не запущен: валидируем FSM и выполняем `PromoteHaNode` через брокер.
            let node_id = orchestrator
                .active_config
                .as_ref()
                .map_or_else(|| "local-node".to_owned(), |c| c.node_local.node_id.clone());
            let mut fsm = HaStateMachine::new(node_id, false, 3);
            let req_fp = ForcePromoteRequest {
                actor: "control-plane".to_owned(),
                role: AdminRole::Superadmin,
                fido2_step_up_verified: true,
                incident_reason: reason.to_owned(),
            };
            if let Err(e) = fsm.emergency_force_promote(&req_fp) {
                return AgentResponse::Error { message: e };
            }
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
            match executor.promote_ha_node(&floating_vips) {
                Ok(detail) => {
                    let _ = orchestrator.reconcile_ha_role_transition(executor);
                    if let Ok(mut w) = watchers.lock() {
                        w.last_ha_standby = Some(false);
                    }
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("HA force-promote applied: {detail}"),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { ha_state, .. } = &mut resp {
                        *ha_state = Some(match fsm.state {
                            HaNodeState::Active => "active".to_owned(),
                            HaNodeState::DegradedActive => "degraded_active".to_owned(),
                            HaNodeState::Standby => "standby".to_owned(),
                            HaNodeState::FencedStandby => "fenced_standby".to_owned(),
                        });
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::QueryConntrack { filter, limit } => {
            let cap = limit.clamp(1, 2000);
            match executor.query_conntrack(&filter, cap) {
                Ok((total, entries)) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!(
                            "queried {} conntrack entries (total={total})",
                            entries.len()
                        ),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        conntrack_entries,
                        conntrack_total,
                        ..
                    } = &mut resp
                    {
                        *conntrack_entries = Some(entries);
                        *conntrack_total = Some(total);
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::KillConntrack { filter } => {
            if !filter.has_any_selector() {
                return AgentResponse::Error {
                    message: "400 Bad Request: KillConntrack требует минимум один сужающий фильтр"
                        .to_owned(),
                };
            }
            match executor.kill_conntrack(&filter) {
                Ok(killed) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("killed {killed} conntrack sessions"),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        conntrack_killed, ..
                    } = &mut resp
                    {
                        *conntrack_killed = Some(killed);
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::GetBootSlots => {
            let slot_mgr = build_agent_slot_manager(&orchestrator.state_dir);
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
            let mut resp = ok_status(orchestrator, "boot slots status", None, None);
            if let AgentResponse::Ok {
                boot_slots,
                slot_state,
                ..
            } = &mut resp
            {
                *slot_state = Some(dto.slot_state.clone());
                *boot_slots = Some(Box::new(dto));
            }
            resp
        }
        AgentRequest::InstallSignedUki {
            version,
            uki_b64,
            manifest_json,
        } => {
            let slot_mgr = build_agent_slot_manager(&orchestrator.state_dir);
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            let pubkey = keystore.device_signer().public_key();
            match install_signed_uki_with_policy(
                &slot_mgr,
                &version,
                &uki_b64,
                manifest_json.as_deref(),
                &pubkey,
                rev_epoch,
            ) {
                Ok((dto, detail)) => {
                    let mut resp = ok_status(orchestrator, &detail, None, None);
                    if let AgentResponse::Ok {
                        boot_slots,
                        slot_state,
                        ..
                    } = &mut resp
                    {
                        *slot_state = Some(dto.slot_state.clone());
                        *boot_slots = Some(Box::new(dto));
                    }
                    resp
                }
                Err(message) => AgentResponse::Error { message },
            }
        }
        AgentRequest::StageBootSlot { version } => {
            let slot_mgr = build_agent_slot_manager(&orchestrator.state_dir);
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            match slot_mgr.stage_next_slot(version.trim()) {
                Ok(next) => {
                    let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
                    let mut resp = ok_status(
                        orchestrator,
                        &format!(
                            "staged {} ({}) with {} boot attempts",
                            next.active_slot.dir_name(),
                            next.active_version,
                            next.tries_remaining
                        ),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        boot_slots,
                        slot_state,
                        ..
                    } = &mut resp
                    {
                        *slot_state = Some(next);
                        *boot_slots = Some(Box::new(dto));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::ConfirmBootSlot => {
            let slot_mgr = build_agent_slot_manager(&orchestrator.state_dir);
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            match slot_mgr.evaluate_boot_attempt(true) {
                Ok(action) => {
                    let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
                    let detail = match action {
                        BootHealthAction::HealthyConfirmed => format!(
                            "confirmed healthy boot on {} ({})",
                            dto.slot_state.active_slot.dir_name(),
                            dto.slot_state.active_version
                        ),
                        other => format!("boot slot evaluation: {other:?}"),
                    };
                    let mut resp = ok_status(orchestrator, &detail, None, None);
                    if let AgentResponse::Ok {
                        boot_slots,
                        slot_state,
                        ..
                    } = &mut resp
                    {
                        *slot_state = Some(dto.slot_state.clone());
                        *boot_slots = Some(Box::new(dto));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::RollbackBootSlot => {
            let slot_mgr = build_agent_slot_manager(&orchestrator.state_dir);
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            match slot_mgr.rollback_pending_upgrade() {
                Ok(rolled) => {
                    let dto = build_boot_slots_status(&slot_mgr, rev_epoch);
                    let mut resp = ok_status(
                        orchestrator,
                        &format!(
                            "rolled back pending upgrade to {} ({})",
                            rolled.active_slot.dir_name(),
                            rolled.active_version
                        ),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok {
                        boot_slots,
                        slot_state,
                        ..
                    } = &mut resp
                    {
                        *slot_state = Some(rolled);
                        *boot_slots = Some(Box::new(dto));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::VerifyDrBackup {
            inner_bundle_json,
            age_ciphertext_b64,
            pq_identity_secret,
            allow_rma_node_remap,
            trusted_device_pubkey,
            nic_remap,
        } => {
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            let local_pk = keystore.device_signer().public_key();
            match build_dr_backup_verify_report(
                inner_bundle_json.as_deref(),
                age_ciphertext_b64.as_deref(),
                pq_identity_secret.as_deref().map(String::as_str),
                allow_rma_node_remap,
                trusted_device_pubkey.as_ref(),
                nic_remap.as_ref(),
                &local_pk,
                rev_epoch,
                orchestrator.active_config.as_ref(),
                orchestrator.active_rev_id.unwrap_or(0),
            ) {
                Ok((report, _cfg)) => {
                    let mut resp = ok_status(
                        orchestrator,
                        "DR backup signature, anti-rollback and canary validation passed",
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { dr_verify, .. } = &mut resp {
                        *dr_verify = Some(Box::new(report));
                    }
                    resp
                }
                Err(message) => AgentResponse::Error { message },
            }
        }
        AgentRequest::RestoreDrBackup {
            inner_bundle_json,
            age_ciphertext_b64,
            pq_identity_secret,
            allow_rma_node_remap,
            trusted_device_pubkey,
            nic_remap,
            admin_source_ip,
            confirm_ttl_secs,
        } => {
            let rev_epoch = hsm
                .read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)
                .unwrap_or(0);
            let local_pk = keystore.device_signer().public_key();
            let (report, candidate_cfg) = match build_dr_backup_verify_report(
                inner_bundle_json.as_deref(),
                age_ciphertext_b64.as_deref(),
                pq_identity_secret.as_deref().map(String::as_str),
                allow_rma_node_remap,
                trusted_device_pubkey.as_ref(),
                nic_remap.as_ref(),
                &local_pk,
                rev_epoch,
                orchestrator.active_config.as_ref(),
                orchestrator.active_rev_id.unwrap_or(0),
            ) {
                Ok(v) => v,
                Err(message) => return AgentResponse::Error { message },
            };
            let ttl = confirm_ttl_secs.clamp(30, 600);
            match orchestrator.stage_commit_confirm(
                &candidate_cfg,
                None,
                admin_source_ip,
                ttl,
                &[],
                keystore.device_signer(),
                executor,
            ) {
                Ok(outcome) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!(
                            "DR backup (gen={}, epoch={}) staged for commit-confirm ({ttl}s)",
                            report.header.backup_generation, report.header.security_epoch
                        ),
                        Some(outcome),
                        None,
                    );
                    if let AgentResponse::Ok { dr_verify, .. } = &mut resp {
                        *dr_verify = Some(Box::new(report));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::EnableNftrace { ttl_secs, filter } => {
            if !filter.has_any_selector() {
                return AgentResponse::Error {
                    message: "400 Bad Request: nftrace требует минимум один сужающий предикат (iif/src_ip/dst_ip/l4_proto/dst_port)"
                        .to_owned(),
                };
            }
            match executor.enable_nftrace(ttl_secs, &filter) {
                Ok(detail) => {
                    let mut resp = ok_status(orchestrator, &detail, None, None);
                    if let AgentResponse::Ok { nftrace, .. } = &mut resp {
                        *nftrace = Some(Box::new(NftraceStatusDto {
                            active: true,
                            filter: Some(filter),
                            events: Vec::new(),
                        }));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::DisableNftrace => match executor.disable_nftrace() {
            Ok(()) => {
                let mut resp = ok_status(orchestrator, "nftrace disabled", None, None);
                if let AgentResponse::Ok { nftrace, .. } = &mut resp {
                    *nftrace = Some(Box::new(NftraceStatusDto {
                        active: false,
                        filter: None,
                        events: Vec::new(),
                    }));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::DrainNftraceEvents => match executor.drain_nftrace_events() {
            Ok((active, filter, events)) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("drained {} nftrace events", events.len()),
                    None,
                    None,
                );
                if let AgentResponse::Ok { nftrace, .. } = &mut resp {
                    *nftrace = Some(Box::new(NftraceStatusDto {
                        active,
                        filter,
                        events,
                    }));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::WebEmergencyCryptoShred {
            actor,
            incident_reason,
        } => {
            let reason = incident_reason.trim();
            if reason.len() < 8 {
                return AgentResponse::Error {
                    message: "400 Bad Request: укажите incident_reason (>= 8 символов)".to_owned(),
                };
            }
            let actor_clean = actor.trim();
            execute_crypto_shred_flow(
                orchestrator,
                keystore,
                hsm.as_mut(),
                executor,
                None,
                &format!(
                    "web emergency TPM crypto-shred completed by '{actor_clean}'; boot lockdown active"
                ),
            )
        }
        AgentRequest::GetVpnRuntimeStatus => match executor.get_vpn_runtime_status() {
            Ok(mut vpn) => {
                let cfg_ref = orchestrator
                    .pending
                    .as_ref()
                    .map(|p| &p.candidate_config)
                    .or(orchestrator.active_config.as_ref());
                enrich_vpn_runtime_status(&mut vpn, cfg_ref);
                let mut resp = ok_status(
                    orchestrator,
                    &format!(
                        "vpn runtime snapshot (wg={}, ipsec_sas={}, vici={})",
                        vpn.wireguard.len(),
                        vpn.ipsec_sas.len(),
                        vpn.vici_reachable
                    ),
                    None,
                    None,
                );
                if let AgentResponse::Ok { vpn_status, .. } = &mut resp {
                    *vpn_status = Some(Box::new(vpn));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::ListSecrets => match list_secrets_in_dir(&secrets_dir_path()) {
            Ok(items) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("listed {} secrets", items.len()),
                    None,
                    None,
                );
                if let AgentResponse::Ok { secrets, .. } = &mut resp {
                    *secrets = Some(items);
                }
                resp
            }
            Err(message) => AgentResponse::Error { message },
        },
        AgentRequest::PutSecret { name, value } => {
            match put_secret_in_dir(&secrets_dir_path(), &name, value.as_str()) {
                Ok(meta) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!("secret '{}' stored (0600)", meta.name),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { secrets, .. } = &mut resp {
                        *secrets = Some(vec![meta]);
                    }
                    resp
                }
                Err(message) => AgentResponse::Error { message },
            }
        }
        AgentRequest::DeleteSecret { name } => {
            match delete_secret_in_dir(&secrets_dir_path(), &name) {
                Ok(removed) => {
                    let msg = if removed {
                        format!("secret '{name}' deleted")
                    } else {
                        format!("secret '{name}' not found")
                    };
                    ok_status(orchestrator, &msg, None, None)
                }
                Err(message) => AgentResponse::Error { message },
            }
        }
        AgentRequest::GenerateWireguardKeyMaterial {
            store_secret_name,
            generate_client_keypair,
            generate_psk,
            tunnel_interface,
        } => {
            let cfg_ref = orchestrator
                .pending
                .as_ref()
                .map(|p| &p.candidate_config)
                .or(orchestrator.active_config.as_ref());
            match generate_wg_key_material_helper(
                cfg_ref,
                &secrets_dir_path(),
                store_secret_name.as_deref(),
                generate_client_keypair,
                generate_psk,
                tunnel_interface.as_deref(),
            ) {
                Ok(mat) => {
                    let mut resp =
                        ok_status(orchestrator, "wireguard key material generated", None, None);
                    if let AgentResponse::Ok { wg_material, .. } = &mut resp {
                        *wg_material = Some(Box::new(mat));
                    }
                    resp
                }
                Err(message) => AgentResponse::Error { message },
            }
        }
        AgentRequest::GetRuleCounters => match executor.get_rule_counters() {
            Ok(counters) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("dumped {} rule counters", counters.len()),
                    None,
                    None,
                );
                if let AgentResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::RuleCounters { counters }));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::GetNeighbors => match executor.get_neighbors() {
            Ok(neighbors) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!("dumped {} neighbor/FDB entries", neighbors.len()),
                    None,
                    None,
                );
                if let AgentResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::Neighbors { neighbors }));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::DeleteDhcpLease { ip } => match executor.delete_dhcp_lease(ip) {
            Ok(()) => ok_status(
                orchestrator,
                &format!("deleted DHCP lease {ip}"),
                None,
                None,
            ),
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::GetKernelRouting { table_filter } => {
            match executor.get_kernel_routing(table_filter) {
                Ok((routes, rpdb_rules)) => {
                    let mut resp = ok_status(
                        orchestrator,
                        &format!(
                            "dumped {} routes and {} RPDB rules",
                            routes.len(),
                            rpdb_rules.len()
                        ),
                        None,
                        None,
                    );
                    if let AgentResponse::Ok { stage7_data, .. } = &mut resp {
                        *stage7_data = Some(Box::new(Stage7PrivilegedData::KernelRouting {
                            routes,
                            rpdb_rules,
                        }));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        AgentRequest::RunTraceroute {
            target_ip,
            target_label,
            max_hops,
            probes_per_hop,
            timeout_ms,
        } => match executor.run_traceroute(
            target_ip,
            &target_label,
            max_hops,
            probes_per_hop,
            timeout_ms,
        ) {
            Ok(report) => {
                let mut resp = ok_status(
                    orchestrator,
                    &format!(
                        "traceroute to {} completed ({} hops, reached={})",
                        report.resolved_ip,
                        report.hops.len(),
                        report.reached
                    ),
                    None,
                    None,
                );
                if let AgentResponse::Ok { stage7_data, .. } = &mut resp {
                    *stage7_data = Some(Box::new(Stage7PrivilegedData::Traceroute { report }));
                }
                resp
            }
            Err(e) => AgentResponse::Error {
                message: e.to_string(),
            },
        },
        AgentRequest::QueryBirdLookingGlass { query } => {
            match executor.query_bird_looking_glass(&query) {
                Ok(data) => {
                    let mut resp =
                        ok_status(orchestrator, "bird looking glass queried", None, None);
                    if let AgentResponse::Ok { stage7_data, .. } = &mut resp {
                        *stage7_data = Some(Box::new(data));
                    }
                    resp
                }
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
    }
}

fn execute_crypto_shred_flow<E: DataplaneExecutor + Send + 'static>(
    orchestrator: &PolicyOrchestrator,
    keystore: &DeviceKeyStore,
    hsm: &mut dyn HardwareSecurityModule,
    executor: &mut E,
    luks2_header_path: Option<&str>,
    success_detail: &str,
) -> AgentResponse {
    let signer_blob_path = keystore.dir().join("device_hybrid_key.sealed.json");
    let mut blob: SealedBlob = match std::fs::read(&signer_blob_path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
    {
        Some(b) => b,
        None => SealedBlob {
            label: "device-hybrid-signer".to_owned(),
            shred_generation: 0,
            public_part: Vec::new(),
            private_part: Vec::new(),
            policy_digest: [0u8; 32],
            approved_pcr7_sha256: [0u8; 32],
            policy_signature_marshall: Vec::new(),
        },
    };
    if let Err(e) = hsm.crypto_shred_object(&mut blob) {
        return AgentResponse::Error {
            message: format!("TPM crypto-shred failed: {e}"),
        };
    }
    for fname in [
        "device_hybrid_key.sealed.json",
        "mgmt_client_ca.sealed.json",
        "audit_master_secret.sealed.json",
    ] {
        let _ = std::fs::remove_file(keystore.dir().join(fname));
    }
    if let Err(e) = executor.crypto_shred_luks2(luks2_header_path) {
        return AgentResponse::Error {
            message: format!("LUKS2 header wipe failed: {e}"),
        };
    }
    let _ = executor.enforce_boot_lockdown();
    ok_status(orchestrator, success_detail, None, None)
}

/// Строит `SlotManager` с автоматическим выбором ESP (`FW_ESP_DIR` -> `/efi/loader/entries` если доступен на запись -> `<state_dir>/esp/loader/entries`).
#[must_use]
pub fn build_agent_slot_manager(state_dir: &Path) -> SlotManager {
    if let Some(env_esp) = std::env::var_os("FW_ESP_DIR") {
        let p = PathBuf::from(env_esp);
        if !p.as_os_str().is_empty() {
            return SlotManager::with_esp_loader_dir(state_dir, p);
        }
    }
    let efi_loader = Path::new("/efi/loader");
    if efi_loader.is_dir() && rustix::fs::access(efi_loader, rustix::fs::Access::WRITE_OK).is_ok() {
        return SlotManager::with_esp_loader_dir(state_dir, "/efi/loader/entries");
    }
    let fallback_esp = state_dir.join("esp");
    let _ = std::fs::create_dir_all(fallback_esp.join("EFI").join("Linux"));
    let _ = std::fs::create_dir_all(fallback_esp.join("loader").join("entries"));
    SlotManager::with_esp_loader_dir(state_dir, fallback_esp.join("loader").join("entries"))
}

/// Собирает полный DTO состояния A/B слотов и установленных UKI `.efi` файлов.
#[must_use]
pub fn build_boot_slots_status(
    slot_mgr: &SlotManager,
    current_security_epoch: u64,
) -> BootSlotsStatusDto {
    let slot_state = slot_mgr.load().unwrap_or_default();
    let artifacts_raw = slot_mgr.list_installed_uki_artifacts();
    let installed_uki_files: Vec<String> = artifacts_raw.iter().map(|(n, _)| n.clone()).collect();
    let installed_uki_artifacts: Vec<UkiArtifactDto> = artifacts_raw
        .into_iter()
        .map(|(filename, size_bytes)| UkiArtifactDto {
            filename,
            size_bytes,
        })
        .collect();
    BootSlotsStatusDto {
        slot_state,
        installed_uki_files,
        installed_uki_artifacts,
        current_security_epoch,
    }
}

/// Проверяет подписанный OTA-манифест (обязательно в `appliance-release`) + SHA-256 и устанавливает UKI в неактивный слот.
pub fn install_signed_uki_with_policy(
    slot_mgr: &SlotManager,
    requested_version: &str,
    uki_b64: &str,
    manifest_json: Option<&str>,
    pubkey: &HybridPublicKey,
    min_security_epoch: u64,
) -> Result<(BootSlotsStatusDto, String), String> {
    let cur = slot_mgr
        .load()
        .map_err(|e| format!("не удалось прочитать состояние A/B слотов: {e}"))?;
    if cur.pending_upgrade {
        return Err(
            "409 Conflict: предыдущее A/B обновление ещё не подтверждено (сначала выполните Confirm или Rollback)"
                .to_owned(),
        );
    }

    let manifest_clean = manifest_json.map(str::trim).filter(|s| !s.is_empty());
    #[cfg(feature = "appliance-release")]
    if manifest_clean.is_none() {
        return Err(
            "400 Bad Request: в appliance-release подписанный OTA-манифест (manifest_json) обязателен"
                .to_owned(),
        );
    }

    let uki_bytes = B64
        .decode(uki_b64.trim().as_bytes())
        .map_err(|e| format!("400 Bad Request: некорректный base64 uki_b64: {e}"))?;
    if uki_bytes.is_empty() || uki_bytes.len() > MAX_UPLOAD_UKI_BYTES {
        return Err(format!(
            "400 Bad Request: размер UKI-образа ({} Б) вне диапазона 1..={MAX_UPLOAD_UKI_BYTES} Б",
            uki_bytes.len()
        ));
    }

    let req_ver = requested_version.trim();
    let effective_version = if let Some(m_raw) = manifest_clean {
        let verified = verify_update_manifest_for_upgrade(
            m_raw.as_bytes(),
            pubkey,
            min_security_epoch,
            Some(&cur.active_version),
        )
        .map_err(|e| format!("400 Bad Request: ошибка проверки OTA-манифеста: {e}"))?;
        if !req_ver.is_empty() && req_ver != verified.header.version {
            return Err(format!(
                "400 Bad Request: версия запроса '{req_ver}' не совпадает с версией подписанного манифеста '{}'",
                verified.header.version
            ));
        }
        let mut cursor = std::io::Cursor::new(uki_bytes.as_slice());
        verify_stream_sha256(
            &mut cursor,
            &verified.payload.uki_sha256,
            uki_bytes.len() as u64,
        )
        .map_err(|e| format!("400 Bad Request: несовпадение SHA-256 UKI с манифестом: {e}"))?;
        verified.header.version
    } else {
        if req_ver.is_empty() {
            return Err(
                "400 Bad Request: укажите SemVer-версию прошивки (version) или manifest_json"
                    .to_owned(),
            );
        }
        req_ver.to_owned()
    };

    let installed_path = slot_mgr
        .install_signed_uki(cur.fallback_slot, &effective_version, &uki_bytes)
        .map_err(|e| format!("400 Bad Request: install_signed_uki: {e}"))?;
    let dto = build_boot_slots_status(slot_mgr, min_security_epoch);
    let detail = format!(
        "installed signed UKI {} into inactive {} ({} bytes)",
        installed_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("uki.efi"),
        cur.fallback_slot.dir_name(),
        uki_bytes.len()
    );
    Ok((dto, detail))
}

/// Расшифровывает (при необходимости `age1pq1`), проверяет гибридную подпись и анти-откат DR-архива,
/// применяет `DrNicRemapSpec` и строит `DrBackupVerifyReportDto` + валидный `FirewallConfig`.
#[allow(clippy::too_many_arguments)]
pub fn build_dr_backup_verify_report(
    inner_bundle_json: Option<&str>,
    age_ciphertext_b64: Option<&str>,
    pq_identity_secret: Option<&str>,
    allow_rma_node_remap: bool,
    trusted_device_pubkey: Option<&HybridPublicKey>,
    nic_remap: Option<&DrNicRemapSpec>,
    local_device_pubkey: &HybridPublicKey,
    local_rev_epoch: u64,
    active_config: Option<&FirewallConfig>,
    active_rev_id: u64,
) -> Result<(DrBackupVerifyReportDto, FirewallConfig), String> {
    let inner_bytes: Zeroizing<Vec<u8>> = if let Some(cipher_b64) =
        age_ciphertext_b64.map(str::trim).filter(|s| !s.is_empty())
    {
        let pq_secret = pq_identity_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "400 Bad Request: для зашифрованного age-архива требуется pq_identity_secret (AGE-SECRET-KEY-PQ-1...)"
                    .to_owned()
            })?;
        let cipher_bytes = B64
            .decode(cipher_b64.as_bytes())
            .map_err(|e| format!("400 Bad Request: некорректный base64 age_ciphertext_b64: {e}"))?;
        decrypt_age_layer_offline(&cipher_bytes, pq_secret)
            .map_err(|e| format!("400 Bad Request: ошибка расшифровки age1pq1 DR-архива: {e}"))?
    } else if let Some(raw_json) = inner_bundle_json.map(str::trim).filter(|s| !s.is_empty()) {
        Zeroizing::new(raw_json.as_bytes().to_vec())
    } else {
        return Err(
            "400 Bad Request: передайте inner_bundle_json или age_ciphertext_b64 + pq_identity_secret"
                .to_owned(),
        );
    };

    let bundle_sha256_hex = hex::encode(digest::digest(&digest::SHA256, &inner_bytes).as_ref());

    let (verify_pk, min_epoch) = if allow_rma_node_remap {
        if let Some(pk) = trusted_device_pubkey {
            (pk, 0)
        } else {
            (local_device_pubkey, local_rev_epoch)
        }
    } else {
        (local_device_pubkey, local_rev_epoch)
    };

    let policy = RestoreVerifyPolicy {
        min_tpm_security_epoch: min_epoch,
        min_backup_generation: 0,
        expected_cluster_id: if allow_rma_node_remap {
            None
        } else {
            active_config.map(|c| c.cluster_shared.cluster_id.clone())
        },
        expected_node_id: if allow_rma_node_remap {
            None
        } else {
            active_config.map(|c| c.node_local.node_id.clone())
        },
        allow_rma_node_remap,
    };

    let (header, payload) =
        verify_and_open_restore_bundle_with_policy(&inner_bytes, verify_pk, &policy)
            .map_err(|e| format!("400 Bad Request: верификация DR-архива отклонена: {e}"))?;

    let mut candidate_cfg: FirewallConfig = serde_json::from_value(payload.core_config_json)
        .map_err(|e| {
            format!("400 Bad Request: не удалось разобрать core_config_json DR-архива: {e}")
        })?;
    if let Some(remap) = nic_remap {
        apply_dr_nic_remap(&mut candidate_cfg, remap);
    }

    let diff_report = build_semantic_diff_for_candidate(
        "dr-backup-restore",
        active_rev_id,
        active_config,
        &candidate_cfg,
    )
    .map_err(|e| format!("400 Bad Request: {e}"))?;

    let backup_interfaces: Vec<DrBackupIfacePreviewDto> = candidate_cfg
        .node_local
        .interfaces
        .iter()
        .map(|i| DrBackupIfacePreviewDto {
            name: i.name.clone(),
            kind: i.kind,
            zone: i.zone.clone(),
            pci_or_mac_match: i.pci_or_mac_match.clone(),
            addresses: i.node_addresses.iter().map(ToString::to_string).collect(),
        })
        .collect();

    let missing_physical = candidate_cfg.node_local.interfaces.iter().any(|i| {
        i.kind == InterfaceKind::Physical && !Path::new("/sys/class/net").join(&i.name).exists()
    });
    let node_mismatch =
        active_config.is_some_and(|act| act.node_local.node_id != candidate_cfg.node_local.node_id);

    let report = DrBackupVerifyReportDto {
        header,
        bundle_sha256_hex,
        has_encrypted_secrets: payload.secrets_bundle.is_some(),
        requires_nic_remap: missing_physical || node_mismatch,
        backup_interfaces,
        diff_report,
    };
    Ok((report, candidate_cfg))
}

/// Возвращает путь каталога локальных секретов (`FIREWALL_SECRETS_DIR` или `/run/firewall-secrets`).
#[must_use]
pub fn secrets_dir_path() -> PathBuf {
    std::env::var_os("FIREWALL_SECRETS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-secrets"))
}

/// Возвращает метаданные секретов из каталога (без чтения и возврата значений).
pub fn list_secrets_in_dir(dir: &Path) -> Result<Vec<SecretMetadataDto>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(dir).map_err(|e| {
        format!(
            "не удалось прочитать каталог секретов {}: {e}",
            dir.display()
        )
    })?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if !is_safe_secret_name(&name) {
            continue;
        }
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        out.push(SecretMetadataDto {
            name,
            size_bytes: meta.len(),
            modified_unix,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Атомарно сохраняет секрет в `dir/<name>` с правами `0600`, запретом симлинков и `fsync`.
pub fn put_secret_in_dir(dir: &Path, name: &str, value: &str) -> Result<SecretMetadataDto, String> {
    let clean_name = name.trim();
    if !is_safe_secret_name(clean_name) {
        return Err(format!(
            "400 Bad Request: недопустимое имя секрета '{clean_name}' (разрешено [A-Za-z0-9_.-]{{1,64}}, без '..' и ведущей точки)"
        ));
    }
    let trimmed_val = value.trim();
    if trimmed_val.is_empty() || trimmed_val.len() > MAX_SECRET_VALUE_BYTES {
        return Err(format!(
            "400 Bad Request: длина значения секрета должна быть 1..={MAX_SECRET_VALUE_BYTES} байт"
        ));
    }
    if trimmed_val.contains('\0') {
        return Err("400 Bad Request: значение секрета не может содержать NUL-байт".to_owned());
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("не удалось создать каталог секретов {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let target = dir.join(clean_name);
    let tmp = dir.join(format!(".{clean_name}.tmp"));
    for p in [&tmp, &target] {
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "403 Forbidden: запрещена запись секрета поверх симлинка {}",
                p.display()
            ));
        }
    }
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("ошибка открытия временного секрета: {e}"))?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("ошибка открытия временного секрета: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    f.write_all(trimmed_val.as_bytes())
        .map_err(|e| format!("ошибка записи секрета: {e}"))?;
    f.write_all(b"\n")
        .map_err(|e| format!("ошибка записи перевода строки секрета: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("ошибка fsync секрета: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, &target).map_err(|e| format!("ошибка rename секрета: {e}"))?;
    let meta =
        std::fs::symlink_metadata(&target).map_err(|e| format!("ошибка stat секрета: {e}"))?;
    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Ok(SecretMetadataDto {
        name: clean_name.to_owned(),
        size_bytes: meta.len(),
        modified_unix,
    })
}

/// Безопасно удаляет не-симлинк файл секрета из `dir/<name>`.
pub fn delete_secret_in_dir(dir: &Path, name: &str) -> Result<bool, String> {
    let clean_name = name.trim();
    if !is_safe_secret_name(clean_name) {
        return Err(format!(
            "400 Bad Request: недопустимое имя секрета '{clean_name}'"
        ));
    }
    let target = dir.join(clean_name);
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("ошибка проверки секрета: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("403 Forbidden: запрещено удаление симлинка/не-файла секрета".to_owned());
    }
    std::fs::remove_file(&target).map_err(|e| format!("ошибка удаления секрета: {e}"))?;
    Ok(true)
}

/// Генерирует криптографический материал WireGuard (`server key -> vault` и/или `client keypair + PSK`).
pub fn generate_wg_key_material_helper(
    active_cfg: Option<&FirewallConfig>,
    secrets_dir: &Path,
    store_secret_name: Option<&str>,
    generate_client_keypair: bool,
    generate_psk: bool,
    tunnel_interface: Option<&str>,
) -> Result<WgGeneratedMaterialDto, String> {
    let mut out = WgGeneratedMaterialDto::default();

    if let Some(sec_name) = store_secret_name.map(str::trim).filter(|s| !s.is_empty()) {
        let (priv_b64, pub_b64) =
            generate_wg_x25519_keypair().map_err(|e| format!("keygen server: {e}"))?;
        let saved = put_secret_in_dir(secrets_dir, sec_name, priv_b64.as_str())?;
        out.secret_ref = Some(format!("secret:{}", saved.name));
        out.server_public_key_b64 = Some(pub_b64);
    } else if let Some(tun_if) = tunnel_interface.map(str::trim).filter(|s| !s.is_empty())
        && let Some(cfg) = active_cfg
        && let Some(iface) = cfg.node_local.interfaces.iter().find(|i| i.name == tun_if)
        && let Some(wg) = iface.wireguard.as_ref()
    {
        out.server_public_key_b64 = derive_wg_public_key_b64_from_ref_in_dir(
            wg.private_key_ref.as_deref(),
            Some(secrets_dir),
        );
    }

    if generate_client_keypair {
        let (priv_b64, pub_b64) =
            generate_wg_x25519_keypair().map_err(|e| format!("keygen client: {e}"))?;
        out.client_private_key_b64 = Some(priv_b64);
        out.client_public_key_b64 = Some(pub_b64);
    }
    if generate_psk {
        let psk_b64 = generate_wg_preshared_key().map_err(|e| format!("keygen psk: {e}"))?;
        out.preshared_key_b64 = Some(psk_b64);
    }
    Ok(out)
}

/// Обогащает `VpnRuntimeStatusDto` производными публичными ключами серверов WireGuard (из `private_key_ref`)
/// и добавляет сконфигурированные туннели WireGuard, если ядро ещё не вернуло их статус.
pub fn enrich_vpn_runtime_status(vpn: &mut VpnRuntimeStatusDto, cfg: Option<&FirewallConfig>) {
    enrich_vpn_runtime_status_in_dir(vpn, cfg, None);
}

/// Вариант `enrich_vpn_runtime_status` с опциональной подменой каталога секретов.
pub fn enrich_vpn_runtime_status_in_dir(
    vpn: &mut VpnRuntimeStatusDto,
    cfg: Option<&FirewallConfig>,
    secrets_dir_override: Option<&Path>,
) {
    let Some(cfg) = cfg else {
        return;
    };
    for iface in &cfg.node_local.interfaces {
        if iface.kind != InterfaceKind::Wireguard && iface.wireguard.is_none() {
            continue;
        }
        let Some(wg) = iface.wireguard.as_ref() else {
            continue;
        };
        let derived_pub = derive_wg_public_key_b64_from_ref_in_dir(
            wg.private_key_ref.as_deref(),
            secrets_dir_override,
        );
        if let Some(existing) = vpn.wireguard.iter_mut().find(|d| d.ifname == iface.name) {
            if existing.public_key_b64.is_none() {
                existing.public_key_b64 = derived_pub;
            }
        } else {
            let peers = wg
                .peers
                .iter()
                .map(|p| WgPeerRuntimeStatus {
                    public_key_b64: p.public_key_b64.clone(),
                    endpoint: p.endpoint.as_deref().and_then(|e| e.parse().ok()),
                    last_handshake_unix: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    persistent_keepalive_sec: p.persistent_keepalive_sec,
                    has_preshared_key: p.rosenpass_peer_id.is_some(),
                    allowed_ips: p.allowed_ips.clone(),
                })
                .collect();
            vpn.wireguard.push(WgDeviceRuntimeStatus {
                ifname: iface.name.clone(),
                ifindex: None,
                listen_port: wg.listen_port,
                fwmark: wg.fwmark,
                public_key_b64: derived_pub,
                peers,
            });
        }
    }
}

fn apply_signed_posture_envelope<E: DataplaneExecutor + Send + 'static>(
    orchestrator: &mut PolicyOrchestrator,
    executor: &mut E,
    watchers: &std::sync::Mutex<RuntimeSecurityWatchers>,
    envelope: &SignedPostureEnvelope,
    ed_override: Option<&str>,
    ml_override: Option<&str>,
) -> AgentResponse {
    let cfg_posture = orchestrator
        .active_config
        .as_ref()
        .map(|c| c.cluster_shared.xdr_posture.clone());
    let ed_b64 = ed_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            cfg_posture
                .as_ref()
                .map(|p| p.ed25519_pubkey_b64.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let ml_b64 = ml_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            cfg_posture
                .as_ref()
                .map(|p| p.mldsa65_pubkey_b64.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    let (Some(ed_str), Some(ml_str)) = (ed_b64, ml_b64) else {
        return AgentResponse::Error {
            message:
                "не настроены публичные ключи xdr_posture (ed25519_pubkey_b64 + mldsa65_pubkey_b64)"
                    .to_owned(),
        };
    };
    let Ok(ed_raw) = B64.decode(ed_str.as_bytes()) else {
        return AgentResponse::Error {
            message: "некорректный base64 ed25519_pubkey_b64".to_owned(),
        };
    };
    if ed_raw.len() != 32 {
        return AgentResponse::Error {
            message: "ed25519_pubkey_b64 обязан быть длиной 32 байта".to_owned(),
        };
    }
    if B64.decode(ml_str.as_bytes()).is_err() {
        return AgentResponse::Error {
            message: "некорректный base64 mldsa65_pubkey_b64".to_owned(),
        };
    }
    let trusted_pk = HybridPublicKey {
        ed25519_b64: ed_str.clone(),
        mldsa65_b64: ml_str.clone(),
    };
    let allowlist = orchestrator
        .active_config
        .as_ref()
        .map(|c| c.cluster_shared.ti_and_dns.never_block_allowlist.clone())
        .unwrap_or_default();
    let max_age = cfg_posture
        .as_ref()
        .map_or(300, |p| u64::from(p.max_age_sec));
    let blast_pct = cfg_posture
        .as_ref()
        .map_or(5, |p| p.blast_radius_max_quarantine_percent);

    let key_sig = (ed_str, ml_str);
    let apply_res = {
        let mut w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.posture_engine.is_none() || w.posture_key_sig.as_ref() != Some(&key_sig) {
            w.posture_engine = Some(PostureFeedEngine::new(
                trusted_pk, allowlist, max_age, blast_pct,
            ));
            w.posture_key_sig = Some(key_sig);
        }
        let Some(eng) = w.posture_engine.as_mut() else {
            return AgentResponse::Error {
                message: "posture engine unavailable".to_owned(),
            };
        };
        eng.ingest_signed_envelope(envelope, current_unix_sec())
    };
    let res = match apply_res {
        Ok(r) => r,
        Err(e) => {
            return AgentResponse::Error {
                message: e.to_string(),
            };
        }
    };

    orchestrator.posture_quarantine_cidrs = res.quarantine_cidrs.clone();
    if let Err(e) = reapply_active_or_pending_policy(orchestrator, executor) {
        return AgentResponse::Error {
            message: format!("повторное применение политики после Posture Feed: {e}"),
        };
    }
    let flushed = if !res.newly_quarantined_for_ct_flush.is_empty() {
        executor
            .flush_conntrack_by_cidrs(&res.newly_quarantined_for_ct_flush)
            .unwrap_or(0)
    } else {
        0
    };
    ok_status(
        orchestrator,
        &format!(
            "posture seq={} applied: quarantine_cidrs={} flushed_ct={flushed}",
            res.sequence,
            res.quarantine_cidrs.len()
        ),
        None,
        None,
    )
}

fn reapply_active_or_pending_policy<E: DataplaneExecutor>(
    orchestrator: &PolicyOrchestrator,
    executor: &mut E,
) -> Result<(), AgentError> {
    let now = current_unix_sec();
    if let Some(pending) = &orchestrator.pending {
        let mut effective_revoked = orchestrator.revoked_ct_labels.clone();
        effective_revoked.extend(pending.staged_revoked_labels.iter().copied());
        let xdp_deny = orchestrator.collect_xdp_deny_cidrs(&pending.candidate_ir);
        let staged_xdp = if pending.candidate_ir.ebpf.xdp_enabled {
            executor.stage_xdp_generation(&xdp_deny)?
        } else {
            None
        };
        let env = orchestrator.build_compile_env(
            &pending.candidate_ir,
            effective_revoked,
            pending.dual_bind_web_ports.clone(),
            pending.dual_bind_ssh_ports.clone(),
            now,
        );
        executor.apply_policy(&pending.candidate_ir, &env)?;
        if let Some(g) = staged_xdp {
            executor.flip_xdp_generation(g)?;
        }
    } else if let Some(active_ir) = &orchestrator.active_ir {
        let xdp_deny = orchestrator.collect_xdp_deny_cidrs(active_ir);
        let staged_xdp = if active_ir.ebpf.xdp_enabled {
            executor.stage_xdp_generation(&xdp_deny)?
        } else {
            None
        };
        let env = orchestrator.build_compile_env(
            active_ir,
            orchestrator.revoked_ct_labels.clone(),
            Vec::new(),
            Vec::new(),
            now,
        );
        executor.apply_policy(active_ir, &env)?;
        if let Some(g) = staged_xdp {
            executor.flip_xdp_generation(g)?;
        }
    }
    Ok(())
}

fn forward_force_promote_to_ha_daemon(
    sock_path: &Path,
    incident_reason: &str,
    fwha_uid: u32,
) -> Result<(String, String), String> {
    let mut stream = StdUnixStream::connect(sock_path)
        .map_err(|e| format!("не удалось подключиться к {}: {e}", sock_path.display()))?;
    let ucred = socket_peercred(&stream)
        .map_err(|e| format!("SO_PEERCRED {}: {e}", sock_path.display()))?;
    let peer_uid = ucred.uid.as_raw();
    #[cfg(not(feature = "appliance-release"))]
    let dev_ok = peer_uid == rustix::process::geteuid().as_raw();
    #[cfg(feature = "appliance-release")]
    let dev_ok = false;
    if peer_uid != 0 && peer_uid != fwha_uid && !dev_ok {
        return Err(format!(
            "SO_PEERCRED {} отклонён: UID={peer_uid} (ожидался 0 или _fwha={fwha_uid})",
            sock_path.display()
        ));
    }
    let timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut line = serde_json::to_string(&serde_json::json!({
        "op": "force_promote",
        "incident_reason": incident_reason,
    }))
    .map_err(|e| format!("serialize ha control req: {e}"))?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("write ha control: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush ha control: {e}"))?;
    let mut reader = StdBufReader::new(stream);
    let mut raw = Vec::new();
    (&mut reader)
        .take(64 * 1024)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("read ha control: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("parse ha control resp: {e}"))?;
    if val.get("status").and_then(serde_json::Value::as_str) == Some("ok") {
        let detail = val
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("HA force-promoted")
            .to_owned();
        let state = val
            .get("state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("active")
            .to_owned();
        Ok((detail, state))
    } else {
        Err(val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("ошибка firewall-ha control.sock")
            .to_owned())
    }
}

async fn poll_ti_cidrs_snapshot<E: DataplaneExecutor + Send + 'static>(
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: &Arc<RwLock<CachedAgentSnapshot>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
) {
    let cidrs_path = std::env::var_os("FIREWALL_TI_CIDRS_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/cidrs.json"));
    let Ok(meta) = std::fs::symlink_metadata(&cidrs_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 16 * 1024 * 1024
    {
        return;
    }
    let Ok(mtime) = meta.modified() else {
        return;
    };
    {
        let w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.ti_cidrs_mtime == Some(mtime) {
            return;
        }
    }
    let Ok(raw) = std::fs::read(&cidrs_path) else {
        return;
    };
    let parsed_cidrs: Vec<IpNet> = if let Ok(v) = serde_json::from_slice::<Vec<IpNet>>(&raw) {
        v
    } else if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
        && let Some(arr) = val.get("cidrs").and_then(serde_json::Value::as_array)
    {
        arr.iter()
            .filter_map(|x| x.as_str().and_then(|s| s.parse::<IpNet>().ok()))
            .collect()
    } else {
        return;
    };

    let guard = Arc::clone(state).lock_owned().await;
    let cache_bg = Arc::clone(read_cache);
    let watchers_bg = Arc::clone(watchers);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let AgentDaemonState {
            orchestrator,
            executor,
            ..
        } = &mut *guard;
        let prev: BTreeSet<IpNet> = orchestrator.ti_edl_deny_cidrs.iter().copied().collect();
        let newly_added: Vec<IpNet> = parsed_cidrs
            .iter()
            .copied()
            .filter(|c| !prev.contains(c))
            .collect();
        orchestrator.ti_edl_deny_cidrs = parsed_cidrs;
        if orchestrator.active_ir.is_some() || orchestrator.pending.is_some() {
            let _ = reapply_active_or_pending_policy(orchestrator, executor);
            if !newly_added.is_empty() {
                let _ = executor.flush_conntrack_by_cidrs(&newly_added);
            }
        }
        {
            let mut w = watchers_bg
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            w.ti_cidrs_mtime = Some(mtime);
        }
        refresh_cached_snapshot(&cache_bg, &guard);
        started_bg.store(0, Ordering::Release);
    })
    .await;
}

async fn poll_https_posture_feed<E: DataplaneExecutor + Send + 'static>(
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: &Arc<RwLock<CachedAgentSnapshot>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
    tls_cfg: Arc<rustls::ClientConfig>,
) {
    let posture_cfg_opt = read_cache.read().ok().and_then(|c| {
        c.snapshot.active_config.as_ref().and_then(|cfg| {
            let p = &cfg.cluster_shared.xdr_posture;
            if p.enabled && p.feed_url.starts_with("https://") {
                Some((
                    p.feed_url.clone(),
                    u64::from(p.poll_interval_sec.max(5)),
                    cfg.cluster_shared.ti_and_dns.max_https_redirects,
                ))
            } else {
                None
            }
        })
    });
    let Some((url, interval_secs, max_redirects)) = posture_cfg_opt else {
        return;
    };
    let prev_etag = {
        let mut w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.last_posture_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(interval_secs))
        {
            return;
        }
        w.last_posture_poll = Some(Instant::now());
        w.posture_etag.clone()
    };
    let req = HttpsFetchRequest {
        url,
        etag: prev_etag,
        if_modified_since: None,
        max_redirects,
        max_body_bytes: 2 * 1024 * 1024,
        timeout: Duration::from_secs(8),
    };
    let Ok(HttpsFetchOutcome::Modified { etag, body, .. }) =
        fetch_feed_https_anti_ssrf(&req, &SsrfPolicy::default(), tls_cfg).await
    else {
        return;
    };
    let Ok(envelope) = serde_json::from_slice::<SignedPostureEnvelope>(&body) else {
        return;
    };
    if let Ok(mut w) = watchers.lock() {
        w.posture_etag = etag;
    }

    let guard = Arc::clone(state).lock_owned().await;
    let cache_bg = Arc::clone(read_cache);
    let watchers_bg = Arc::clone(watchers);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let AgentDaemonState {
            orchestrator,
            executor,
            ..
        } = &mut *guard;
        let _ = apply_signed_posture_envelope(
            orchestrator,
            executor,
            &watchers_bg,
            &envelope,
            None,
            None,
        );
        refresh_cached_snapshot(&cache_bg, &guard);
        started_bg.store(0, Ordering::Release);
    })
    .await;
}

fn select_ssf_stream_id(cfg: Option<&FirewallConfig>, node_id: &str) -> String {
    let lower = node_id.to_ascii_lowercase();
    let is_node_b = lower.ends_with("-b") || lower.ends_with("_b") || lower.ends_with('2');
    if let Some(c) = cfg {
        let p = &c.cluster_shared.xdr_posture;
        if is_node_b && !p.ssf_stream_id_node_b.is_empty() {
            return p.ssf_stream_id_node_b.clone();
        }
        if !p.ssf_stream_id_node_a.is_empty() {
            return p.ssf_stream_id_node_a.clone();
        }
    }
    format!("stream-{node_id}")
}

fn normalize_ssf_payload_json(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return trimmed.to_owned();
    }
    serde_json::json!({ "sets": { "push-0": trimmed } }).to_string()
}

async fn poll_https_ssf_stream<E: DataplaneExecutor + Send + 'static>(
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: &Arc<RwLock<CachedAgentSnapshot>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
    tls_cfg: Arc<rustls::ClientConfig>,
) {
    let ssf_cfg_opt = read_cache.read().ok().and_then(|c| {
        c.snapshot.active_config.as_ref().and_then(|cfg| {
            let p = &cfg.cluster_shared.xdr_posture;
            if p.enabled && p.ssf_poll_url.starts_with("https://") {
                Some((
                    p.ssf_poll_url.clone(),
                    u64::from(p.poll_interval_sec.max(5)),
                    select_ssf_stream_id(Some(cfg), &cfg.node_local.node_id),
                    p.ed25519_pubkey_b64.clone(),
                    (!p.ssf_issuer.is_empty()).then(|| p.ssf_issuer.clone()),
                    (!p.ssf_audience.is_empty()).then(|| p.ssf_audience.clone()),
                ))
            } else {
                None
            }
        })
    });
    let Some((url, interval_secs, stream_id, pk_b64, eff_iss, eff_aud)) = ssf_cfg_opt else {
        return;
    };
    {
        let mut w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.last_ssf_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(interval_secs))
        {
            return;
        }
        w.last_ssf_poll = Some(Instant::now());
    }
    let poll_body = serde_json::json!({
        "returnImmediately": true,
        "maxEvents": 64
    })
    .to_string();
    let Ok(resp_body) = post_json_https_anti_ssrf(
        &url,
        poll_body.as_bytes(),
        Duration::from_secs(8),
        1024 * 1024,
        &SsrfPolicy::default(),
        tls_cfg,
    )
    .await
    else {
        return;
    };
    let events = {
        let mut w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.ssf_tracker.is_none() {
            let mut tracker = PerNodeSsfTracker::new(stream_id);
            if !pk_b64.is_empty()
                && let Ok(pk_bytes) = B64.decode(pk_b64.trim())
            {
                tracker = tracker.with_verifier(SsfVerifyAlg::Ed25519, pk_bytes, eff_iss, eff_aud);
            }
            w.ssf_tracker = Some(tracker);
        }
        match w
            .ssf_tracker
            .as_mut()
            .map(|t| t.process_poll_response_json(&resp_body))
        {
            Some(Ok(evs)) => evs,
            _ => return,
        }
    };
    if events.is_empty() {
        return;
    }

    let guard = Arc::clone(state).lock_owned().await;
    let cache_bg = Arc::clone(read_cache);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let AgentDaemonState {
            orchestrator,
            keystore,
            hsm,
            executor,
            ..
        } = &mut *guard;
        let mut revoked_any = false;
        for ev in events {
            if orchestrator
                .emergency_revoke_subject(&ev.subject, keystore.device_signer(), hsm.as_mut())
                .is_ok()
            {
                revoked_any = true;
            }
        }
        if revoked_any && orchestrator.sshd_runtime_dir.is_some() {
            let _ = executor.reload_sshd();
        }
        refresh_cached_snapshot(&cache_bg, &guard);
        started_bg.store(0, Ordering::Release);
    })
    .await;
}

fn scrub_sensitive_json_fields(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                let is_secret = lower.contains("secret")
                    || lower.contains("password")
                    || lower.contains("passwd")
                    || lower.contains("token")
                    || lower.contains("private_key")
                    || lower.contains("key_ref")
                    || lower.contains("psk")
                    || lower.contains("totp")
                    || lower.contains("passphrase");
                if is_secret && v.is_string() {
                    *v = serde_json::Value::String("[REDACTED]".to_owned());
                } else {
                    scrub_sensitive_json_fields(v);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_sensitive_json_fields(item);
            }
        }
        _ => {}
    }
}

fn authorize_ssh_command_from_snapshot(
    snap: &AgentSnapshot,
    peer_ip: IpAddr,
    username: &str,
    subcommand: &str,
    is_emergency_revoke: bool,
) -> Result<String, String> {
    authorize_ssh_command_parts(
        snap.active_config.as_ref(),
        &snap.revocation_overlay,
        peer_ip,
        username,
        subcommand,
        is_emergency_revoke,
    )
}

fn authorize_ssh_command(
    orchestrator: &PolicyOrchestrator,
    peer_ip: IpAddr,
    username: &str,
    subcommand: &str,
    is_emergency_revoke: bool,
) -> Result<String, String> {
    authorize_ssh_command_parts(
        orchestrator.active_config.as_ref(),
        &orchestrator.revocation_overlay,
        peer_ip,
        username,
        subcommand,
        is_emergency_revoke,
    )
}

fn authorize_ssh_command_parts(
    active_config: Option<&FirewallConfig>,
    revocation_overlay: &RevocationOverlayV1,
    peer_ip: IpAddr,
    username: &str,
    subcommand: &str,
    is_emergency_revoke: bool,
) -> Result<String, String> {
    let cfg = active_config
        .ok_or_else(|| "SSH dispatch запрещён до инициализации активной политики".to_owned())?;
    let auth = &cfg.cluster_shared.management_auth;
    if auth.ssh.mode == SshMode::Disabled {
        return Err("SSH управление отключено политикой (SshMode::Disabled)".to_owned());
    }
    if auth.ssh.allowed_cidrs.is_empty()
        || !auth.ssh.allowed_cidrs.iter().any(|c| c.contains(&peer_ip))
    {
        return Err(format!(
            "источник SSH {peer_ip} не входит в management_auth.ssh.allowed_cidrs"
        ));
    }
    if revocation_overlay.is_subject_revoked(username) {
        return Err(format!(
            "администратор '{username}' отозван в RevocationOverlayV1"
        ));
    }
    let user = auth
        .users
        .iter()
        .find(|u| u.id == username && u.enabled)
        .ok_or_else(|| format!("администратор '{username}' не найден или отключён"))?;
    if !user.allowed_channels.contains(&AuthChannel::Ssh) {
        return Err(format!(
            "для '{username}' не разрешён канал AuthChannel::Ssh"
        ));
    }
    if auth.ssh.mode == SshMode::BreakGlassOnly && user.role != AdminRole::BreakGlass {
        return Err(
            "SSH находится в режиме break_glass_only (требуется роль BreakGlass)".to_owned(),
        );
    }
    if !user.allowed_source_cidrs.is_empty()
        && !user
            .allowed_source_cidrs
            .iter()
            .any(|c| c.contains(&peer_ip))
    {
        return Err(format!(
            "источник {peer_ip} не разрешён для учётной записи '{username}'"
        ));
    }

    let is_read_only_cmd = matches!(
        subcommand,
        "status" | "simulate" | "health-check" | "ping" | "backup-verify"
    );
    let is_shred_cmd = subcommand == "crypto-shred";
    let is_revoke_cmd = is_emergency_revoke || subcommand == "revoke";

    let allowed = match user.role {
        AdminRole::ReadOnly | AdminRole::SecurityAuditor => {
            is_read_only_cmd && !is_revoke_cmd && !is_shred_cmd
        }
        AdminRole::CiGitops => {
            (is_read_only_cmd || subcommand == "stage") && !is_revoke_cmd && !is_shred_cmd
        }
        AdminRole::NetOps => !is_revoke_cmd && !is_shred_cmd,
        AdminRole::SecurityAdmin => !is_shred_cmd,
        AdminRole::Superadmin | AdminRole::BreakGlass => true,
    };
    if !allowed {
        return Err(format!(
            "недостаточно прав RBAC: роль {:?} не допускает команду '{subcommand}' (emergency_revoke={is_emergency_revoke})",
            user.role
        ));
    }

    Ok(format!(
        "authorized ssh command '{subcommand}' for '{username}' ({:?}) from {peer_ip}",
        user.role
    ))
}

fn active_web_port(orch: &PolicyOrchestrator) -> Option<u16> {
    orch.active_config
        .as_ref()
        .map(|c| c.cluster_shared.management_auth.web_portal.port)
        .filter(|&p| p != 0)
}

fn pending_web_port(orch: &PolicyOrchestrator) -> Option<u16> {
    orch.pending
        .as_ref()
        .map(|p| {
            p.candidate_config
                .cluster_shared
                .management_auth
                .web_portal
                .port
        })
        .filter(|&p| p != 0 && Some(p) != active_web_port(orch))
}

fn pending_dual_bind(orch: &PolicyOrchestrator) -> bool {
    orch.pending.as_ref().is_none_or(|p| {
        p.candidate_config
            .cluster_shared
            .management_auth
            .dual_port_during_commit_confirm
    })
}

async fn poll_ha_role_transition<E: DataplaneExecutor + Send + 'static>(
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    read_cache: &Arc<RwLock<CachedAgentSnapshot>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
) {
    let ha_enabled = read_cache.read().ok().is_some_and(|c| {
        c.snapshot
            .active_config
            .as_ref()
            .is_some_and(|cfg| cfg.node_local.ha_enabled || cfg.cluster_shared.ha.enabled)
    });
    if !ha_enabled {
        return;
    }
    let status_path = std::env::var("FIREWALL_HA_STATUS")
        .unwrap_or_else(|_| "/run/firewall-ha/status.json".to_owned());
    let current_standby = std::fs::read_to_string(&status_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|val| {
            let ro = val.get("read_only").and_then(serde_json::Value::as_bool);
            let st = val.get("state").and_then(serde_json::Value::as_str);
            match (ro, st) {
                (Some(r), _) => Some(r),
                (_, Some("standby" | "fenced_standby")) => Some(true),
                (_, Some("active" | "degraded_active")) => Some(false),
                _ => None,
            }
        });
    let Some(cur_standby) = current_standby else {
        return;
    };
    let changed = {
        let mut w = watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = w.last_ha_standby;
        w.last_ha_standby = Some(cur_standby);
        prev.is_some_and(|p| p != cur_standby)
    };
    if !changed {
        return;
    }
    let guard = Arc::clone(state).lock_owned().await;
    let cache_bg = Arc::clone(read_cache);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        let AgentDaemonState {
            orchestrator,
            executor,
            ..
        } = &mut *guard;
        if let Some(ir) = orchestrator
            .pending
            .as_ref()
            .map(|p| &p.candidate_ir)
            .or(orchestrator.active_ir.as_ref())
        {
            let _ = detect_local_ha_standby(ir);
        }
        let _ = orchestrator.reconcile_ha_role_transition(executor);
        refresh_cached_snapshot(&cache_bg, &guard);
        started_bg.store(0, Ordering::Release);
    })
    .await;
}

async fn poll_rosenpass_psk_rotations<E: DataplaneExecutor + Send + 'static>(
    state: &Arc<Mutex<AgentDaemonState<E>>>,
    watchers: &Arc<std::sync::Mutex<RuntimeSecurityWatchers>>,
    mutation_started_at: &Arc<AtomicU64>,
) {
    let rp_dir = std::env::var_os("FIREWALL_ROSENPASS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/rosenpass"));
    if !rp_dir.exists() {
        return;
    }
    let wg_targets: Vec<(String, Vec<(String, String)>)> = {
        let guard = state.lock().await;
        let ir_opt = guard
            .orchestrator
            .pending
            .as_ref()
            .map(|p| &p.candidate_ir)
            .or(guard.orchestrator.active_ir.as_ref());
        let Some(ir) = ir_opt else {
            return;
        };
        ir.network
            .by_name
            .values()
            .filter_map(|iface| {
                if iface.kind != firewall_config::InterfaceKind::Wireguard {
                    return None;
                }
                let wg = iface.wireguard.as_ref()?;
                if !wg.rosenpass_enabled {
                    return None;
                }
                let peers: Vec<(String, String)> = wg
                    .peers
                    .iter()
                    .filter_map(|p| {
                        let rp_id = p.rosenpass_peer_id.as_deref()?.trim();
                        if rp_id.is_empty()
                            || rp_id.len() > 64
                            || !rp_id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                        {
                            return None;
                        }
                        Some((p.public_key_b64.clone(), rp_id.to_owned()))
                    })
                    .collect();
                (!peers.is_empty()).then_some((iface.name.clone(), peers))
            })
            .collect()
    };
    if wg_targets.is_empty() {
        return;
    }

    let mut specs_to_push = Vec::new();
    for (ifname, peers) in wg_targets {
        let mut updates: Vec<(String, Zeroizing<[u8; 32]>)> = Vec::new();
        let mut new_digests: Vec<((String, String), [u8; 32])> = Vec::new();
        for (pub_b64, rp_id) in peers {
            let psk_path = rp_dir.join(format!("{rp_id}.psk"));
            let Ok(meta) = std::fs::symlink_metadata(&psk_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Ok(psk) = firewall_services::read_rosenpass_psk(&psk_path) else {
                continue;
            };
            let d = digest::digest(&digest::SHA256, &psk[..]);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(d.as_ref());
            let changed = {
                let w = watchers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                w.rosenpass_psk_digests
                    .get(&(ifname.clone(), rp_id.clone()))
                    .is_none_or(|prev| prev != &hash)
            };
            if changed {
                updates.push((pub_b64, psk));
                new_digests.push(((ifname.clone(), rp_id), hash));
            }
        }
        if !updates.is_empty()
            && let Ok(spec) = firewall_services::build_wg_psk_rotation_spec(&ifname, &updates)
        {
            specs_to_push.push((spec, new_digests));
        }
    }
    if specs_to_push.is_empty() {
        return;
    }

    let guard = Arc::clone(state).lock_owned().await;
    let watchers_bg = Arc::clone(watchers);
    let started_bg = Arc::clone(mutation_started_at);
    started_bg.store(current_unix_sec().max(1), Ordering::Release);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = guard;
        for (spec, digests) in specs_to_push {
            if guard.executor.configure_wireguard_device(&spec).is_ok() {
                let mut w = watchers_bg
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (k, h) in digests {
                    w.rosenpass_psk_digests.insert(k, h);
                }
            }
        }
        started_bg.store(0, Ordering::Release);
    })
    .await;
}

fn ok_status(
    orch: &PolicyOrchestrator,
    detail: &str,
    commit_outcome: Option<CommitOutcome>,
    trace: Option<EvaluationTrace>,
) -> AgentResponse {
    AgentResponse::Ok {
        detail: detail.to_owned(),
        active_rev_id: orch.active_rev_id,
        pending_commit_id: orch
            .pending
            .as_ref()
            .map(|p| p.barrier.pending_commit_id.clone()),
        active_web_port: active_web_port(orch),
        pending_web_port: pending_web_port(orch),
        pending_dual_bind: pending_dual_bind(orch),
        revocation_epoch: orch.revocation_overlay.security_epoch,
        commit_outcome: commit_outcome.map(Box::new),
        trace: trace.map(Box::new),
        snapshot: None,
        backup_b64: None,
        backup_generation: None,
        verified_cert: None,
        issued_cert: None,
        boot_audit_key: None,
        drafts: None,
        draft: None,
        diff_report: None,
        proposal: None,
        proposals: None,
        backup_security_epoch: None,
        diag_telemetry: None,
        ha_state: None,
        slot_state: Some(orch.load_slot_state()),
        revoked_subjects: None,
        runtime_status: None,
        revisions: None,
        revision_config: None,
        conntrack_entries: None,
        conntrack_total: None,
        conntrack_killed: None,
        boot_slots: None,
        dr_verify: None,
        nftrace: None,
        vpn_status: None,
        secrets: None,
        wg_material: None,
        stage7_data: None,
    }
}

async fn write_agent_response(
    wr: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &AgentResponse,
    timeout: Duration,
) -> Result<(), AgentError> {
    let mut out = serde_json::to_string(resp)
        .unwrap_or_else(|e| format!("{{\"status\":\"error\",\"message\":\"{e}\"}}"));
    out.push('\n');
    tokio::time::timeout(timeout, async {
        wr.write_all(out.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| AgentError::Broker("timeout записи ответа agent.sock".to_owned()))??;
    Ok(())
}

fn verify_agent_server_peercred(peer_uid: u32) -> Result<(), AgentError> {
    let allowed = resolve_allowed_uids(&["root", "_fwagent"], &[0, 940]);
    if !allowed.contains(&peer_uid) {
        return Err(AgentError::Broker(format!(
            "SO_PEERCRED сервера agent.sock отклонён: UID={peer_uid} (ожидался один из {allowed:?})"
        )));
    }
    Ok(())
}

/// Клиентский вызов `firewall-agent` по UDS (синхронный, подходит для `firewall-cli`).
pub fn send_agent_rpc_blocking(
    sock_path: &Path,
    req: &AgentRequest,
) -> Result<AgentResponse, AgentError> {
    let mut stream = StdUnixStream::connect(sock_path)?;
    let ucred = socket_peercred(&stream).map_err(std::io::Error::from)?;
    verify_agent_server_peercred(ucred.uid.as_raw())?;
    let timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize AgentRequest: {e}")))?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = StdBufReader::new(stream);
    let mut raw = Vec::new();
    (&mut reader)
        .take((MAX_IPC_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен размер ответа agent.sock".to_owned(),
        ));
    }
    serde_json::from_slice(&raw)
        .map_err(|e| AgentError::Broker(format!("parse AgentResponse: {e}")))
}

/// Асинхронный клиентский вызов `firewall-agent` по UDS (используется `firewall-api` в режиме `AgentRpc`).
pub async fn send_agent_rpc_async(
    sock_path: &Path,
    req: &AgentRequest,
) -> Result<AgentResponse, AgentError> {
    let io_timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    let stream = tokio::time::timeout(io_timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| AgentError::Broker("timeout подключения к agent.sock".to_owned()))??;
    let ucred = socket_peercred(&stream).map_err(std::io::Error::from)?;
    verify_agent_server_peercred(ucred.uid.as_raw())?;
    let (rd, mut wr) = stream.into_split();
    let mut line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize AgentRequest: {e}")))?;
    line.push('\n');

    tokio::time::timeout(io_timeout, async {
        wr.write_all(line.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| AgentError::Broker("timeout записи в agent.sock".to_owned()))??;

    let mut reader = BufReader::new(rd);
    let mut raw = Vec::new();
    tokio::time::timeout(
        io_timeout,
        (&mut reader)
            .take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw),
    )
    .await
    .map_err(|_| AgentError::Broker("timeout чтения из agent.sock".to_owned()))??;

    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен размер ответа agent.sock".to_owned(),
        ));
    }
    serde_json::from_slice(&raw)
        .map_err(|e| AgentError::Broker(format!("parse AgentResponse: {e}")))
}
