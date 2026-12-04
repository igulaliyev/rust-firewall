//! Безопасный UDS RPC-сервер и клиент `firewall-agent` (`/run/firewall/agent.sock`)
//! с проверкой `SO_PEERCRED`, ограничением кадра `<= 8 МиБ`, таймаутом 15 с и лимитом подключений.

use std::io::{BufRead as _, BufReader as StdBufReader, Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use firewall_config::{
    AdminRole, AuthChannel, FirewallConfig, RevocationOverlayV1, RevokedCidrEntry, SshMode,
    SystemSlot, empty_test_config,
};
use firewall_crypto::{
    DeviceKeyStore, HardwareSecurityModule, HybridPublicKey, NV_INDEX_BACKUP_GENERATION,
    NV_INDEX_REVISION_EPOCH, RESTORE_SCHEMA_VERSION_V1, RestoreBundleHeader, RestoreBundlePayload,
    SealedBlob, seal_dr_backup,
};
use firewall_privileged::{IPC_IO_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNS, MAX_IPC_FRAME_BYTES};
use firewall_telemetry::sd_notify;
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
use crate::multi_draft::{AsyncFourEyesProposal, DraftSummary, NamedDraft, SemanticDiffReport};
use crate::saga::{CommitOutcome, DataplaneExecutor, PolicyOrchestrator};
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentSnapshot {
    pub slot: SystemSlot,
    pub active_rev_id: Option<u64>,
    pub pending_commit_id: Option<String>,
    pub pending_expires_at_unix: Option<u64>,
    pub revocation_epoch: u64,
    pub active_config: Option<FirewallConfig>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels: Vec<CtRuleLabel>,
    pub device_pubkey: HybridPublicKey,
    #[serde(default)]
    pub client_ca_cert_der: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedClientCertDto {
    pub common_name: String,
    pub serial_hex: String,
    pub x5t_s256: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootAuditKeyDto {
    pub boot_epoch: u64,
    pub initial_key_b64: String,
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
}

const fn default_confirm_ttl() -> u64 {
    120
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AgentResponse {
    Ok {
        detail: String,
        #[serde(default)]
        active_rev_id: Option<u64>,
        #[serde(default)]
        pending_commit_id: Option<String>,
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
    pub cached_boot_audit_key: Option<(u64, Zeroizing<[u8; 32]>)>,
}

pub struct AgentServerConfig {
    pub socket_path: PathBuf,
    pub allowed_uids: Vec<u32>,
}

/// Запускает UDS-сервер `firewall-agent` + фоновый тикер автоотката `commit-confirm` (1 с) и `WATCHDOG=1`.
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
        let _ = std::fs::remove_file(&cfg.socket_path);
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660))?;
    }

    // Фоновый тикер: каждую секунду проверяет commit-confirm дедлайн и шлёт systemd WATCHDOG=1
    let ticker_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut wd_counter: u64 = 0;
        loop {
            tick.tick().await;
            {
                let mut guard = ticker_state.lock().await;
                let AgentDaemonState {
                    orchestrator,
                    keystore,
                    hsm,
                    executor,
                    ..
                } = &mut *guard;
                let _ = orchestrator.check_and_expire_pending(
                    keystore.device_signer(),
                    hsm.as_mut(),
                    executor,
                );
            }
            wd_counter = wd_counter.wrapping_add(1);
            if wd_counter % 5 == 0 {
                let _ = sd_notify("WATCHDOG=1");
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
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_agent_client(stream, &uids, st).await;
        });
    }
}

async fn handle_agent_client<E: DataplaneExecutor + Send + 'static>(
    stream: UnixStream,
    allowed_uids: &[u32],
    state: Arc<Mutex<AgentDaemonState<E>>>,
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
            Ok(req) => handle_agent_request(req, &state).await,
            Err(e) => AgentResponse::Error {
                message: format!("ошибка разбора AgentRequest JSON: {e}"),
            },
        };
        write_agent_response(&mut wr, &resp, io_timeout).await?;
    }

    Ok(())
}

async fn handle_agent_request<E: DataplaneExecutor + Send + 'static>(
    req: AgentRequest,
    state: &Arc<Mutex<AgentDaemonState<E>>>,
) -> AgentResponse {
    let mut guard = state.lock().await;
    let AgentDaemonState {
        orchestrator,
        keystore,
        hsm,
        executor,
        cached_boot_audit_key,
    } = &mut *guard;

    match req {
        AgentRequest::Ping => ok_status(orchestrator, "pong", None, None),
        AgentRequest::GetStatus => ok_status(orchestrator, "ok", None, None),
        AgentRequest::GetSnapshot => {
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
                revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                active_config: orchestrator.active_config.clone(),
                revocation_overlay: orchestrator.revocation_overlay.clone(),
                revoked_ct_labels: orchestrator.revoked_ct_labels.iter().copied().collect(),
                device_pubkey: keystore.device_signer().public_key(),
                client_ca_cert_der: keystore.client_ca().ca_cert_der().to_vec(),
            };
            AgentResponse::Ok {
                detail: "snapshot".to_owned(),
                active_rev_id: orchestrator.active_rev_id,
                pending_commit_id: snap.pending_commit_id.clone(),
                revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                commit_outcome: None,
                trace: None,
                snapshot: Some(Box::new(snap)),
                backup_b64: None,
                backup_generation: None,
                verified_cert: None,
                boot_audit_key: None,
                drafts: None,
                draft: None,
                diff_report: None,
                proposal: None,
                proposals: None,
            }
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
        } => match orchestrator.stage_commit_confirm(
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
        },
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
        } => {
            if let Some(sub) = subject
                && let Err(e) = orchestrator.emergency_revoke_subject(
                    &sub,
                    keystore.device_signer(),
                    hsm.as_mut(),
                )
            {
                return AgentResponse::Error {
                    message: e.to_string(),
                };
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
        AgentRequest::SimulatePacket { packet } => {
            let Some(ir) = &orchestrator.active_ir else {
                return AgentResponse::Error {
                    message: "нет активной скомпилированной политики".to_owned(),
                };
            };
            let env = RuntimeEvaluationEnv {
                revocation_overlay: orchestrator.revocation_overlay.clone(),
                revoked_ct_labels: orchestrator.revoked_ct_labels.clone(),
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
                Ok(cipher) => AgentResponse::Ok {
                    detail: if sanitized {
                        "DR backup (sanitized) sealed with Ed25519+ML-DSA-65 and age1pq1".to_owned()
                    } else {
                        "DR backup sealed with Ed25519+ML-DSA-65 and age1pq1".to_owned()
                    },
                    active_rev_id: orchestrator.active_rev_id,
                    pending_commit_id: orchestrator
                        .pending
                        .as_ref()
                        .map(|p| p.barrier.pending_commit_id.clone()),
                    revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                    commit_outcome: None,
                    trace: None,
                    snapshot: None,
                    backup_b64: Some(B64.encode(cipher)),
                    backup_generation: Some(backup_gen),
                    verified_cert: None,
                    boot_audit_key: None,
                    drafts: None,
                    draft: None,
                    diff_report: None,
                    proposal: None,
                    proposals: None,
                },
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
            AgentResponse::Ok {
                detail: "client certificate verified".to_owned(),
                active_rev_id: orchestrator.active_rev_id,
                pending_commit_id: orchestrator
                    .pending
                    .as_ref()
                    .map(|p| p.barrier.pending_commit_id.clone()),
                revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                commit_outcome: None,
                trace: None,
                snapshot: None,
                backup_b64: None,
                backup_generation: None,
                verified_cert: Some(Box::new(VerifiedClientCertDto {
                    common_name: verified.common_name,
                    serial_hex: verified.serial_hex,
                    x5t_s256: verified.x5t_s256,
                    not_before_unix: verified.not_before_unix,
                    not_after_unix: verified.not_after_unix,
                })),
                boot_audit_key: None,
                drafts: None,
                draft: None,
                diff_report: None,
                proposal: None,
                proposals: None,
            }
        }
        AgentRequest::DeriveBootAuditKey => {
            let derived = if let Some((epoch, key)) = cached_boot_audit_key.as_ref() {
                Ok((*epoch, key.clone()))
            } else {
                match keystore.derive_boot_audit_key(hsm.as_mut()) {
                    Ok((epoch, key)) => {
                        *cached_boot_audit_key = Some((epoch, key.clone()));
                        Ok((epoch, key))
                    }
                    Err(e) => Err(e),
                }
            };
            match derived {
                Ok((boot_epoch, key)) => AgentResponse::Ok {
                    detail: "derived boot audit key".to_owned(),
                    active_rev_id: orchestrator.active_rev_id,
                    pending_commit_id: orchestrator
                        .pending
                        .as_ref()
                        .map(|p| p.barrier.pending_commit_id.clone()),
                    revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                    commit_outcome: None,
                    trace: None,
                    snapshot: None,
                    backup_b64: None,
                    backup_generation: None,
                    verified_cert: None,
                    boot_audit_key: Some(Box::new(BootAuditKeyDto {
                        boot_epoch,
                        initial_key_b64: B64.encode(&key[..]),
                    })),
                    drafts: None,
                    draft: None,
                    diff_report: None,
                    proposal: None,
                    proposals: None,
                },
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
        AgentRequest::CryptoShred { luks2_header_path } => {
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
            if let Err(e) = executor.crypto_shred_luks2(luks2_header_path.as_deref()) {
                return AgentResponse::Error {
                    message: format!("LUKS2 header wipe failed: {e}"),
                };
            }
            let _ = executor.enforce_boot_lockdown();
            ok_status(
                orchestrator,
                "hardware TPM crypto-shred and LUKS2 header wipe completed; boot lockdown active",
                None,
                None,
            )
        }
        AgentRequest::ListDrafts => AgentResponse::Ok {
            detail: "drafts listed".to_owned(),
            active_rev_id: orchestrator.active_rev_id,
            pending_commit_id: orchestrator
                .pending
                .as_ref()
                .map(|p| p.barrier.pending_commit_id.clone()),
            revocation_epoch: orchestrator.revocation_overlay.security_epoch,
            commit_outcome: None,
            trace: None,
            snapshot: None,
            backup_b64: None,
            backup_generation: None,
            verified_cert: None,
            boot_audit_key: None,
            drafts: Some(orchestrator.drafts.list_drafts()),
            draft: None,
            diff_report: None,
            proposal: None,
            proposals: Some(orchestrator.drafts.list_proposals()),
        },
        AgentRequest::GetDraft { draft_id } => match orchestrator.drafts.get_draft(&draft_id) {
            Some(d) => AgentResponse::Ok {
                detail: "draft found".to_owned(),
                active_rev_id: orchestrator.active_rev_id,
                pending_commit_id: orchestrator
                    .pending
                    .as_ref()
                    .map(|p| p.barrier.pending_commit_id.clone()),
                revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                commit_outcome: None,
                trace: None,
                snapshot: None,
                backup_b64: None,
                backup_generation: None,
                verified_cert: None,
                boot_audit_key: None,
                drafts: None,
                draft: Some(Box::new(d.clone())),
                diff_report: None,
                proposal: None,
                proposals: None,
            },
            None => AgentResponse::Error {
                message: format!("черновик '{draft_id}' не найден"),
            },
        },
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
                Ok(summary) => AgentResponse::Ok {
                    detail: format!("draft '{}' saved", summary.draft_id),
                    active_rev_id: orchestrator.active_rev_id,
                    pending_commit_id: orchestrator
                        .pending
                        .as_ref()
                        .map(|p| p.barrier.pending_commit_id.clone()),
                    revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                    commit_outcome: None,
                    trace: None,
                    snapshot: None,
                    backup_b64: None,
                    backup_generation: None,
                    verified_cert: None,
                    boot_audit_key: None,
                    drafts: Some(vec![summary]),
                    draft: None,
                    diff_report: None,
                    proposal: None,
                    proposals: None,
                },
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
                Ok(report) => AgentResponse::Ok {
                    detail: "semantic diff and canary complete".to_owned(),
                    active_rev_id: orchestrator.active_rev_id,
                    pending_commit_id: orchestrator
                        .pending
                        .as_ref()
                        .map(|p| p.barrier.pending_commit_id.clone()),
                    revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                    commit_outcome: None,
                    trace: None,
                    snapshot: None,
                    backup_b64: None,
                    backup_generation: None,
                    verified_cert: None,
                    boot_audit_key: None,
                    drafts: None,
                    draft: None,
                    diff_report: Some(Box::new(report)),
                    proposal: None,
                    proposals: None,
                },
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
                Ok(prop) => AgentResponse::Ok {
                    detail: format!("four-eyes proposal '{}' created", prop.proposal_id),
                    active_rev_id: orchestrator.active_rev_id,
                    pending_commit_id: orchestrator
                        .pending
                        .as_ref()
                        .map(|p| p.barrier.pending_commit_id.clone()),
                    revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                    commit_outcome: None,
                    trace: None,
                    snapshot: None,
                    backup_b64: None,
                    backup_generation: None,
                    verified_cert: None,
                    boot_audit_key: None,
                    drafts: None,
                    draft: None,
                    diff_report: None,
                    proposal: Some(Box::new(prop)),
                    proposals: None,
                },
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
                    Ok(outcome) => AgentResponse::Ok {
                        detail: format!(
                            "four-eyes proposal '{}' approved and staged for commit-confirm",
                            prop.proposal_id
                        ),
                        active_rev_id: orchestrator.active_rev_id,
                        pending_commit_id: Some(outcome.pending_commit_id.clone()),
                        revocation_epoch: orchestrator.revocation_overlay.security_epoch,
                        commit_outcome: Some(Box::new(outcome)),
                        trace: None,
                        snapshot: None,
                        backup_b64: None,
                        backup_generation: None,
                        verified_cert: None,
                        boot_audit_key: None,
                        drafts: None,
                        draft: None,
                        diff_report: None,
                        proposal: Some(Box::new(prop)),
                        proposals: None,
                    },
                    Err(e) => AgentResponse::Error {
                        message: e.to_string(),
                    },
                },
                Err(e) => AgentResponse::Error {
                    message: e.to_string(),
                },
            }
        }
    }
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

fn authorize_ssh_command(
    orchestrator: &PolicyOrchestrator,
    peer_ip: IpAddr,
    username: &str,
    subcommand: &str,
    is_emergency_revoke: bool,
) -> Result<String, String> {
    let cfg = orchestrator
        .active_config
        .as_ref()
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
    if orchestrator.revocation_overlay.is_subject_revoked(username) {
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
        revocation_epoch: orch.revocation_overlay.security_epoch,
        commit_outcome: commit_outcome.map(Box::new),
        trace: trace.map(Box::new),
        snapshot: None,
        backup_b64: None,
        backup_generation: None,
        verified_cert: None,
        boot_audit_key: None,
        drafts: None,
        draft: None,
        diff_report: None,
        proposal: None,
        proposals: None,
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

/// Клиентский вызов `firewall-agent` по UDS (синхронный, подходит для `firewall-cli`).
pub fn send_agent_rpc_blocking(
    sock_path: &Path,
    req: &AgentRequest,
) -> Result<AgentResponse, AgentError> {
    let mut stream = StdUnixStream::connect(sock_path)?;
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
