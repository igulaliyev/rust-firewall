//! `Barrier-First Commit-Confirm Saga`, `Dual-Bind`, `UdsBrokerExecutor`, раздельные
//! `staged_revoked_labels` / `candidate_only_labels` и сохранение `RevocationOverlayV1` при откате.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader as StdBufReader, Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use firewall_config::{
    FirewallConfig, PendingCommitBarrier, RevisionHeader, RevisionStore, RevocationOverlayV1,
    SystemSlot, save_overlay_atomic,
};
use firewall_crypto::{
    HardwareSecurityModule, HybridKeyPair, HybridPublicKey, NV_INDEX_REVISION_EPOCH,
    NV_INDEX_REVOCATION_EPOCH,
};
use firewall_netlink::{
    CtNetlinkClient, NftCompileEnv, NftNetlinkClient, RtNetlinkClient,
    build_bootstrap_lockdown_table, compile_arp_table, compile_policy_to_nft,
};
use firewall_privileged::{
    IPC_IO_TIMEOUT_SECS, MAX_IPC_FRAME_BYTES, PrivilegedRequest, PrivilegedResponse,
    apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
};
use policy_core::{CanaryFlow, RuntimeEvaluationEnv, run_canary_suite};
use policy_ir::{CompileContext, CtRuleLabel, PolicyIr, compile_policy, compute_revocation_plan};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

use crate::error::AgentError;
use crate::multi_draft::MultiDraftStore;
use crate::sshd_gen::sync_sshd_runtime_files;
use crate::time_floor::{
    TIME_FLOOR_FILENAME, current_unix_sec, evaluate_time_floor, load_persisted_time_floor,
    save_persisted_time_floor,
};

/// Абстракция применения скомпилированной политики в data plane (UDS-брокер, прямой Netlink или mock).
pub trait DataplaneExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError>;
    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError>;
    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError>;
    fn crypto_shred_luks2(&mut self, _luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        Ok(())
    }
    /// P2 Section 9 (Фаза 1): подготавливает неактивное поколение XDP LPM ДО переключения `nftables`.
    fn stage_xdp_generation(
        &mut self,
        _deny_cidrs: &[ipnet::IpNet],
    ) -> Result<Option<u32>, AgentError> {
        Ok(None)
    }
    /// P2 Section 9 (Фаза 3): атомарно переключает `gen_map[0]` ПОСЛЕ успешного `nftables` коммита.
    fn flip_xdp_generation(&mut self, _target_gen: u32) -> Result<(), AgentError> {
        Ok(())
    }
}

/// Боевой непривилегированный исполнитель через Unix Domain Socket брокера `firewall-privileged` (`SO_PEERCRED`).
pub struct UdsBrokerExecutor {
    pub socket_path: PathBuf,
    pub table_name: String,
    pub reconcile_routes: bool,
    pub apply_sysctls: bool,
}

impl UdsBrokerExecutor {
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
        }
    }

    fn send_blocking(&self, req: &PrivilegedRequest) -> Result<PrivilegedResponse, AgentError> {
        send_broker_rpc_blocking(&self.socket_path, req)
    }
}

impl DataplaneExecutor for UdsBrokerExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
        let req = PrivilegedRequest::ApplyDataplane {
            ir: Box::new(ir.clone()),
            env: Box::new(env.clone()),
            table_name: self.table_name.clone(),
            reconcile_routes: self.reconcile_routes,
            apply_sysctls: self.apply_sysctls,
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => {}
            PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
        }
        // Если в PolicyIr сконфигурированы QoS, Port Mirroring или Multi-WAN RPDB, применяем TC/RPDB через брокер
        if !ir.qos.interfaces.is_empty()
            || !ir.mirroring.sessions.is_empty()
            || !ir.routing.gateway_groups.is_empty()
        {
            let mut iface_indices = std::collections::BTreeMap::new();
            for ifname in ir.network.by_name.keys() {
                if let Ok(raw) = std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
                    && let Ok(idx) = raw.trim().parse::<i32>()
                {
                    iface_indices.insert(ifname.clone(), idx);
                }
            }
            let tc_req = PrivilegedRequest::ApplyTcAndRpdb {
                ir: Box::new(ir.clone()),
                iface_indices,
            };
            match self.send_blocking(&tc_req)? {
                PrivilegedResponse::Ok { .. } => {}
                PrivilegedResponse::Error { message } => return Err(AgentError::Broker(message)),
            }
        }
        Ok(())
    }

    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        let req = PrivilegedRequest::RevokeImmediate {
            table_name: self.table_name.clone(),
            labels: labels.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { ct_deleted, .. } => Ok(ct_deleted),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
        let req = PrivilegedRequest::SetBootLockdown {
            table_name: self.table_name.clone(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn crypto_shred_luks2(&mut self, luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        let req = PrivilegedRequest::CryptoShred {
            luks2_header_path: luks2_header_path.map(ToOwned::to_owned),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn stage_xdp_generation(
        &mut self,
        deny_cidrs: &[ipnet::IpNet],
    ) -> Result<Option<u32>, AgentError> {
        let req = PrivilegedRequest::StageXdpGeneration {
            deny_cidrs: deny_cidrs.to_vec(),
        };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { detail, .. } => {
                let gen_id = detail
                    .strip_prefix("xdp_staged_gen=")
                    .and_then(|s| s.parse::<u32>().ok());
                Ok(gen_id)
            }
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }

    fn flip_xdp_generation(&mut self, target_gen: u32) -> Result<(), AgentError> {
        let req = PrivilegedRequest::FlipXdpGeneration { target_gen };
        match self.send_blocking(&req)? {
            PrivilegedResponse::Ok { .. } => Ok(()),
            PrivilegedResponse::Error { message } => Err(AgentError::Broker(message)),
        }
    }
}

/// Прямой исполнитель поверх чисто Rust `firewall-netlink` + Linux 6.12 sysctl (для `netns` и unit-стендов).
pub struct DirectNetlinkExecutor {
    pub table_name: String,
    pub reconcile_routes: bool,
    pub apply_sysctls: bool,
    pub proc_sys_root: PathBuf,
}

impl Default for DirectNetlinkExecutor {
    fn default() -> Self {
        Self {
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
            proc_sys_root: PathBuf::from("/proc/sys"),
        }
    }
}

impl DataplaneExecutor for DirectNetlinkExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
        let compiled_inet = compile_policy_to_nft(ir, env, &self.table_name)?;
        let compiled_arp = compile_arp_table(ir, &self.table_name);
        let mut nft = NftNetlinkClient::open()?;
        nft.shadow_dry_run(&compiled_inet)?;
        nft.shadow_dry_run(&compiled_arp)?;
        nft.apply_atomic(&compiled_inet)?;
        nft.apply_atomic(&compiled_arp)?;
        if self.reconcile_routes {
            let mut rt = RtNetlinkClient::open()?;
            rt.reconcile(&ir.network)?;
        }
        if self.apply_sysctls {
            let plan = plan_policy_sysctls(ir, read_total_ram_mb());
            let _ = apply_sysctl_plan(&self.proc_sys_root, &plan, false);
        }
        Ok(())
    }

    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
        let mut nft = NftNetlinkClient::open()?;
        for l in labels {
            nft.add_revoked_ct_label(&self.table_name, *l)?;
        }
        let mut ct = CtNetlinkClient::open()?;
        Ok(ct.delete_by_ct_labels(labels)?)
    }

    fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
        let _ = apply_sysctl_plan(&self.proc_sys_root, &plan_boot_lockdown(), false);
        let mut nft = NftNetlinkClient::open()?;
        nft.apply_atomic(&build_bootstrap_lockdown_table(&self.table_name))?;
        Ok(())
    }

    fn crypto_shred_luks2(&mut self, luks2_header_path: Option<&str>) -> Result<(), AgentError> {
        if let Some(p) = luks2_header_path {
            firewall_crypto::wipe_luks2_header_area(Path::new(p))?;
        }
        Ok(())
    }
}

/// Синхронная отправка ограниченного RPC-запроса в `firewall-privileged` (без вложенного Tokio runtime).
pub fn send_broker_rpc_blocking(
    sock_path: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, AgentError> {
    let mut stream = StdUnixStream::connect(sock_path)?;
    let timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut json_line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize RPC: {e}")))?;
    json_line.push('\n');
    stream.write_all(json_line.as_bytes())?;
    stream.flush()?;

    let mut reader = StdBufReader::new(stream);
    let mut raw = Vec::new();
    (&mut reader)
        .take((MAX_IPC_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut raw)?;
    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен допустимый размер ответа брокера".to_owned(),
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| AgentError::Broker(format!("parse RPC response: {e}")))
}

/// Асинхронная отправка ограниченного RPC-запроса через UDS в `firewall-privileged` (SO_PEERCRED).
pub async fn send_broker_rpc(
    sock_path: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, AgentError> {
    let io_timeout = Duration::from_secs(IPC_IO_TIMEOUT_SECS);
    let stream = tokio::time::timeout(io_timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| {
            AgentError::Broker("timeout подключения к firewall-privileged".to_owned())
        })??;
    let (rd, mut wr) = stream.into_split();
    let mut json_line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize RPC: {e}")))?;
    json_line.push('\n');

    tokio::time::timeout(io_timeout, async {
        wr.write_all(json_line.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| AgentError::Broker("timeout записи RPC в firewall-privileged".to_owned()))??;

    let mut reader = BufReader::new(rd);
    let mut raw = Vec::new();
    tokio::time::timeout(
        io_timeout,
        (&mut reader)
            .take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw),
    )
    .await
    .map_err(|_| AgentError::Broker("timeout чтения ответа firewall-privileged".to_owned()))??;

    if raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(AgentError::Broker(
            "превышен допустимый размер ответа брокера".to_owned(),
        ));
    }
    serde_json::from_slice(&raw).map_err(|e| AgentError::Broker(format!("parse RPC response: {e}")))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingCommitState {
    pub barrier: PendingCommitBarrier,
    pub candidate_config: FirewallConfig,
    pub candidate_ir: PolicyIr,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
    /// Метки, отозванные только в рамках ожидающего кандидата (не загрязняют `active` при откате!).
    pub staged_revoked_labels: BTreeSet<CtRuleLabel>,
    /// Метки новых/изменённых правил кандидата, которые ОБЯЗАТЕЛЬНО отзываются при откате.
    pub candidate_only_labels: Vec<CtRuleLabel>,
    /// Монотонный дедлайн автоотката (неуязвим для скачков системных часов).
    #[serde(skip)]
    pub deadline_monotonic: Option<Instant>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub candidate_rev_id: u64,
    pub pending_commit_id: String,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
    pub revoked_labels: Vec<CtRuleLabel>,
    pub ct_deleted: usize,
}

/// Оркестратор жизненного цикла конфигурации: `Barrier-First Saga`, `Dual-Bind` и межслотовый отзыв.
pub struct PolicyOrchestrator {
    pub store: RevisionStore,
    pub slot: SystemSlot,
    pub active_rev_id: Option<u64>,
    pub active_config: Option<FirewallConfig>,
    pub active_ir: Option<PolicyIr>,
    pub pending: Option<PendingCommitState>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels: BTreeSet<CtRuleLabel>,
    pub drafts: MultiDraftStore,
    pub last_verified_utc_sec: u64,
    pub sshd_runtime_dir: Option<PathBuf>,
    time_floor_file: PathBuf,
}

impl PolicyOrchestrator {
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>, slot: SystemSlot) -> Self {
        let base: PathBuf = base_dir.into();
        let floor_path = base.join(TIME_FLOOR_FILENAME);
        let persisted_floor =
            load_persisted_time_floor(&floor_path).unwrap_or_else(|_| current_unix_sec());
        Self {
            store: RevisionStore::new(base, slot),
            slot,
            active_rev_id: None,
            active_config: None,
            active_ir: None,
            pending: None,
            revocation_overlay: RevocationOverlayV1::default(),
            revoked_ct_labels: BTreeSet::new(),
            drafts: MultiDraftStore::default(),
            last_verified_utc_sec: persisted_floor,
            sshd_runtime_dir: None,
            time_floor_file: floor_path,
        }
    }

    #[must_use]
    pub fn with_sshd_runtime_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.sshd_runtime_dir = Some(dir.into());
        self
    }

    fn time_floor_path(&self) -> PathBuf {
        self.time_floor_file.clone()
    }

    fn sync_sshd_if_configured(
        &self,
        cfg: &FirewallConfig,
        dual_ssh_port: Option<u16>,
    ) -> Result<(), AgentError> {
        if let Some(dir) = &self.sshd_runtime_dir {
            sync_sshd_runtime_files(
                dir,
                &cfg.cluster_shared.management_auth,
                &self.revocation_overlay,
                dual_ssh_port,
            )?;
            if let Some(runtime_root) = dir.parent() {
                sync_p1_runtime_snapshots(runtime_root, cfg);
            }
        }
        Ok(())
    }

    /// Краш-безопасный порядок: СНАЧАЛА атомарно сохраняем `overlay_v1.json` с `cur + 1` на диск,
    /// и ТОЛЬКО ПОСЛЕ `fsync` инкрементируем монотонный TPM NV-счётчик `NV_INDEX_REVOCATION_EPOCH`.
    fn persist_overlay_and_increment_epoch(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        now_unix: u64,
    ) -> Result<u64, AgentError> {
        let cur_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        let planned_epoch = cur_epoch.saturating_add(1);
        self.revocation_overlay.security_epoch = planned_epoch;
        self.store.ensure_dirs()?;
        save_overlay_atomic(
            &self.store.revocations_dir(),
            signer,
            &self.revocation_overlay,
            &format!("unix:{now_unix}"),
        )?;
        let actual_epoch = hsm.increment_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        if actual_epoch != planned_epoch {
            self.revocation_overlay.security_epoch = actual_epoch;
            save_overlay_atomic(
                &self.store.revocations_dir(),
                signer,
                &self.revocation_overlay,
                &format!("unix:{now_unix}"),
            )?;
        }
        Ok(actual_epoch)
    }

    /// Холодное восстановление при загрузке (`recover_on_boot_validated` с раздельными TPM NV-эпохами,
    /// загрузкой `time_floor.json` и наложением `RevocationOverlayV1`, включая `revoked_ct_labels`).
    pub fn bootstrap_from_disk(
        &mut self,
        pubkey: &HybridPublicKey,
        min_revision_epoch: u64,
        min_revocation_epoch: u64,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let floor_path = self.time_floor_path();
        self.last_verified_utc_sec = load_persisted_time_floor(&floor_path)?;
        let now = current_unix_sec();
        let time_eval = evaluate_time_floor(now, self.last_verified_utc_sec);
        if time_eval.allow_scheduled_windows {
            self.last_verified_utc_sec = save_persisted_time_floor(&floor_path, now)?;
        }

        let outcome = self.store.recover_on_boot_validated(
            pubkey,
            min_revision_epoch,
            min_revocation_epoch,
            |cfg| compile_policy(cfg, &CompileContext::default()).is_ok(),
        )?;

        self.revocation_overlay = outcome.revocation_overlay.clone();
        self.revoked_ct_labels.clear();
        for &(uid, rgen) in &self.revocation_overlay.revoked_ct_labels {
            self.revoked_ct_labels.insert(CtRuleLabel::new(uid, rgen));
        }

        let boot_ctx = CompileContext {
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            ..Default::default()
        };
        let mut ir = compile_policy(&outcome.config, &boot_ctx).map_err(AgentError::Validation)?;
        if !time_eval.allow_scheduled_windows {
            for r in &mut ir.rules {
                r.schedule_active = false;
            }
        }

        let env = NftCompileEnv {
            revocation_overlay: self.revocation_overlay.clone(),
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            now_unix: Some(now),
            ..Default::default()
        };
        exec.apply_policy(&ir, &env)?;
        self.sync_sshd_if_configured(&outcome.config, None)?;
        self.active_rev_id = Some(outcome.loaded_rev_id);
        self.active_config = Some(outcome.config);
        self.active_ir = Some(ir);
        self.pending = None;
        Ok(outcome.rolled_back_from_pending_commit)
    }

    /// Стадия 1 Саги (`commit-confirm`): оптимистичная проверка `expected_base_rev_id`,
    /// запись подписанного кандидата и подписанного барьера `pending_commit.json` ДО Netlink,
    /// Canary, Dual-Bind и раздельное хранение `staged_revoked_labels`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_commit_confirm(
        &mut self,
        candidate_cfg: &FirewallConfig,
        expected_base_rev_id: Option<u64>,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
        canary_flows: &[CanaryFlow],
        signer: &HybridKeyPair,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<CommitOutcome, AgentError> {
        if self.pending.is_some() {
            return Err(AgentError::SagaState(
                "уже есть активный незавершённый коммит (confirm или rollback обязательны)"
                    .to_owned(),
            ));
        }
        if let Some(expected) = expected_base_rev_id {
            let current = self.active_rev_id.unwrap_or(0);
            if current != expected {
                return Err(AgentError::SagaState(format!(
                    "конфликт базовой ревизии (optimistic concurrency): ожидалась {expected}, активна {current}"
                )));
            }
        }

        let prev_gens = self.active_ir.as_ref().map_or_else(Default::default, |ir| {
            ir.rules
                .iter()
                .map(|r| {
                    (
                        r.id.clone(),
                        (r.semantics_digest.clone(), r.ct_label.rule_gen),
                    )
                })
                .collect()
        });
        let ctx = CompileContext {
            active_admin_source_ip: admin_source_ip,
            previous_rule_gens: prev_gens,
            revoked_ct_labels: self.revoked_ct_labels.clone(),
        };
        let mut candidate_ir =
            compile_policy(candidate_cfg, &ctx).map_err(AgentError::Validation)?;

        // Проверяем Secure Time Floor: если часы отстали, закрываем расписания `schedule_ref`
        let now = current_unix_sec();
        let time_eval = evaluate_time_floor(now, self.last_verified_utc_sec);
        if !time_eval.allow_scheduled_windows {
            for r in &mut candidate_ir.rules {
                r.schedule_active = false;
            }
        } else {
            let _ = save_persisted_time_floor(&self.time_floor_path(), now);
            self.last_verified_utc_sec = self.last_verified_utc_sec.max(now);
        }

        // Вычисляем план отзыва устаревших правил по `CtRuleLabel` (храним отдельно до confirm!)
        let prev_snaps: Vec<_> = self
            .active_ir
            .as_ref()
            .map(|ir| ir.rules.iter().map(|r| r.to_gen_snapshot()).collect())
            .unwrap_or_default();
        let next_snaps: Vec<_> = candidate_ir
            .rules
            .iter()
            .map(|r| r.to_gen_snapshot())
            .collect();
        let rev_plan = compute_revocation_plan(&prev_snaps, &next_snaps);
        let staged_revoked_labels: BTreeSet<CtRuleLabel> =
            rev_plan.revoked_labels.iter().copied().collect();

        // Метки новых/изменённых правил кандидата, которые НЕ существовали в active_ir
        let active_labels: BTreeSet<CtRuleLabel> = self
            .active_ir
            .as_ref()
            .map(|ir| ir.rules.iter().map(|r| r.ct_label).collect())
            .unwrap_or_default();
        let candidate_only_labels: Vec<CtRuleLabel> = candidate_ir
            .rules
            .iter()
            .map(|r| r.ct_label)
            .filter(|lbl| !active_labels.contains(lbl))
            .collect();

        let mut effective_revoked = self.revoked_ct_labels.clone();
        effective_revoked.extend(staged_revoked_labels.iter().copied());

        // Проверяем Canary-потоки до любого касания Netlink
        if !canary_flows.is_empty() {
            let eval_env = RuntimeEvaluationEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: effective_revoked.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            let canary_res = run_canary_suite(&candidate_ir, &eval_env, canary_flows);
            let failures: Vec<String> = canary_res
                .into_iter()
                .filter(|c| !c.passed)
                .map(|c| {
                    format!(
                        "{} (ожидалось {:?}, получено {:?})",
                        c.name, c.expected_verdict, c.actual_verdict
                    )
                })
                .collect();
            if !failures.is_empty() {
                return Err(AgentError::CanaryFailed(failures));
            }
        }

        // Dual-Bind на время commit-confirm окна
        let mut dual_web = Vec::new();
        let mut dual_ssh = Vec::new();
        if candidate_cfg
            .cluster_shared
            .management_auth
            .dual_port_during_commit_confirm
            && let Some(prev_cfg) = &self.active_config
        {
            dual_web.push(prev_cfg.cluster_shared.management_auth.web_portal.port);
            dual_ssh.push(prev_cfg.cluster_shared.management_auth.ssh.port);
        }

        // 1. СНАЧАЛА сохраняем на диск подписанную ревизию-кандидат и подписанный барьер `pending_commit.json`
        let next_rev_id = self.active_rev_id.map_or(1, |id| id + 1);
        let prev_rev_id = self.active_rev_id.unwrap_or(0);
        let ttl = confirm_ttl_secs.clamp(5, 3600);

        let staged_header = RevisionHeader {
            rev_id: next_rev_id,
            security_epoch: 0, // Обновляется реальным TPM NV при confirm
            schema_version: candidate_cfg.version,
            slot: self.slot,
            author: "staged".to_owned(),
            reason: "commit-confirm-candidate".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        self.store
            .stage_candidate_revision(signer, &staged_header, candidate_cfg)?;

        let barrier = PendingCommitBarrier {
            pending_commit_id: format!("pending-{next_rev_id}"),
            candidate_rev_id: next_rev_id,
            previous_confirmed_rev_id: prev_rev_id,
            expires_at_unix_sec: now.saturating_add(ttl),
            security_epoch: self.revocation_overlay.security_epoch,
        };
        self.store.write_pending_barrier(signer, &barrier)?;

        let compile_env = NftCompileEnv {
            revocation_overlay: self.revocation_overlay.clone(),
            revoked_ct_labels: effective_revoked,
            dual_bind_web_ports: dual_web.clone(),
            dual_bind_ssh_ports: dual_ssh.clone(),
            now_unix: Some(now),
            ..Default::default()
        };

        // 2. Двухфазное переключение XDP + nftables (Section 9) под барьером защитного пересечения:
        //    Фаза 1: stage неактивного поколения XDP LPM -> Фаза 2: atomic nftables -> Фаза 3: atomic flip XDP!
        let xdp_deny: Vec<ipnet::IpNet> = self
            .revocation_overlay
            .revoked_cidrs
            .iter()
            .map(|e| e.cidr)
            .collect();
        let staged_xdp_gen = if candidate_ir.ebpf.xdp_enabled {
            match exec.stage_xdp_generation(&xdp_deny) {
                Ok(g) => g,
                Err(err) => {
                    let _ = self.store.clear_pending_barrier();
                    return Err(err);
                }
            }
        } else {
            None
        };

        if let Err(err) = exec.apply_policy(&candidate_ir, &compile_env) {
            let _ = self.store.clear_pending_barrier();
            return Err(err);
        }
        if let Some(target_gen) = staged_xdp_gen {
            exec.flip_xdp_generation(target_gen)?;
        }
        let ct_deleted = if rev_plan.revoked_labels.is_empty() {
            0
        } else {
            exec.revoke_immediate(&rev_plan.revoked_labels)?
        };
        self.sync_sshd_if_configured(candidate_cfg, dual_ssh.first().copied())?;

        self.pending = Some(PendingCommitState {
            barrier: barrier.clone(),
            candidate_config: candidate_cfg.clone(),
            candidate_ir,
            dual_bind_web_ports: dual_web.clone(),
            dual_bind_ssh_ports: dual_ssh.clone(),
            staged_revoked_labels,
            candidate_only_labels,
            deadline_monotonic: Some(Instant::now() + Duration::from_secs(ttl)),
        });

        Ok(CommitOutcome {
            candidate_rev_id: next_rev_id,
            pending_commit_id: barrier.pending_commit_id,
            dual_bind_web_ports: dual_web,
            dual_bind_ssh_ports: dual_ssh,
            revoked_labels: rev_plan.revoked_labels,
            ct_deleted,
        })
    }

    /// Стадия 2 Саги: явное подтверждение (`confirm`), фиксация в кольце слота,
    /// персистентный отзыв `staged_revoked_labels` в `RevocationOverlayV1` (до инкремента TPM NV).
    /// В штатном `confirm_pending` читаем текущую `NV_INDEX_REVISION_EPOCH` без инкремента,
    /// чтобы LKG-1..4 и Golden оставались восстанавливаемыми по `BCK-03`.
    pub fn confirm_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
        mark_as_golden: bool,
    ) -> Result<u64, AgentError> {
        let pending = self.pending.take().ok_or_else(|| {
            AgentError::SagaState("нет активного незавершённого коммита (pending)".to_owned())
        })?;
        let now = current_unix_sec();
        let mono_expired = pending
            .deadline_monotonic
            .is_some_and(|d| Instant::now() >= d);
        let wall_expired = now >= pending.barrier.expires_at_unix_sec;
        if mono_expired || wall_expired {
            self.pending = Some(pending);
            self.rollback_pending(signer, hsm, exec)?;
            return Err(AgentError::SagaState(
                "срок подтверждения commit-confirm истёк; выполнен автоматический откат".to_owned(),
            ));
        }

        let rev_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;

        // Сливаем staged_revoked_labels в подтверждённое множество и краш-безопасно сохраняем в RevocationOverlayV1
        if !pending.staged_revoked_labels.is_empty() {
            let mut changed = false;
            for lbl in &pending.staged_revoked_labels {
                self.revoked_ct_labels.insert(*lbl);
                let pair = (lbl.rule_uid, lbl.rule_gen);
                if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                    self.revocation_overlay.revoked_ct_labels.push(pair);
                    changed = true;
                }
            }
            if changed {
                self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
            }
        }

        let header = RevisionHeader {
            rev_id: pending.barrier.candidate_rev_id,
            security_epoch: rev_epoch,
            schema_version: pending.candidate_config.version,
            slot: self.slot,
            author: "admin".to_owned(),
            reason: "commit-confirm".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        self.store
            .commit_revision(signer, &header, &pending.candidate_config, mark_as_golden)?;
        self.store.clear_pending_barrier()?;

        // Снимаем временные dual-bind порты на боевом датаплейне и в sshd_config
        if !pending.dual_bind_web_ports.is_empty() || !pending.dual_bind_ssh_ports.is_empty() {
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            exec.apply_policy(&pending.candidate_ir, &env)?;
        }
        self.sync_sshd_if_configured(&pending.candidate_config, None)?;

        self.active_rev_id = Some(header.rev_id);
        self.active_config = Some(pending.candidate_config);
        self.active_ir = Some(pending.candidate_ir);
        let _ = self.drafts.on_active_revision_advanced(header.rev_id);
        let _ = save_persisted_time_floor(&self.time_floor_path(), now);
        Ok(header.rev_id)
    }

    /// Явный security-инцидентный сдвиг анти-откатной эпохи `NV_INDEX_REVISION_EPOCH`:
    /// переподписывает активную ревизию как новый `Golden` на эпохе `cur + 1`, инвалидируя старые ревизии.
    pub fn ratchet_revision_security_epoch(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<u64, AgentError> {
        let (Some(active_id), Some(active_cfg)) = (self.active_rev_id, self.active_config.clone())
        else {
            return Err(AgentError::SagaState(
                "нет активной подтверждённой ревизии для сдвига security_epoch".to_owned(),
            ));
        };
        let now = current_unix_sec();
        let cur_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        let next_epoch = cur_epoch.saturating_add(1);
        let next_rev_id = active_id.saturating_add(1);
        let header = RevisionHeader {
            rev_id: next_rev_id,
            security_epoch: next_epoch,
            schema_version: active_cfg.version,
            slot: self.slot,
            author: "security-ratchet".to_owned(),
            reason: "security-epoch-ratchet".to_owned(),
            created_at_utc: format!("unix:{now}"),
        };
        // Сначала записываем ревизию на диск, затем поднимаем монотонный TPM NV счётчик!
        self.store
            .commit_revision(signer, &header, &active_cfg, true)?;
        let actual_epoch = hsm.increment_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        if actual_epoch != next_epoch {
            let mut fixed = header;
            fixed.security_epoch = actual_epoch;
            self.store
                .commit_revision(signer, &fixed, &active_cfg, true)?;
        }
        self.active_rev_id = Some(next_rev_id);
        Ok(actual_epoch)
    }

    /// Откат активного `pending` (по тайм-ауту или команде `rollback`):
    /// - НЕ отравляет предыдущую ревизию `staged_revoked_labels`;
    /// - немедленно отзывает `candidate_only_labels` (убивая сессии, открытые в окне pending);
    /// - восстанавливает предыдущую политику (или включает `Boot Lockdown` при откате OOBE rev 1) ДО снятия `pending_commit.json`;
    /// - гарантированно сохраняет `RevocationOverlayV1`!
    pub fn rollback_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        // Не очищаем `self.pending` до успешного завершения всех шагов отката:
        // при транзиентном сбое брокера или HSM повторный тик/вызов сможет повторить откат!
        let candidate_only_labels = self
            .pending
            .as_ref()
            .ok_or_else(|| AgentError::SagaState("нет ожидающего коммита для отката".to_owned()))?
            .candidate_only_labels
            .clone();
        let now = current_unix_sec();

        // Отзываем метки, созданные исключительно кандидатом, чтобы сессии из окна pending не пережили rollback!
        if !candidate_only_labels.is_empty() {
            let mut changed = false;
            for lbl in &candidate_only_labels {
                self.revoked_ct_labels.insert(*lbl);
                let pair = (lbl.rule_uid, lbl.rule_gen);
                if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                    self.revocation_overlay.revoked_ct_labels.push(pair);
                    changed = true;
                }
            }
            if changed {
                self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
            }
            exec.revoke_immediate(&candidate_only_labels)?;
        }

        // Сначала восстанавливаем предыдущую политику в data plane (или Boot Lockdown при OOBE без active_ir),
        // и ТОЛЬКО затем очищаем барьер `pending_commit.json` и `self.pending`!
        if let Some(prev_ir) = &self.active_ir {
            let xdp_deny: Vec<ipnet::IpNet> = self
                .revocation_overlay
                .revoked_cidrs
                .iter()
                .map(|e| e.cidr)
                .collect();
            let staged_xdp_gen = if prev_ir.ebpf.xdp_enabled {
                exec.stage_xdp_generation(&xdp_deny)?
            } else {
                None
            };
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            exec.apply_policy(prev_ir, &env)?;
            if let Some(target_gen) = staged_xdp_gen {
                exec.flip_xdp_generation(target_gen)?;
            }
            if let Some(prev_cfg) = &self.active_config {
                self.sync_sshd_if_configured(prev_cfg, None)?;
            }
        } else {
            exec.enforce_boot_lockdown()?;
        }
        self.store.clear_pending_barrier()?;
        self.pending = None;
        Ok(())
    }

    /// Проверяет истечение дедлайна (по монотонному `Instant` и UTC-времени) и при просрочке
    /// автоматически откатывает `pending`-коммит.
    pub fn check_and_expire_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let expired = match &self.pending {
            Some(p) => {
                let mono_expired = p.deadline_monotonic.is_some_and(|d| Instant::now() >= d);
                let wall_expired = current_unix_sec() >= p.barrier.expires_at_unix_sec;
                mono_expired || wall_expired
            }
            None => false,
        };
        if expired {
            self.rollback_pending(signer, hsm, exec)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Экстренный отзыв (IP CIDR / `CtRuleLabel`) с краш-безопасным сохранением `RevocationOverlayV1`
    /// до инкремента `NV_INDEX_REVOCATION_EPOCH` и перекомпиляцией активного либо pending-кандидата.
    pub fn emergency_revoke_cidr_and_label(
        &mut self,
        cidr: Option<firewall_config::RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        let mut overlay_dirty = false;
        if let Some(c) = cidr {
            self.revocation_overlay.revoked_cidrs.push(c);
            overlay_dirty = true;
        }
        if let Some(lbl) = label {
            self.revoked_ct_labels.insert(lbl);
            let pair = (lbl.rule_uid, lbl.rule_gen);
            if !self.revocation_overlay.revoked_ct_labels.contains(&pair) {
                self.revocation_overlay.revoked_ct_labels.push(pair);
                overlay_dirty = true;
            }
        }
        let now = current_unix_sec();
        if overlay_dirty {
            self.persist_overlay_and_increment_epoch(signer, hsm, now)?;
        }
        if let Some(lbl) = label {
            exec.revoke_immediate(&[lbl])?;
        }
        // Если есть активный pending-кандидат, переприменяем именно его (сохраняя dual_bind и staged_revoked_labels)!
        if let Some(pending) = &self.pending {
            let mut effective_revoked = self.revoked_ct_labels.clone();
            effective_revoked.extend(pending.staged_revoked_labels.iter().copied());
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: effective_revoked,
                dual_bind_web_ports: pending.dual_bind_web_ports.clone(),
                dual_bind_ssh_ports: pending.dual_bind_ssh_ports.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            exec.apply_policy(&pending.candidate_ir, &env)?;
        } else if let Some(active_ir) = &self.active_ir {
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                now_unix: Some(now),
                ..Default::default()
            };
            exec.apply_policy(active_ir, &env)?;
        }
        Ok(())
    }

    /// Экстренный отзыв учётной записи администратора (`revoked_subjects`) с сохранением оверлея
    /// и мгновенным пересозданием `/run/firewall/sshd/authorized_keys`.
    pub fn emergency_revoke_subject(
        &mut self,
        subject: &str,
        signer: &HybridKeyPair,
        hsm: &mut dyn HardwareSecurityModule,
    ) -> Result<(), AgentError> {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return Err(AgentError::SagaState(
                "пустой subject для отзыва".to_owned(),
            ));
        }
        if !self
            .revocation_overlay
            .revoked_subjects
            .iter()
            .any(|s| s == trimmed)
        {
            self.revocation_overlay
                .revoked_subjects
                .push(trimmed.to_owned());
            self.persist_overlay_and_increment_epoch(signer, hsm, current_unix_sec())?;
            if let Some(pending) = &self.pending {
                self.sync_sshd_if_configured(
                    &pending.candidate_config,
                    pending.dual_bind_ssh_ports.first().copied(),
                )?;
            } else if let Some(active_cfg) = &self.active_config {
                self.sync_sshd_if_configured(active_cfg, None)?;
            }
        }
        Ok(())
    }
}

fn sync_p1_runtime_snapshots(runtime_root: &Path, cfg: &FirewallConfig) {
    let write_atomic = |name: &str, bytes: &[u8]| {
        let target = runtime_root.join(name);
        let tmp = runtime_root.join(format!(".{name}.tmp"));
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &target);
        }
    };
    if let Ok(raw) = serde_json::to_vec_pretty(&cfg.cluster_shared.ips) {
        write_atomic("l7-guard-config.json", &raw);
    }
    if let Ok(raw) = serde_json::to_vec_pretty(&cfg.cluster_shared.ti_and_dns.dns_proxy) {
        write_atomic("dns-proxy-config.json", &raw);
    }
    let ti_doc = serde_json::json!({
        "local_domain_feed_files": Vec::<String>::new(),
        "never_block_domains": cfg.cluster_shared.ti_and_dns.never_block_domains,
        "refresh_interval_secs": 60u64,
    });
    if let Ok(raw) = serde_json::to_vec_pretty(&ti_doc) {
        write_atomic("ti-config.json", &raw);
    }
    let ha_doc = serde_json::json!({
        "node_id": cfg.node_local.node_id,
        "failover_threshold": 3u8,
    });
    if let Ok(raw) = serde_json::to_vec_pretty(&ha_doc) {
        write_atomic("ha-config.json", &raw);
    }
}
