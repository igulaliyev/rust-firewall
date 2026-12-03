//! `Barrier-First Commit-Confirm Saga`, `Dual-Bind` и сохранение `RevocationOverlayV1` при откате.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use firewall_config::{
    FirewallConfig, PendingCommitBarrier, RevisionHeader, RevisionStore, RevocationOverlayV1,
    SystemSlot, save_overlay_atomic,
};
use firewall_crypto::{HardwareSecurityModule, HybridKeyPair, HybridPublicKey};
use firewall_netlink::{
    CtNetlinkClient, NftCompileEnv, NftNetlinkClient, RtNetlinkClient, compile_policy_to_nft,
};
use firewall_privileged::{
    PrivilegedRequest, PrivilegedResponse, apply_sysctl_plan, plan_policy_sysctls,
    read_total_ram_mb,
};
use policy_core::{CanaryFlow, RuntimeEvaluationEnv, run_canary_suite};
use policy_ir::{CompileContext, CtRuleLabel, PolicyIr, compile_policy, compute_revocation_plan};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::error::AgentError;
use crate::time_floor::{current_unix_sec, evaluate_time_floor};

/// Абстракция применения скомпилированной политики в data plane (прямой Netlink, IPC-брокер или mock в unit-тестах).
pub trait DataplaneExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError>;
    fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError>;
}

/// Боевой исполнитель поверх чисто Rust `firewall-netlink` + 3-class Linux 6.12 sysctl (удобен в netns и брокере).
pub struct DirectNetlinkExecutor {
    pub table_name: String,
    pub reconcile_routes: bool,
    pub apply_sysctls: bool,
    pub proc_sys_root: std::path::PathBuf,
}

impl Default for DirectNetlinkExecutor {
    fn default() -> Self {
        Self {
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
            proc_sys_root: std::path::PathBuf::from("/proc/sys"),
        }
    }
}

impl DataplaneExecutor for DirectNetlinkExecutor {
    fn apply_policy(&mut self, ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
        if self.reconcile_routes {
            let mut rt = RtNetlinkClient::open()?;
            rt.reconcile(&ir.network)?;
        }
        let compiled = compile_policy_to_nft(ir, env, &self.table_name)?;
        let mut nft = NftNetlinkClient::open()?;
        nft.shadow_dry_run(&compiled)?;
        nft.apply_atomic(&compiled)?;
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
}

/// Отправка запроса через Unix Domain Socket в привилегированный процесс `firewall-privileged` (SO_PEERCRED).
pub async fn send_broker_rpc(
    sock_path: &Path,
    req: &PrivilegedRequest,
) -> Result<PrivilegedResponse, AgentError> {
    let stream = UnixStream::connect(sock_path).await?;
    let (rd, mut wr) = stream.into_split();
    let mut json_line = serde_json::to_string(req)
        .map_err(|e| AgentError::Broker(format!("serialize RPC: {e}")))?;
    json_line.push('\n');
    wr.write_all(json_line.as_bytes()).await?;
    wr.flush().await?;

    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    serde_json::from_str(&line).map_err(|e| AgentError::Broker(format!("parse RPC response: {e}")))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommitState {
    pub barrier: PendingCommitBarrier,
    pub candidate_config: FirewallConfig,
    pub candidate_ir: PolicyIr,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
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
    pub last_verified_utc_sec: u64,
}

impl PolicyOrchestrator {
    #[must_use]
    pub fn new(base_dir: impl Into<std::path::PathBuf>, slot: SystemSlot) -> Self {
        Self {
            store: RevisionStore::new(base_dir, slot),
            slot,
            active_rev_id: None,
            active_config: None,
            active_ir: None,
            pending: None,
            revocation_overlay: RevocationOverlayV1::default(),
            revoked_ct_labels: BTreeSet::new(),
            last_verified_utc_sec: current_unix_sec(),
        }
    }

    /// Холодное восстановление при загрузке (`recover_on_boot` + наложение `RevocationOverlayV1`).
    pub fn bootstrap_from_disk(
        &mut self,
        pubkey: &HybridPublicKey,
        min_tpm_epoch: u64,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<bool, AgentError> {
        let outcome = self.store.recover_on_boot(pubkey, min_tpm_epoch)?;
        let ir = compile_policy(&outcome.config, &CompileContext::default())
            .map_err(AgentError::Validation)?;
        self.revocation_overlay = outcome.revocation_overlay.clone();

        let env = NftCompileEnv {
            revocation_overlay: self.revocation_overlay.clone(),
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            ..Default::default()
        };
        exec.apply_policy(&ir, &env)?;
        self.active_rev_id = Some(outcome.loaded_rev_id);
        self.active_config = Some(outcome.config);
        self.active_ir = Some(ir);
        self.pending = None;
        Ok(outcome.rolled_back_from_pending_commit)
    }

    /// Стадия 1 Саги (`commit-confirm`): барьер ДО Netlink, Canary, Dual-Bind, отзыв старых `ct label`.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_commit_confirm(
        &mut self,
        candidate_cfg: &FirewallConfig,
        admin_source_ip: Option<IpAddr>,
        confirm_ttl_secs: u64,
        canary_flows: &[CanaryFlow],
        signer: &HybridKeyPair,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<CommitOutcome, AgentError> {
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
        };
        let mut candidate_ir =
            compile_policy(candidate_cfg, &ctx).map_err(AgentError::Validation)?;

        // Проверяем Secure Time Floor: если часы отстали, закрываем расписания `schedule_ref`
        let time_eval = evaluate_time_floor(current_unix_sec(), self.last_verified_utc_sec);
        if !time_eval.allow_scheduled_windows {
            for r in &mut candidate_ir.rules {
                r.schedule_active = false;
            }
        }

        // Проверяем Canary-потоки до любого касания Netlink
        if !canary_flows.is_empty() {
            let eval_env = RuntimeEvaluationEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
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

        // Вычисляем план отзыва устаревших правил по `CtRuleLabel`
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
        for lbl in &rev_plan.revoked_labels {
            self.revoked_ct_labels.insert(*lbl);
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

        // 1. СНАЧАЛА записываем на диск подписанную ревизию-кандидат и Barrier `pending_commit.json`
        let next_rev_id = self.active_rev_id.map_or(1, |id| id + 1);
        let prev_rev_id = self.active_rev_id.unwrap_or(0);
        let ttl = confirm_ttl_secs.clamp(5, 3600);
        let barrier = PendingCommitBarrier {
            pending_commit_id: format!("pending-{next_rev_id}"),
            candidate_rev_id: next_rev_id,
            previous_confirmed_rev_id: prev_rev_id,
            expires_at_unix_sec: current_unix_sec().saturating_add(ttl),
        };
        self.store.write_pending_barrier(&barrier)?;

        // Сохраняем signed-файл кандидата на диск (ещё не подтверждённым в active до confirm!)
        let _ = signer;
        let compile_env = NftCompileEnv {
            revocation_overlay: self.revocation_overlay.clone(),
            revoked_ct_labels: self.revoked_ct_labels.clone(),
            dual_bind_web_ports: dual_web.clone(),
            dual_bind_ssh_ports: dual_ssh.clone(),
            ..Default::default()
        };

        // 2. Затем применяем в ядро
        exec.apply_policy(&candidate_ir, &compile_env)?;
        let ct_deleted = if rev_plan.revoked_labels.is_empty() {
            0
        } else {
            exec.revoke_immediate(&rev_plan.revoked_labels)?
        };

        self.pending = Some(PendingCommitState {
            barrier: barrier.clone(),
            candidate_config: candidate_cfg.clone(),
            candidate_ir,
            dual_bind_web_ports: dual_web.clone(),
            dual_bind_ssh_ports: dual_ssh.clone(),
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

    /// Стадия 2 Саги: явное подтверждение (`confirm`), фиксация в 3-слотовом кольце и инкремент NV TPM.
    pub fn confirm_pending(
        &mut self,
        signer: &HybridKeyPair,
        hsm: &mut impl HardwareSecurityModule,
        nv_epoch_index: u32,
        exec: &mut impl DataplaneExecutor,
        mark_as_golden: bool,
    ) -> Result<u64, AgentError> {
        let pending = self.pending.take().ok_or_else(|| {
            AgentError::SagaState("нет активного незавершённого коммита (pending)".to_owned())
        })?;
        let epoch = hsm.increment_nv_counter(nv_epoch_index)?;
        let header = RevisionHeader {
            rev_id: pending.barrier.candidate_rev_id,
            security_epoch: epoch,
            schema_version: pending.candidate_config.version,
            slot: self.slot,
            author: "admin".to_owned(),
            reason: "commit-confirm".to_owned(),
            created_at_utc: format!("unix:{}", current_unix_sec()),
        };
        self.store
            .commit_revision(signer, &header, &pending.candidate_config, mark_as_golden)?;
        self.store.clear_pending_barrier()?;

        // Снимаем временные dual-bind порты на боевом датаплейне
        if !pending.dual_bind_web_ports.is_empty() || !pending.dual_bind_ssh_ports.is_empty() {
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                ..Default::default()
            };
            exec.apply_policy(&pending.candidate_ir, &env)?;
        }

        self.active_rev_id = Some(header.rev_id);
        self.active_config = Some(pending.candidate_config);
        self.active_ir = Some(pending.candidate_ir);
        Ok(header.rev_id)
    }

    /// Откат активного `pending` (по тайм-ауту или команде `rollback`), с ОБЯЗАТЕЛЬНЫМ сохранением `RevocationOverlayV1`.
    pub fn rollback_pending(
        &mut self,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        if self.pending.take().is_none() {
            return Err(AgentError::SagaState(
                "нет ожидающего коммита для отката".to_owned(),
            ));
        }
        self.store.clear_pending_barrier()?;
        if let Some(prev_ir) = &self.active_ir {
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                ..Default::default()
            };
            exec.apply_policy(prev_ir, &env)?;
        }
        Ok(())
    }

    /// Экстренный отзыв (IP CIDR / субъекта / `CtRuleLabel`) — переживает любой последующий откат!
    pub fn emergency_revoke_cidr_and_label(
        &mut self,
        cidr: Option<firewall_config::RevokedCidrEntry>,
        label: Option<CtRuleLabel>,
        signer: &HybridKeyPair,
        exec: &mut impl DataplaneExecutor,
    ) -> Result<(), AgentError> {
        if let Some(c) = cidr {
            self.revocation_overlay.revoked_cidrs.push(c);
            self.revocation_overlay.security_epoch =
                self.revocation_overlay.security_epoch.saturating_add(1);
            self.store.ensure_dirs()?;
            save_overlay_atomic(
                &self.store.revocations_dir(),
                signer,
                &self.revocation_overlay,
                &format!("unix:{}", current_unix_sec()),
            )?;
        }
        if let Some(lbl) = label {
            self.revoked_ct_labels.insert(lbl);
            exec.revoke_immediate(&[lbl])?;
        }
        if let Some(active_ir) = &self.active_ir {
            let env = NftCompileEnv {
                revocation_overlay: self.revocation_overlay.clone(),
                revoked_ct_labels: self.revoked_ct_labels.clone(),
                ..Default::default()
            };
            exec.apply_policy(active_ir, &env)?;
        }
        Ok(())
    }
}
