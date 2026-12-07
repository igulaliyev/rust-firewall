//! Серверный `Multi-Draft Staging` (`<= 16` именованных черновиков, `base_rev_id`, `etag`, `If-Match`,
//! `409 Conflict` при устаревшей ревизии, `Semantic Diff + Canary + canonical action_hash`) и
//! асинхронный `Four-Eyes` (`2-of-N`: замороженный `Proposal` до 24ч без запуска `commit-confirm`,
//! автоаннулирование при росте `base_rev_id`, подтверждение строго независимым администратором `sub_2 != sub_1`).

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest::{SHA256, digest};
use firewall_config::FirewallConfig;
use firewall_crypto::to_canonical_bytes;
use policy_ir::{CompileContext, compile_policy};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

/// Максимум одновременно хранимых серверных черновиков.
pub const MAX_NAMED_DRAFTS: usize = 16;
/// Максимальное время заморозки асинхронного Four-Eyes Proposal (24 часа).
pub const ASYNC_FOUR_EYES_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DraftError {
    NotFound(String),
    DraftLimitExceeded {
        max: usize,
    },
    ConflictBaseRevisionAdvanced {
        draft_base_rev: u64,
        current_active_rev: u64,
    },
    PreconditionFailedEtag {
        expected: String,
        actual: String,
    },
    FrozenByProposal {
        proposal_id: String,
    },
    CanaryCompileFailed(String),
    ProposalNotFound(String),
    ProposalExpired,
    ProposalInvalidated(String),
    SelfApprovalForbidden,
    ActionHashMismatch,
}

impl std::fmt::Display for DraftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "черновик '{id}' не найден"),
            Self::DraftLimitExceeded { max } => {
                write!(f, "превышен лимит серверных черновиков ({max})")
            }
            Self::ConflictBaseRevisionAdvanced {
                draft_base_rev,
                current_active_rev,
            } => write!(
                f,
                "409 Conflict (Base Revision Advanced): base_rev_id черновика ({draft_base_rev}) устарел относительно активной ревизии ({current_active_rev})"
            ),
            Self::PreconditionFailedEtag { expected, actual } => {
                write!(
                    f,
                    "412 Precondition Failed: If-Match={expected}, актуальный ETag={actual}"
                )
            }
            Self::FrozenByProposal { proposal_id } => {
                write!(
                    f,
                    "черновик заморожен активной заявкой Four-Eyes '{proposal_id}'"
                )
            }
            Self::CanaryCompileFailed(m) => write!(f, "Canary-валидация черновика отклонена: {m}"),
            Self::ProposalNotFound(id) => write!(f, "заявка Four-Eyes '{id}' не найдена"),
            Self::ProposalExpired => write!(f, "срок действия заявки Four-Eyes (24ч) истёк"),
            Self::ProposalInvalidated(r) => write!(f, "заявка Four-Eyes аннулирована: {r}"),
            Self::SelfApprovalForbidden => {
                write!(
                    f,
                    "403 Forbidden: инициатор заявки не может утверждать её сам (sub_2 == sub_1)"
                )
            }
            Self::ActionHashMismatch => {
                write!(
                    f,
                    "403 Forbidden: action_hash не совпадает с каноническим дайджестом заявки"
                )
            }
        }
    }
}

impl std::error::Error for DraftError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamedDraft {
    pub draft_id: String,
    pub name: String,
    pub author: String,
    pub base_rev_id: u64,
    pub etag: String,
    pub action_hash_hex: String,
    pub config: FirewallConfig,
    pub updated_at_unix: u64,
    pub frozen_proposal_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DraftSummary {
    pub draft_id: String,
    pub name: String,
    pub author: String,
    pub base_rev_id: u64,
    pub etag: String,
    pub action_hash_hex: String,
    pub updated_at_unix: u64,
    pub frozen_proposal_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiffReport {
    pub draft_id: String,
    pub base_rev_id: u64,
    pub action_hash_hex: String,
    pub added_rules: Vec<String>,
    pub removed_rules: Vec<String>,
    pub modified_rules: Vec<String>,
    pub changed_interfaces: Vec<String>,
    pub routing_changed: bool,
    pub ips_changed: bool,
    pub canary_ok: bool,
    pub canary_rule_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncFourEyesProposal {
    pub proposal_id: String,
    pub draft_id: String,
    pub proposer: String,
    pub base_rev_id: u64,
    pub action_hash_hex: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub confirm_ttl_secs: u64,
    pub approved_by: Option<String>,
    pub invalidated_reason: Option<String>,
}

/// Серверное хранилище именованных черновиков и замороженных асинхронных заявок `Four-Eyes`.
#[derive(Clone, Debug, Default)]
pub struct MultiDraftStore {
    drafts: BTreeMap<String, NamedDraft>,
    proposals: BTreeMap<String, AsyncFourEyesProposal>,
    seq: u64,
}

impl MultiDraftStore {
    /// Создаёт или обновляет именованный черновик (`If-Match` / `base_rev_id` проверки).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_draft(
        &mut self,
        draft_id: &str,
        name: &str,
        author: &str,
        base_rev_id: u64,
        if_match_etag: Option<&str>,
        config: FirewallConfig,
        current_active_rev: u64,
        now_unix: u64,
    ) -> Result<DraftSummary, DraftError> {
        if base_rev_id != current_active_rev {
            return Err(DraftError::ConflictBaseRevisionAdvanced {
                draft_base_rev: base_rev_id,
                current_active_rev,
            });
        }
        if let Some(existing) = self.drafts.get(draft_id) {
            if let Some(pid) = &existing.frozen_proposal_id {
                return Err(DraftError::FrozenByProposal {
                    proposal_id: pid.clone(),
                });
            }
            if let Some(expected) = if_match_etag
                && expected != existing.etag
            {
                return Err(DraftError::PreconditionFailedEtag {
                    expected: expected.to_owned(),
                    actual: existing.etag.clone(),
                });
            }
        } else if self.drafts.len() >= MAX_NAMED_DRAFTS {
            return Err(DraftError::DraftLimitExceeded {
                max: MAX_NAMED_DRAFTS,
            });
        }

        let action_hash_hex = compute_draft_action_hash(base_rev_id, &config)?;
        self.seq = self.seq.saturating_add(1);
        let etag = format!("\"d-{}-{}\"", self.seq, &action_hash_hex[..12]);

        let draft = NamedDraft {
            draft_id: draft_id.to_owned(),
            name: name.to_owned(),
            author: author.to_owned(),
            base_rev_id,
            etag: etag.clone(),
            action_hash_hex: action_hash_hex.clone(),
            config,
            updated_at_unix: now_unix,
            frozen_proposal_id: None,
        };
        let summary = DraftSummary {
            draft_id: draft.draft_id.clone(),
            name: draft.name.clone(),
            author: draft.author.clone(),
            base_rev_id: draft.base_rev_id,
            etag,
            action_hash_hex,
            updated_at_unix: now_unix,
            frozen_proposal_id: None,
        };
        self.drafts.insert(draft_id.to_owned(), draft);
        Ok(summary)
    }

    #[must_use]
    pub fn list_drafts(&self) -> Vec<DraftSummary> {
        self.drafts
            .values()
            .map(|d| DraftSummary {
                draft_id: d.draft_id.clone(),
                name: d.name.clone(),
                author: d.author.clone(),
                base_rev_id: d.base_rev_id,
                etag: d.etag.clone(),
                action_hash_hex: d.action_hash_hex.clone(),
                updated_at_unix: d.updated_at_unix,
                frozen_proposal_id: d.frozen_proposal_id.clone(),
            })
            .collect()
    }

    #[must_use]
    pub fn get_draft(&self, draft_id: &str) -> Option<&NamedDraft> {
        self.drafts.get(draft_id)
    }

    /// Удаляет незамороженный именованный черновик из серверного хранилища.
    pub fn delete_draft(&mut self, draft_id: &str) -> Result<(), DraftError> {
        let Some(existing) = self.drafts.get(draft_id) else {
            return Err(DraftError::NotFound(draft_id.to_owned()));
        };
        if let Some(pid) = &existing.frozen_proposal_id {
            let still_active = self
                .proposals
                .get(pid)
                .is_none_or(|prop| prop.approved_by.is_none() && prop.invalidated_reason.is_none());
            if still_active {
                return Err(DraftError::FrozenByProposal {
                    proposal_id: pid.clone(),
                });
            }
        }
        self.drafts.remove(draft_id);
        Ok(())
    }

    #[must_use]
    pub fn list_proposals(&self) -> Vec<AsyncFourEyesProposal> {
        self.proposals.values().cloned().collect()
    }

    /// Выполняет `Semantic Diff + Canary` (полная компиляция `policy_ir::compile_policy`) для черновика.
    pub fn semantic_diff_and_canary(
        &self,
        draft_id: &str,
        active_config: Option<&FirewallConfig>,
        current_active_rev: u64,
    ) -> Result<SemanticDiffReport, DraftError> {
        let draft = self
            .drafts
            .get(draft_id)
            .ok_or_else(|| DraftError::NotFound(draft_id.to_owned()))?;
        if draft.base_rev_id != current_active_rev {
            return Err(DraftError::ConflictBaseRevisionAdvanced {
                draft_base_rev: draft.base_rev_id,
                current_active_rev,
            });
        }
        let mut report = build_semantic_diff_for_candidate(
            &draft.draft_id,
            draft.base_rev_id,
            active_config,
            &draft.config,
        )?;
        report.action_hash_hex = draft.action_hash_hex.clone();
        Ok(report)
    }

    /// Создаёт асинхронную заявку `Four-Eyes` (`2-of-N`): замораживает черновик до 24ч,
    /// НЕ запуская `commit-confirm` до утверждения вторым администратором.
    pub fn propose_async_four_eyes(
        &mut self,
        draft_id: &str,
        proposer: &str,
        confirm_ttl_secs: u64,
        current_active_rev: u64,
        now_unix: u64,
    ) -> Result<AsyncFourEyesProposal, DraftError> {
        let draft = self
            .drafts
            .get(draft_id)
            .ok_or_else(|| DraftError::NotFound(draft_id.to_owned()))?;
        if draft.base_rev_id != current_active_rev {
            return Err(DraftError::ConflictBaseRevisionAdvanced {
                draft_base_rev: draft.base_rev_id,
                current_active_rev,
            });
        }
        // Canary-проверка обязательна перед заморозкой заявки!
        let _ = compile_policy(&draft.config, &CompileContext::default())
            .map_err(|errs| DraftError::CanaryCompileFailed(format!("{errs:?}")))?;

        self.seq = self.seq.saturating_add(1);
        let proposal_id = format!("fe-{}-{}", current_active_rev, self.seq);
        let proposal = AsyncFourEyesProposal {
            proposal_id: proposal_id.clone(),
            draft_id: draft.draft_id.clone(),
            proposer: proposer.to_owned(),
            base_rev_id: draft.base_rev_id,
            action_hash_hex: draft.action_hash_hex.clone(),
            created_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ASYNC_FOUR_EYES_TTL_SECS),
            confirm_ttl_secs: confirm_ttl_secs.clamp(30, 600),
            approved_by: None,
            invalidated_reason: None,
        };
        if let Some(d_mut) = self.drafts.get_mut(draft_id) {
            d_mut.frozen_proposal_id = Some(proposal_id.clone());
        }
        self.proposals.insert(proposal_id, proposal.clone());
        Ok(proposal)
    }

    /// Автоматически аннулирует все замороженные заявки `Four-Eyes` при смене `active_rev_id`
    /// и размораживает связанные черновики (включая уже утверждённые заявки старой ревизии).
    pub fn on_active_revision_advanced(&mut self, new_active_rev: u64) -> usize {
        let mut invalidated = 0usize;
        for prop in self.proposals.values_mut() {
            if prop.base_rev_id != new_active_rev {
                if prop.approved_by.is_none() && prop.invalidated_reason.is_none() {
                    prop.invalidated_reason = Some(format!(
                        "base_rev_id {} устарел (активная ревизия теперь {new_active_rev})",
                        prop.base_rev_id
                    ));
                    invalidated += 1;
                }
                if let Some(d) = self.drafts.get_mut(&prop.draft_id)
                    && d.frozen_proposal_id.as_deref() == Some(prop.proposal_id.as_str())
                {
                    d.frozen_proposal_id = None;
                }
            }
        }
        invalidated
    }

    /// Утверждает замороженную заявку `Four-Eyes` вторым независимым администратором (`sub_2 != sub_1`)
    /// и возвращает каноническую конфигурацию для запуска `commit-confirm`.
    pub fn approve_async_four_eyes(
        &mut self,
        proposal_id: &str,
        approver: &str,
        expected_action_hash_hex: &str,
        current_active_rev: u64,
        now_unix: u64,
    ) -> Result<(AsyncFourEyesProposal, FirewallConfig), DraftError> {
        let prop = self
            .proposals
            .get(proposal_id)
            .ok_or_else(|| DraftError::ProposalNotFound(proposal_id.to_owned()))?
            .clone();

        if let Some(reason) = &prop.invalidated_reason {
            return Err(DraftError::ProposalInvalidated(reason.clone()));
        }
        if prop.approved_by.is_some() {
            return Err(DraftError::ProposalInvalidated(
                "заявка Four-Eyes уже утверждена и израсходована".to_owned(),
            ));
        }
        if now_unix > prop.expires_at_unix {
            return Err(DraftError::ProposalExpired);
        }
        if prop.base_rev_id != current_active_rev {
            return Err(DraftError::ConflictBaseRevisionAdvanced {
                draft_base_rev: prop.base_rev_id,
                current_active_rev,
            });
        }
        if prop.proposer == approver {
            return Err(DraftError::SelfApprovalForbidden);
        }
        if prop
            .action_hash_hex
            .as_bytes()
            .ct_eq(expected_action_hash_hex.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(DraftError::ActionHashMismatch);
        }
        let draft = self
            .drafts
            .get(&prop.draft_id)
            .ok_or_else(|| DraftError::NotFound(prop.draft_id.clone()))?
            .clone();

        if let Some(p_mut) = self.proposals.get_mut(proposal_id) {
            p_mut.approved_by = Some(approver.to_owned());
        }
        // Снимаем заморозку черновика после потребления заявки, чтобы черновик не застрял навсегда в `FrozenByProposal`.
        if let Some(d_mut) = self.drafts.get_mut(&prop.draft_id)
            && d_mut.frozen_proposal_id.as_deref() == Some(proposal_id)
        {
            d_mut.frozen_proposal_id = None;
        }
        let updated = self.proposals.get(proposal_id).cloned().unwrap_or(prop);
        Ok((updated, draft.config))
    }

    /// Отклоняет или отменяет активную заявку `Four-Eyes` и размораживает связанный черновик.
    pub fn reject_async_four_eyes(
        &mut self,
        proposal_id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<AsyncFourEyesProposal, DraftError> {
        let prop = self
            .proposals
            .get_mut(proposal_id)
            .ok_or_else(|| DraftError::ProposalNotFound(proposal_id.to_owned()))?;
        if let Some(existing) = &prop.invalidated_reason {
            return Err(DraftError::ProposalInvalidated(existing.clone()));
        }
        if prop.approved_by.is_some() {
            return Err(DraftError::ProposalInvalidated(
                "заявка Four-Eyes уже утверждена и не может быть отклонена".to_owned(),
            ));
        }
        let clean_reason = reason.trim();
        let detail = if clean_reason.is_empty() {
            format!("rejected by {actor}")
        } else {
            format!("rejected by {actor}: {clean_reason}")
        };
        prop.invalidated_reason = Some(detail);
        let draft_id = prop.draft_id.clone();
        let updated = prop.clone();
        if let Some(d_mut) = self.drafts.get_mut(&draft_id)
            && d_mut.frozen_proposal_id.as_deref() == Some(proposal_id)
        {
            d_mut.frozen_proposal_id = None;
        }
        Ok(updated)
    }
}

/// Вычисляет криптографический SHA-256 `action_hash_hex` поверх `(base_rev_id, canonical_config)`.
pub fn compute_draft_action_hash(
    base_rev_id: u64,
    config: &FirewallConfig,
) -> Result<String, DraftError> {
    let canonical = to_canonical_bytes(config)
        .map_err(|e| DraftError::CanaryCompileFailed(format!("canonical JSON: {e}")))?;
    let mut material = Vec::with_capacity(8 + canonical.len());
    material.extend_from_slice(&base_rev_id.to_be_bytes());
    material.extend_from_slice(&canonical);
    let d = digest(&SHA256, &material);
    Ok(d.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

#[allow(clippy::type_complexity)]
fn diff_configs(
    base: &FirewallConfig,
    cand: &FirewallConfig,
) -> (
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<String>,
    bool,
    bool,
) {
    let base_rules: BTreeMap<&str, String> = base
        .cluster_shared
        .rules
        .iter()
        .map(|r| (r.id.as_str(), serde_json::to_string(r).unwrap_or_default()))
        .collect();
    let cand_rules: BTreeMap<&str, String> = cand
        .cluster_shared
        .rules
        .iter()
        .map(|r| (r.id.as_str(), serde_json::to_string(r).unwrap_or_default()))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (id, json) in &cand_rules {
        match base_rules.get(id) {
            None => added.push((*id).to_owned()),
            Some(old_json) if old_json != json => modified.push((*id).to_owned()),
            Some(_) => {}
        }
    }
    for id in base_rules.keys() {
        if !cand_rules.contains_key(id) {
            removed.push((*id).to_owned());
        }
    }

    let base_ifaces: BTreeMap<&str, String> = base
        .node_local
        .interfaces
        .iter()
        .map(|i| {
            (
                i.name.as_str(),
                serde_json::to_string(i).unwrap_or_default(),
            )
        })
        .collect();
    let cand_ifaces: BTreeMap<&str, String> = cand
        .node_local
        .interfaces
        .iter()
        .map(|i| {
            (
                i.name.as_str(),
                serde_json::to_string(i).unwrap_or_default(),
            )
        })
        .collect();
    let mut changed_ifaces = BTreeSet::new();
    for (name, j) in &cand_ifaces {
        if base_ifaces.get(name) != Some(j) {
            changed_ifaces.insert((*name).to_owned());
        }
    }
    for name in base_ifaces.keys() {
        if !cand_ifaces.contains_key(name) {
            changed_ifaces.insert((*name).to_owned());
        }
    }

    let routing_changed = serde_json::to_string(&base.cluster_shared.routing).ok()
        != serde_json::to_string(&cand.cluster_shared.routing).ok();
    let ips_changed = serde_json::to_string(&base.cluster_shared.ips).ok()
        != serde_json::to_string(&cand.cluster_shared.ips).ok();

    (
        added,
        removed,
        modified,
        changed_ifaces.into_iter().collect(),
        routing_changed,
        ips_changed,
    )
}

/// Компилирует кандидата политики (`Canary`) и строит `SemanticDiffReport` относительно `active_config`.
pub fn build_semantic_diff_for_candidate(
    label_id: &str,
    base_rev_id: u64,
    active_config: Option<&FirewallConfig>,
    candidate: &FirewallConfig,
) -> Result<SemanticDiffReport, DraftError> {
    let compiled = compile_policy(candidate, &CompileContext::default())
        .map_err(|errs| DraftError::CanaryCompileFailed(format!("{errs:?}")))?;
    let action_hash_hex = compute_draft_action_hash(base_rev_id, candidate)?;

    let (
        added_rules,
        removed_rules,
        modified_rules,
        changed_interfaces,
        routing_changed,
        ips_changed,
    ) = if let Some(base) = active_config {
        diff_configs(base, candidate)
    } else {
        (
            candidate
                .cluster_shared
                .rules
                .iter()
                .map(|r| r.id.clone())
                .collect(),
            Vec::new(),
            Vec::new(),
            candidate
                .node_local
                .interfaces
                .iter()
                .map(|i| i.name.clone())
                .collect(),
            true,
            candidate.cluster_shared.ips.enabled,
        )
    };

    Ok(SemanticDiffReport {
        draft_id: label_id.to_owned(),
        base_rev_id,
        action_hash_hex,
        added_rules,
        removed_rules,
        modified_rules,
        changed_interfaces,
        routing_changed,
        ips_changed,
        canary_ok: true,
        canary_rule_count: compiled.rules.len(),
    })
}
