//! Контракт 128-битного `ct label` (`CTA_LABELS`) для мгновенного отзыва активных сессий и расписаний.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// 128-битная метка `nf_conntrack` (`CTA_LABELS`), привязывающая соединение к поколению правила.
///
/// Биты `0..31`: `rule_uid`, биты `32..63`: `rule_gen`, биты `64..127`: зарезервированы (0).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CtRuleLabel {
    pub rule_uid: u32,
    pub rule_gen: u32,
    pub reserved: u64,
}

impl CtRuleLabel {
    #[must_use]
    pub const fn new(rule_uid: u32, rule_gen: u32) -> Self {
        Self {
            rule_uid,
            rule_gen,
            reserved: 0,
        }
    }

    /// Кодирует 128-битную метку в Big-Endian массив байт для Netlink `NFT_CT_LABELS` / `CTA_LABELS`.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 16] {
        let u = self.rule_uid.to_be_bytes();
        let g = self.rule_gen.to_be_bytes();
        let r = self.reserved.to_be_bytes();
        [
            u[0], u[1], u[2], u[3], g[0], g[1], g[2], g[3], r[0], r[1], r[2], r[3], r[4], r[5],
            r[6], r[7],
        ]
    }

    /// Декодирует 128-битную метку из Big-Endian байтов.
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; 16]) -> Self {
        let rule_uid = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let rule_gen = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let reserved = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self {
            rule_uid,
            rule_gen,
            reserved,
        }
    }
}

/// План немедленного отзыва активных сессий при смене политики (`RULE-08`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationPlan {
    /// Метки `(rule_uid, rule_gen)`, подлежащие немедленному добавлению в `@revoked_rule_gens`
    /// и синхронному удалению через `IPCTNL_MSG_CT_DELETE` по `CTA_LABELS`.
    pub revoked_labels: Vec<CtRuleLabel>,
    /// Актуальные активные метки для `@active_rule_gens`.
    pub active_labels: Vec<CtRuleLabel>,
}

/// Снимок одного правила (идентификатор + отпечаток семантики + текущая метка + режим отзыва).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGenSnapshot {
    pub rule_id: String,
    pub label: CtRuleLabel,
    pub semantics_digest: String,
    pub immediate_revoke: bool,
    pub schedule_active: bool,
}

/// Вычисляет дельту отзыва между старым и новым набором правил:
/// - удалённые правила с `immediate_revoke` попадают в `revoked_labels`;
/// - изменённые (суженные/переопределённые) правила или правила с истекшим `schedule_active`
///   с `immediate_revoke` отправляют старую метку в `revoked_labels` (и получают новый `rule_gen`).
#[must_use]
pub fn compute_revocation_plan(
    previous: &[RuleGenSnapshot],
    current: &[RuleGenSnapshot],
) -> RevocationPlan {
    let curr_by_id: BTreeMap<&str, &RuleGenSnapshot> =
        current.iter().map(|r| (r.rule_id.as_str(), r)).collect();

    let mut revoked = BTreeSet::new();
    for old_rule in previous {
        if !old_rule.immediate_revoke {
            continue;
        }
        match curr_by_id.get(old_rule.rule_id.as_str()) {
            None => {
                revoked.insert(old_rule.label);
            }
            Some(new_rule) => {
                if new_rule.semantics_digest != old_rule.semantics_digest
                    || (old_rule.schedule_active && !new_rule.schedule_active)
                    || new_rule.label.rule_gen != old_rule.label.rule_gen
                {
                    revoked.insert(old_rule.label);
                }
            }
        }
    }

    let active_labels = current
        .iter()
        .filter(|r| r.schedule_active)
        .map(|r| r.label)
        .collect();

    RevocationPlan {
        revoked_labels: revoked.into_iter().collect(),
        active_labels,
    }
}

/// Назначает стабильный детерминированный `u32` UID по строковому `id` (FNV-1a 32-bit, не 0).
#[must_use]
pub fn deterministic_rule_uid(rule_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in rule_id.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 { 1 } else { hash }
}
