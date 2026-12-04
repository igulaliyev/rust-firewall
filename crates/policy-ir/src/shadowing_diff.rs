//! Анализ затенения правил (`first-match` subset check) и семантический Diff ревизий.

use std::collections::BTreeMap;

use firewall_config::{EndpointMatch, PortRange, RuleAction};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::ct_label::{CtRuleLabel, RevocationPlan, compute_revocation_plan};
use crate::nat_and_rules::CompiledRule;
use crate::object_dag::CompiledObjects;

/// Предупреждение о затенённом (недостижимом) правиле.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowingWarning {
    pub shadowed_rule_id: String,
    pub shadowed_by_rule_id: String,
    pub reason: String,
}

/// Структурированный семантический Diff между двумя `PolicyIr`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiff {
    pub added_rules: Vec<String>,
    pub removed_rules: Vec<String>,
    pub modified_rules: Vec<String>,
    pub revocation_plan: RevocationPlan,
    pub shadowed_in_candidate: Vec<ShadowingWarning>,
    pub revoked_ct_labels_count: usize,
}

/// Обнаруживает правила, полностью перекрытые предшествующим правилом в порядке `first-match`.
#[must_use]
pub fn detect_shadowed_rules(
    rules: &[CompiledRule],
    objs: &CompiledObjects,
) -> Vec<ShadowingWarning> {
    let mut warnings = Vec::new();

    for (idx, candidate) in rules.iter().enumerate() {
        for earlier in &rules[..idx] {
            if !earlier.schedule_active {
                continue;
            }
            if rule_subsumes(earlier, candidate, objs) {
                warnings.push(ShadowingWarning {
                    shadowed_rule_id: candidate.id.clone(),
                    shadowed_by_rule_id: earlier.id.clone(),
                    reason: format!(
                        "правило '{}' ({:?}) полностью перекрыто более ранним правилом '{}' ({:?})",
                        candidate.id, candidate.action, earlier.id, earlier.action
                    ),
                });
                break;
            }
        }
    }

    warnings
}

fn rule_subsumes(earlier: &CompiledRule, later: &CompiledRule, objs: &CompiledObjects) -> bool {
    if earlier.chain != later.chain
        || earlier.family != later.family
        || earlier.ingress_zone != later.ingress_zone
        || earlier.egress_zone != later.egress_zone
    {
        return false;
    }

    // Если более раннее правило ограничено интерфейсом, а последующее — шире, оно его не перекрывает.
    if earlier.ingress_interface.is_some() && earlier.ingress_interface != later.ingress_interface {
        return false;
    }
    if earlier.egress_interface.is_some() && earlier.egress_interface != later.egress_interface {
        return false;
    }
    if earlier.nat_mode != later.nat_mode || earlier.dnat_ref != later.dnat_ref {
        return false;
    }

    // Протокол
    if let Some(ep) = earlier.protocol
        && later.protocol != Some(ep)
    {
        return false;
    }

    // Порты назначения, исходные порты, ICMP-типы и IPv6-суффикс
    if !earlier.destination_ports.is_empty()
        && !ports_subsume(&earlier.destination_ports, &later.destination_ports)
    {
        return false;
    }
    if !earlier.src_ports.is_empty() && !ports_subsume(&earlier.src_ports, &later.src_ports) {
        return false;
    }
    if !earlier.icmp_types.is_empty()
        && (later.icmp_types.is_empty()
            || !later
                .icmp_types
                .iter()
                .all(|t| earlier.icmp_types.contains(t)))
    {
        return false;
    }
    if earlier.destination_ipv6_suffix.is_some()
        && earlier.destination_ipv6_suffix != later.destination_ipv6_suffix
    {
        return false;
    }

    // Источник и назначение
    endpoint_subsumes(&earlier.source, &later.source, objs)
        && endpoint_subsumes(&earlier.destination, &later.destination, objs)
}

fn ports_subsume(broader: &[PortRange], narrower: &[PortRange]) -> bool {
    if narrower.is_empty() {
        return false;
    }
    narrower.iter().all(|nr| {
        broader
            .iter()
            .any(|br| br.start <= nr.start && br.end >= nr.end)
    })
}

fn endpoint_subsumes(
    broader: &EndpointMatch,
    narrower: &EndpointMatch,
    objs: &CompiledObjects,
) -> bool {
    match (broader, narrower) {
        (EndpointMatch::Any, _) => true,
        (EndpointMatch::Cidr(b), EndpointMatch::Cidr(n)) => cidr_contains_net(b, n),
        (EndpointMatch::Cidr(b), EndpointMatch::ObjectRef(id)) => {
            if let Some(set) = objs.address_sets.get(id) {
                match b {
                    IpNet::V4(b4) => {
                        set.v6_cidrs.is_empty()
                            && set.v6_ranges.is_empty()
                            && set.v4_ranges.is_empty()
                            && set.v4_cidrs.iter().all(|n4| b4.contains(n4))
                    }
                    IpNet::V6(b6) => {
                        set.v4_cidrs.is_empty()
                            && set.v4_ranges.is_empty()
                            && set.v6_ranges.is_empty()
                            && set.v6_cidrs.iter().all(|n6| b6.contains(n6))
                    }
                }
            } else {
                false
            }
        }
        (a, b) => a == b,
    }
}

fn cidr_contains_net(outer: &IpNet, inner: &IpNet) -> bool {
    match (outer, inner) {
        (IpNet::V4(o), IpNet::V4(i)) => o.contains(i),
        (IpNet::V6(o), IpNet::V6(i)) => o.contains(i),
        _ => false,
    }
}

/// Строит семантический diff и план немедленного отзыва по `CtRuleLabel` между `old_rules` и `new_rules`.
#[must_use]
pub fn compute_semantic_diff(
    old_rules: &[CompiledRule],
    new_rules: &[CompiledRule],
    new_objs: &CompiledObjects,
) -> SemanticDiff {
    let old_map: BTreeMap<&str, &CompiledRule> =
        old_rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let new_map: BTreeMap<&str, &CompiledRule> =
        new_rules.iter().map(|r| (r.id.as_str(), r)).collect();

    let mut added_rules = Vec::new();
    let mut removed_rules = Vec::new();
    let mut modified_rules = Vec::new();

    for r in new_rules {
        match old_map.get(r.id.as_str()) {
            None => added_rules.push(r.id.clone()),
            Some(old_r) if old_r.semantics_digest != r.semantics_digest => {
                modified_rules.push(r.id.clone());
            }
            _ => {}
        }
    }
    for r in old_rules {
        if !new_map.contains_key(r.id.as_str()) {
            removed_rules.push(r.id.clone());
        }
    }

    let old_snaps: Vec<_> = old_rules
        .iter()
        .map(CompiledRule::to_gen_snapshot)
        .collect();
    let new_snaps: Vec<_> = new_rules
        .iter()
        .map(CompiledRule::to_gen_snapshot)
        .collect();
    let revocation_plan = compute_revocation_plan(&old_snaps, &new_snaps);
    let revoked_ct_labels_count = revocation_plan.revoked_labels.len();
    let shadowed_in_candidate = detect_shadowed_rules(new_rules, new_objs);

    let _: (RuleAction, CtRuleLabel) = (RuleAction::Deny, CtRuleLabel::new(1, 1));

    SemanticDiff {
        added_rules,
        removed_rules,
        modified_rules,
        revocation_plan,
        shadowed_in_candidate,
        revoked_ct_labels_count,
    }
}
