//! Анализ затенения правил (`first-match` subset check) и семантический Diff ревизий.

use std::collections::{BTreeMap, HashMap};

use firewall_config::{
    AddressFamily, EndpointMatch, L4Proto, NatMode, PortRange, RuleAction, RuleChain,
};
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

struct AddressSetBounds {
    pure_v4_cidrs: bool,
    pure_v6_cidrs: bool,
    v4_minmax: Option<(u32, u32)>,
    v6_minmax: Option<(u128, u128)>,
}

const fn proto_slot(p: L4Proto) -> usize {
    match p {
        L4Proto::Tcp => 0,
        L4Proto::Udp => 1,
        L4Proto::Sctp => 2,
        L4Proto::Icmp => 3,
        L4Proto::Icmpv6 => 4,
        L4Proto::Gre => 5,
        L4Proto::Esp => 6,
        L4Proto::Ah => 7,
    }
}

#[derive(Default)]
struct ProtoRuleBucket<'a> {
    any_proto: Vec<(usize, &'a CompiledRule)>,
    by_proto: [Vec<(usize, &'a CompiledRule)>; 8],
}

const fn chain_tag(c: RuleChain) -> u8 {
    match c {
        RuleChain::Input => 0,
        RuleChain::Forward => 1,
        RuleChain::Output => 2,
    }
}

const fn family_tag(f: AddressFamily) -> u8 {
    match f {
        AddressFamily::Ipv4 => 0,
        AddressFamily::Ipv6 => 1,
    }
}

const fn nat_mode_tag(n: NatMode) -> u8 {
    match n {
        NatMode::Routed => 0,
        NatMode::Dnat => 1,
    }
}

type ShadowPartitionKey<'a> = (u8, u8, &'a str, &'a str, u8, Option<&'a str>);

/// Обнаруживает правила, полностью перекрытые предшествующим правилом в порядке `first-match`.
/// Индексирует правила по `(chain, family, ingress_zone, egress_zone, nat_mode, dnat_ref)` и протоколу,
/// а также предвычисляет `O(1)`-границы для `CompiledAddressSet`, устраняя `O(R^2 * C)` сканирование.
#[must_use]
pub fn detect_shadowed_rules(
    rules: &[CompiledRule],
    objs: &CompiledObjects,
) -> Vec<ShadowingWarning> {
    let mut warnings = Vec::new();
    let mut bounds_by_id: HashMap<&str, AddressSetBounds> =
        HashMap::with_capacity(objs.address_sets.len());
    for (id, set) in &objs.address_sets {
        let pure_v4_cidrs =
            set.v6_cidrs.is_empty() && set.v6_ranges.is_empty() && set.v4_ranges.is_empty();
        let pure_v6_cidrs =
            set.v4_cidrs.is_empty() && set.v4_ranges.is_empty() && set.v6_ranges.is_empty();
        let v4_minmax = if pure_v4_cidrs && !set.v4_cidrs.is_empty() {
            let mut min_v = u32::MAX;
            let mut max_v = 0u32;
            for c in &set.v4_cidrs {
                min_v = min_v.min(u32::from(c.network()));
                max_v = max_v.max(u32::from(c.broadcast()));
            }
            Some((min_v, max_v))
        } else {
            None
        };
        let v6_minmax = if pure_v6_cidrs && !set.v6_cidrs.is_empty() {
            let mut min_v = u128::MAX;
            let mut max_v = 0u128;
            for c in &set.v6_cidrs {
                min_v = min_v.min(u128::from(c.network()));
                max_v = max_v.max(u128::from(c.broadcast()));
            }
            Some((min_v, max_v))
        } else {
            None
        };
        bounds_by_id.insert(
            id.as_str(),
            AddressSetBounds {
                pure_v4_cidrs,
                pure_v6_cidrs,
                v4_minmax,
                v6_minmax,
            },
        );
    }

    let mut buckets: HashMap<ShadowPartitionKey<'_>, ProtoRuleBucket<'_>> = HashMap::new();

    for (idx, candidate) in rules.iter().enumerate() {
        let pkey: ShadowPartitionKey<'_> = (
            chain_tag(candidate.chain),
            family_tag(candidate.family),
            candidate.ingress_zone.as_str(),
            candidate.egress_zone.as_str(),
            nat_mode_tag(candidate.nat_mode),
            candidate.dnat_ref.as_deref(),
        );
        let bucket = buckets.entry(pkey).or_default();

        // Сохраняем строго минимальный индекс перекрывающего правила (merge-сканирование any_proto и by_proto[p])
        let mut shadowed_by: Option<&CompiledRule> = None;
        match candidate.protocol {
            None => {
                for &(_, earlier) in &bucket.any_proto {
                    if rule_subsumes_in_bucket(earlier, candidate, &bounds_by_id) {
                        shadowed_by = Some(earlier);
                        break;
                    }
                }
            }
            Some(proto) => {
                let any_list = &bucket.any_proto;
                let exact_list = &bucket.by_proto[proto_slot(proto)];
                let (mut ia, mut ie) = (0usize, 0usize);
                while ia < any_list.len() || ie < exact_list.len() {
                    let earlier = match (any_list.get(ia), exact_list.get(ie)) {
                        (Some(&(idx_a, ra)), Some(&(idx_e, re))) => {
                            if idx_a < idx_e {
                                ia += 1;
                                ra
                            } else {
                                ie += 1;
                                re
                            }
                        }
                        (Some(&(_, ra)), None) => {
                            ia += 1;
                            ra
                        }
                        (None, Some(&(_, re))) => {
                            ie += 1;
                            re
                        }
                        (None, None) => break,
                    };
                    if rule_subsumes_in_bucket(earlier, candidate, &bounds_by_id) {
                        shadowed_by = Some(earlier);
                        break;
                    }
                }
            }
        }

        if let Some(earlier) = shadowed_by {
            warnings.push(ShadowingWarning {
                shadowed_rule_id: candidate.id.clone(),
                shadowed_by_rule_id: earlier.id.clone(),
                reason: format!(
                    "правило '{}' ({:?}) полностью перекрыто более ранним правилом '{}' ({:?})",
                    candidate.id, candidate.action, earlier.id, earlier.action
                ),
            });
        }

        if candidate.schedule_active {
            match candidate.protocol {
                None => bucket.any_proto.push((idx, candidate)),
                Some(p) => bucket.by_proto[proto_slot(p)].push((idx, candidate)),
            }
        }
    }

    warnings
}

fn rule_subsumes_in_bucket(
    earlier: &CompiledRule,
    later: &CompiledRule,
    bounds_by_id: &HashMap<&str, AddressSetBounds>,
) -> bool {
    // Если более раннее правило ограничено интерфейсом, а последующее — шире, оно его не перекрывает.
    if earlier.ingress_interface.is_some() && earlier.ingress_interface != later.ingress_interface {
        return false;
    }
    if earlier.egress_interface.is_some() && earlier.egress_interface != later.egress_interface {
        return false;
    }
    if earlier.prefix_from_interface.is_some()
        && earlier.prefix_from_interface != later.prefix_from_interface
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
    endpoint_subsumes(&earlier.source, &later.source, bounds_by_id)
        && endpoint_subsumes(&earlier.destination, &later.destination, bounds_by_id)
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
    bounds_by_id: &HashMap<&str, AddressSetBounds>,
) -> bool {
    match (broader, narrower) {
        (EndpointMatch::Any, _) => true,
        (EndpointMatch::Cidr(b), EndpointMatch::Cidr(n)) => cidr_contains_net(b, n),
        (EndpointMatch::Cidr(b), EndpointMatch::ObjectRef(id)) => {
            if let Some(bounds) = bounds_by_id.get(id.as_str()) {
                match b {
                    IpNet::V4(b4) => {
                        if !bounds.pure_v4_cidrs {
                            return false;
                        }
                        match bounds.v4_minmax {
                            None => true,
                            Some((min_v, max_v)) => {
                                min_v >= u32::from(b4.network())
                                    && max_v <= u32::from(b4.broadcast())
                            }
                        }
                    }
                    IpNet::V6(b6) => {
                        if !bounds.pure_v6_cidrs {
                            return false;
                        }
                        match bounds.v6_minmax {
                            None => true,
                            Some((min_v, max_v)) => {
                                min_v >= u128::from(b6.network())
                                    && max_v <= u128::from(b6.broadcast())
                            }
                        }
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
