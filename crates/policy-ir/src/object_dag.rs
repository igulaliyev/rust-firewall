//! Валидация 6 типизированных классов объектов, однородных групп (`Object DAG`, глубина <= 4),
//! dual-stack разделения и расчёт `in_use` / `ImpactPreview` (`RULE-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use firewall_config::{
    AddressFamily, AddressObjectConfig, ClusterSharedConfig, L4Proto, ObjectGroupConfig,
    ObjectKind, PortRange, ScheduleObjectConfig, ServiceObjectConfig,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::{ValidationCode, ValidationError};

/// Максимально допустимая глубина иерархии групп в `Object DAG`.
pub const MAX_OBJECT_GROUP_DEPTH: usize = 4;

/// Скомпилированный адресный объект/группа с изоляцией IPv4 и IPv6 и стабильным именем сета.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledAddressSet {
    pub id: String,
    /// Стабильное имя сета IPv4 (`@addr_<id8>_v4`).
    pub set_name_v4: String,
    /// Стабильное имя сета IPv6 (`@addr_<id8>_v6`).
    pub set_name_v6: String,
    pub v4_cidrs: Vec<Ipv4Net>,
    pub v6_cidrs: Vec<Ipv6Net>,
    pub v4_ranges: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
    pub v6_ranges: Vec<(std::net::Ipv6Addr, std::net::Ipv6Addr)>,
    pub dynamic_empty_ok: bool,
}

impl CompiledAddressSet {
    /// Возвращает `true`, если в наборе для указанного семейства нет ни одного адреса/диапазона.
    #[must_use]
    pub fn is_empty_for_family(&self, family: AddressFamily) -> bool {
        match family {
            AddressFamily::Ipv4 => self.v4_cidrs.is_empty() && self.v4_ranges.is_empty(),
            AddressFamily::Ipv6 => self.v6_cidrs.is_empty() && self.v6_ranges.is_empty(),
        }
    }

    /// Проверяет попадание IP-адреса в скомпилированный набор.
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                self.v4_cidrs.iter().any(|c| c.contains(&v4))
                    || self
                        .v4_ranges
                        .iter()
                        .any(|(start, end)| v4 >= *start && v4 <= *end)
            }
            IpAddr::V6(v6) => {
                self.v6_cidrs.iter().any(|c| c.contains(&v6))
                    || self
                        .v6_ranges
                        .iter()
                        .any(|(start, end)| v6 >= *start && v6 <= *end)
            }
        }
    }
}

/// Нормализованный объект сервиса (`L4Proto` + порты).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledService {
    pub id: String,
    pub protocol: L4Proto,
    pub dst_ports: Vec<PortRange>,
    pub src_ports: Vec<PortRange>,
    pub icmp_types: Vec<u8>,
}

/// Скомпилированный реестр объектов политики и их ссылочной целостности.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledObjects {
    pub kind_by_id: BTreeMap<String, ObjectKind>,
    pub address_sets: BTreeMap<String, CompiledAddressSet>,
    pub services: BTreeMap<String, CompiledService>,
    pub schedules: BTreeMap<String, ScheduleObjectConfig>,
    pub in_use_refs: BTreeMap<String, Vec<String>>,
}

impl CompiledObjects {
    /// Проверяет, безопасно ли удалить объект `id` (отклоняет при `in_use > 0`).
    pub fn check_can_delete(&self, id: &str) -> Result<(), ValidationError> {
        if let Some(refs) = self.in_use_refs.get(id)
            && !refs.is_empty()
        {
            return Err(ValidationError::new(
                ValidationCode::ErrObjectInUse,
                format!("objects.{id}"),
                format!(
                    "нельзя удалить объект '{id}': используется в {} правилах/группах ({})",
                    refs.len(),
                    refs.join(", ")
                ),
            ));
        }
        Ok(())
    }

    /// Возвращает список правил/групп, на которые повлияет изменение объекта (`ImpactPreview`).
    #[must_use]
    pub fn impact_preview(&self, id: &str) -> Vec<String> {
        self.in_use_refs.get(id).cloned().unwrap_or_default()
    }
}

/// Компилирует и проверяет 6 классов объектов и иерархию однородных групп `Object DAG`.
pub fn compile_object_dag(
    shared: &ClusterSharedConfig,
    errors: &mut Vec<ValidationError>,
) -> CompiledObjects {
    let mut out = CompiledObjects::default();

    let mut addr_raw: BTreeMap<&str, &AddressObjectConfig> = BTreeMap::new();
    let mut svc_raw: BTreeMap<&str, &ServiceObjectConfig> = BTreeMap::new();

    for a in &shared.objects.addresses {
        out.kind_by_id.insert(a.id.clone(), ObjectKind::Address);
        addr_raw.insert(a.id.as_str(), a);
    }
    for s in &shared.objects.services {
        out.kind_by_id.insert(s.id.clone(), ObjectKind::Service);
        svc_raw.insert(s.id.as_str(), s);
    }
    for d in &shared.objects.domains {
        out.kind_by_id.insert(d.id.clone(), ObjectKind::Domain);
    }
    for u in &shared.objects.urls {
        out.kind_by_id.insert(u.id.clone(), ObjectKind::Url);
    }
    for i in &shared.objects.identities {
        out.kind_by_id.insert(i.id.clone(), ObjectKind::Identity);
    }
    for sch in &shared.objects.schedules {
        out.kind_by_id.insert(sch.id.clone(), ObjectKind::Schedule);
        out.schedules.insert(sch.id.clone(), sch.clone());
    }

    let mut group_raw: BTreeMap<&str, &ObjectGroupConfig> = BTreeMap::new();
    for g in &shared.groups {
        out.kind_by_id.insert(g.id.clone(), g.kind);
        group_raw.insert(g.id.as_str(), g);
    }

    // Проверка однородности, отсутствия циклов и глубины <= 4 в группах
    for g in &shared.groups {
        let mut stack = BTreeSet::new();
        validate_group_dag(
            g,
            &group_raw,
            &out.kind_by_id,
            1,
            &mut stack,
            &mut out.in_use_refs,
            errors,
        );
    }

    // Сборка плоских адресных наборов для одиночных объектов и групп с kind == Address
    for a in &shared.objects.addresses {
        out.address_sets
            .insert(a.id.clone(), build_addr_set_from_object(a));
    }
    for g in &shared.groups {
        if g.kind == ObjectKind::Address {
            let expanded = expand_address_group(g, &addr_raw, &group_raw);
            out.address_sets.insert(g.id.clone(), expanded);
        }
    }

    // Сборка сервисов
    for s in &shared.objects.services {
        out.services.insert(
            s.id.clone(),
            CompiledService {
                id: s.id.clone(),
                protocol: s.protocol,
                dst_ports: s.dst_ports.clone(),
                src_ports: s.src_ports.clone(),
                icmp_types: s.icmp_types.clone(),
            },
        );
    }

    out
}

fn validate_group_dag(
    group: &ObjectGroupConfig,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    kind_by_id: &BTreeMap<String, ObjectKind>,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    in_use: &mut BTreeMap<String, Vec<String>>,
    errors: &mut Vec<ValidationError>,
) {
    let p = format!("groups.{}", group.id);
    if depth > MAX_OBJECT_GROUP_DEPTH {
        errors.push(ValidationError::new(
            ValidationCode::ErrObjectDepthOrCycle,
            &p,
            format!(
                "глубина Object DAG для группы '{}' превысила максимум {MAX_OBJECT_GROUP_DEPTH}",
                group.id
            ),
        ));
        return;
    }
    if !visiting.insert(group.id.clone()) {
        errors.push(ValidationError::new(
            ValidationCode::ErrObjectDepthOrCycle,
            &p,
            format!("обнаружен цикл в группе '{}'", group.id),
        ));
        return;
    }

    for member in &group.members {
        in_use
            .entry(member.clone())
            .or_default()
            .push(format!("group:{}", group.id));

        let Some(&member_kind) = kind_by_id.get(member) else {
            errors.push(ValidationError::new(
                ValidationCode::ErrObjectNotFound,
                &p,
                format!("участник '{member}' группы '{}' не найден", group.id),
            ));
            continue;
        };

        if member_kind != group.kind {
            errors.push(ValidationError::new(
                ValidationCode::ErrObjectKindMismatch,
                &p,
                format!(
                    "смешение классов в группе '{}': группа имеет тип {:?}, а участник '{member}' — {:?}",
                    group.id, group.kind, member_kind
                ),
            ));
            continue;
        }

        if let Some(sub_group) = group_raw.get(member.as_str()) {
            validate_group_dag(
                sub_group,
                group_raw,
                kind_by_id,
                depth + 1,
                visiting,
                in_use,
                errors,
            );
        }
    }

    visiting.remove(&group.id);
}

fn build_addr_set_from_object(a: &AddressObjectConfig) -> CompiledAddressSet {
    let id8 = short_stable_id8(&a.id);
    let mut v4_cidrs = Vec::new();
    let mut v6_cidrs = Vec::new();
    for net in &a.cidrs {
        match net {
            IpNet::V4(n4) => v4_cidrs.push(*n4),
            IpNet::V6(n6) => v6_cidrs.push(*n6),
        }
    }
    let mut v4_ranges = Vec::new();
    let mut v6_ranges = Vec::new();
    for (s, e) in &a.ranges {
        match (s, e) {
            (IpAddr::V4(s4), IpAddr::V4(e4)) => v4_ranges.push((*s4, *e4)),
            (IpAddr::V6(s6), IpAddr::V6(e6)) => v6_ranges.push((*s6, *e6)),
            _ => {}
        }
    }

    CompiledAddressSet {
        id: a.id.clone(),
        set_name_v4: format!("addr_{id8}_v4"),
        set_name_v6: format!("addr_{id8}_v6"),
        v4_cidrs,
        v6_cidrs,
        v4_ranges,
        v6_ranges,
        dynamic_empty_ok: a.dynamic_empty_ok,
    }
}

fn expand_address_group(
    group: &ObjectGroupConfig,
    addr_raw: &BTreeMap<&str, &AddressObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
) -> CompiledAddressSet {
    let id8 = short_stable_id8(&group.id);
    let mut acc = CompiledAddressSet {
        id: group.id.clone(),
        set_name_v4: format!("addr_{id8}_v4"),
        set_name_v6: format!("addr_{id8}_v6"),
        v4_cidrs: Vec::new(),
        v6_cidrs: Vec::new(),
        v4_ranges: Vec::new(),
        v6_ranges: Vec::new(),
        dynamic_empty_ok: false,
    };
    let mut seen_groups = BTreeSet::new();
    collect_addr_members(group, addr_raw, group_raw, &mut seen_groups, &mut acc, 1);
    acc
}

fn collect_addr_members(
    group: &ObjectGroupConfig,
    addr_raw: &BTreeMap<&str, &AddressObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    seen: &mut BTreeSet<String>,
    acc: &mut CompiledAddressSet,
    depth: usize,
) {
    if depth > MAX_OBJECT_GROUP_DEPTH || !seen.insert(group.id.clone()) {
        return;
    }
    for m in &group.members {
        if let Some(a) = addr_raw.get(m.as_str()) {
            let sub = build_addr_set_from_object(a);
            acc.v4_cidrs.extend(sub.v4_cidrs);
            acc.v6_cidrs.extend(sub.v6_cidrs);
            acc.v4_ranges.extend(sub.v4_ranges);
            acc.v6_ranges.extend(sub.v6_ranges);
            acc.dynamic_empty_ok |= sub.dynamic_empty_ok;
        } else if let Some(g) = group_raw.get(m.as_str()) {
            collect_addr_members(g, addr_raw, group_raw, seen, acc, depth + 1);
        }
    }
}

#[must_use]
pub fn short_stable_id8(id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{:08x}", (hash & 0xFFFF_FFFF) as u32)
}
