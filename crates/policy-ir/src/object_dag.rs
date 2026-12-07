//! Валидация 6 типизированных классов объектов, однородных групп (`Object DAG`, глубина <= 4),
//! dual-stack разделения, разворачивания сервисных групп и расчёт `in_use` / `ImpactPreview` (`RULE-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::OnceLock;

use firewall_config::{
    AddressFamily, AddressObjectConfig, ClusterSharedConfig, DomainObjectConfig,
    IdentityObjectConfig, L4Proto, ObjectGroupConfig, ObjectKind, PortRange, ScheduleObjectConfig,
    ServiceObjectConfig, UrlObjectConfig, parse_hhmm_minutes,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::{ValidationCode, ValidationError};

/// Максимально допустимая глубина иерархии групп в `Object DAG`.
pub const MAX_OBJECT_GROUP_DEPTH: usize = 4;

/// Отсортированный и слитый (без пересечений) набор IPv4/IPv6 интервалов для поиска за `O(log N)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpIntervalSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpIntervalSet {
    /// Строит индекс из произвольного набора `IpNet` (CIDR) за `O(N log N)`.
    #[must_use]
    pub fn from_ip_nets<'a>(nets: impl IntoIterator<Item = &'a IpNet>) -> Self {
        let mut raw_v4 = Vec::new();
        let mut raw_v6 = Vec::new();
        for net in nets {
            match *net {
                IpNet::V4(n4) => raw_v4.push((u32::from(n4.network()), u32::from(n4.broadcast()))),
                IpNet::V6(n6) => {
                    raw_v6.push((u128::from(n6.network()), u128::from(n6.broadcast())));
                }
            }
        }
        Self {
            v4: merge_u32_intervals(raw_v4),
            v6: merge_u128_intervals(raw_v6),
        }
    }

    /// Строит индекс из разделённых IPv4/IPv6 CIDR и диапазонов `[start, end]`.
    #[must_use]
    pub fn from_cidrs_and_ranges(
        v4_cidrs: &[Ipv4Net],
        v4_ranges: &[(std::net::Ipv4Addr, std::net::Ipv4Addr)],
        v6_cidrs: &[Ipv6Net],
        v6_ranges: &[(std::net::Ipv6Addr, std::net::Ipv6Addr)],
    ) -> Self {
        let mut raw_v4 = Vec::with_capacity(v4_cidrs.len().saturating_add(v4_ranges.len()));
        for c in v4_cidrs {
            raw_v4.push((u32::from(c.network()), u32::from(c.broadcast())));
        }
        for &(s, e) in v4_ranges {
            let (si, ei) = (u32::from(s), u32::from(e));
            if si <= ei {
                raw_v4.push((si, ei));
            }
        }
        let mut raw_v6 = Vec::with_capacity(v6_cidrs.len().saturating_add(v6_ranges.len()));
        for c in v6_cidrs {
            raw_v6.push((u128::from(c.network()), u128::from(c.broadcast())));
        }
        for &(s, e) in v6_ranges {
            let (si, ei) = (u128::from(s), u128::from(e));
            if si <= ei {
                raw_v6.push((si, ei));
            }
        }
        Self {
            v4: merge_u32_intervals(raw_v4),
            v6: merge_u128_intervals(raw_v6),
        }
    }

    /// Проверяет, пуст ли индекс.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Проверяет вхождение IP-адреса за `O(log N)`.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                let idx = self.v4.partition_point(|&(start, _)| start <= target);
                idx > 0 && target <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                let idx = self.v6.partition_point(|&(start, _)| start <= target);
                idx > 0 && target <= self.v6[idx - 1].1
            }
        }
    }
}

fn merge_u32_intervals(mut raw: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if raw.len() <= 1 {
        return raw;
    }
    raw.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn merge_u128_intervals(mut raw: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if raw.len() <= 1 {
        return raw;
    }
    raw.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

#[derive(Default)]
struct IntervalIndexCache(OnceLock<IpIntervalSet>);

impl Clone for IntervalIndexCache {
    fn clone(&self) -> Self {
        let cell = OnceLock::new();
        if let Some(existing) = self.0.get() {
            let _ = cell.set(existing.clone());
        }
        Self(cell)
    }
}

impl std::fmt::Debug for IntervalIndexCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntervalIndexCache")
            .field("initialized", &self.0.get().is_some())
            .finish()
    }
}

impl PartialEq for IntervalIndexCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for IntervalIndexCache {}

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
    #[serde(skip, default)]
    interval_cache: IntervalIndexCache,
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

    /// Проверяет попадание IP-адреса в скомпилированный набор за `O(log N)` (лениво строит интервальный индекс).
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let idx = self.interval_cache.0.get_or_init(|| {
            IpIntervalSet::from_cidrs_and_ranges(
                &self.v4_cidrs,
                &self.v4_ranges,
                &self.v6_cidrs,
                &self.v6_ranges,
            )
        });
        idx.contains(ip)
    }
}

/// Нормализованный объект сервиса или развёрнутая сервисная группа (`L4Proto` + порты/ICMP-типы).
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
    #[serde(default)]
    pub domain_sets: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub url_sets: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub identity_sets: BTreeMap<String, BTreeSet<String>>,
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

/// Возвращает `true`, если протокол L4 имеет порты (`TCP`/`UDP`/`SCTP`).
#[must_use]
pub const fn proto_supports_ports(proto: L4Proto) -> bool {
    matches!(proto, L4Proto::Tcp | L4Proto::Udp | L4Proto::Sctp)
}

/// Проверяет диапазон портов на корректность (`1..=65535`, `start <= end`).
pub fn validate_port_ranges(ranges: &[PortRange], path: &str, errors: &mut Vec<ValidationError>) {
    for pr in ranges {
        if pr.start == 0 || pr.end == 0 || pr.start > pr.end {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                path,
                format!(
                    "некорректный диапазон портов {}..={} (порт 0 и инвертированные границы запрещены)",
                    pr.start, pr.end
                ),
            ));
        }
    }
}

fn register_global_object_id(
    kind_by_id: &mut BTreeMap<String, ObjectKind>,
    id: &str,
    kind: ObjectKind,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    if id.trim().is_empty() {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            path,
            "идентификатор объекта не может быть пустым",
        ));
        return;
    }
    if let Some(prev_kind) = kind_by_id.insert(id.to_owned(), kind) {
        errors.push(ValidationError::new(
            ValidationCode::ErrDuplicateObjectId,
            path,
            format!(
                "дублирующийся глобальный идентификатор объекта '{id}' (уже объявлен как {prev_kind:?})"
            ),
        ));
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
    let mut ident_raw: BTreeMap<&str, &IdentityObjectConfig> = BTreeMap::new();

    for a in &shared.objects.addresses {
        let p = format!("objects.addresses.{}", a.id);
        register_global_object_id(&mut out.kind_by_id, &a.id, ObjectKind::Address, &p, errors);
        for (start, end) in &a.ranges {
            match (start, end) {
                (IpAddr::V4(s4), IpAddr::V4(e4)) => {
                    if s4 > e4 {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrInvalidRuleSpec,
                            &p,
                            format!("инвертированный IPv4 диапазон {s4}..{e4}"),
                        ));
                    }
                }
                (IpAddr::V6(s6), IpAddr::V6(e6)) => {
                    if s6 > e6 {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrInvalidRuleSpec,
                            &p,
                            format!("инвертированный IPv6 диапазон {s6}..{e6}"),
                        ));
                    }
                }
                _ => {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        &p,
                        format!("смешение семейств IPv4/IPv6 в диапазоне {start}..{end}"),
                    ));
                }
            }
        }
        addr_raw.insert(a.id.as_str(), a);
    }

    for s in &shared.objects.services {
        let p = format!("objects.services.{}", s.id);
        register_global_object_id(&mut out.kind_by_id, &s.id, ObjectKind::Service, &p, errors);
        validate_port_ranges(&s.dst_ports, &format!("{p}.dst_ports"), errors);
        validate_port_ranges(&s.src_ports, &format!("{p}.src_ports"), errors);
        if (!s.dst_ports.is_empty() || !s.src_ports.is_empty()) && !proto_supports_ports(s.protocol)
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &p,
                format!("порты не поддерживаются для протокола {:?}", s.protocol),
            ));
        }
        if !s.icmp_types.is_empty() && !matches!(s.protocol, L4Proto::Icmp | L4Proto::Icmpv6) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &p,
                format!(
                    "icmp_types допустимы только для ICMP/ICMPv6, а не {:?}",
                    s.protocol
                ),
            ));
        }
        svc_raw.insert(s.id.as_str(), s);
    }

    let mut domain_raw: BTreeMap<&str, &DomainObjectConfig> = BTreeMap::new();
    let mut url_raw: BTreeMap<&str, &UrlObjectConfig> = BTreeMap::new();
    for d in &shared.objects.domains {
        let p = format!("objects.domains.{}", d.id);
        register_global_object_id(&mut out.kind_by_id, &d.id, ObjectKind::Domain, &p, errors);
        let normalized: Vec<String> = d
            .domains
            .iter()
            .map(|x| x.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .collect();
        out.domain_sets.insert(d.id.clone(), normalized);
        domain_raw.insert(d.id.as_str(), d);
    }
    for u in &shared.objects.urls {
        let p = format!("objects.urls.{}", u.id);
        register_global_object_id(&mut out.kind_by_id, &u.id, ObjectKind::Url, &p, errors);
        let normalized: Vec<String> = u
            .patterns
            .iter()
            .map(|x| x.trim().to_owned())
            .filter(|x| !x.is_empty())
            .collect();
        out.url_sets.insert(u.id.clone(), normalized);
        url_raw.insert(u.id.as_str(), u);
    }
    for i in &shared.objects.identities {
        let p = format!("objects.identities.{}", i.id);
        register_global_object_id(&mut out.kind_by_id, &i.id, ObjectKind::Identity, &p, errors);
        let mut combined: BTreeSet<String> = i.subjects.iter().cloned().collect();
        for spiffe in &i.spiffe_ids {
            if let Err(msg) = validate_spiffe_id(spiffe) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidSpiffeId,
                    &p,
                    msg,
                ));
            } else {
                combined.insert(spiffe.clone());
            }
        }
        out.identity_sets.insert(i.id.clone(), combined);
        ident_raw.insert(i.id.as_str(), i);
    }
    for sch in &shared.objects.schedules {
        let p = format!("objects.schedules.{}", sch.id);
        register_global_object_id(
            &mut out.kind_by_id,
            &sch.id,
            ObjectKind::Schedule,
            &p,
            errors,
        );
        if !(-720..=840).contains(&sch.utc_offset_minutes) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{p}.utc_offset_minutes"),
                format!(
                    "смещение часового пояса ({}) обязано быть в диапазоне -720..=840 минут",
                    sch.utc_offset_minutes
                ),
            ));
        }
        match (sch.start_time.as_deref(), sch.end_time.as_deref()) {
            (Some(s), Some(e)) => {
                let s_min = parse_hhmm_minutes(s, false);
                let e_min = parse_hhmm_minutes(e, true);
                match (s_min, e_min) {
                    (Some(sm), Some(em)) if sm != em => {}
                    (Some(_), Some(_)) => {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrInvalidRuleSpec,
                            format!("{p}.start_time"),
                            "start_time и end_time расписания не могут совпадать",
                        ));
                    }
                    _ => {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrInvalidRuleSpec,
                            format!("{p}.start_time"),
                            "некорректный формат времени расписания (ожидается HH:MM)",
                        ));
                    }
                }
            }
            (None, None) => {}
            _ => {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.start_time"),
                    "start_time и end_time расписания должны задаваться парой",
                ));
            }
        }
        out.schedules.insert(sch.id.clone(), sch.clone());
    }

    let mut group_raw: BTreeMap<&str, &ObjectGroupConfig> = BTreeMap::new();
    for g in &shared.groups {
        let p = format!("groups.{}", g.id);
        register_global_object_id(&mut out.kind_by_id, &g.id, g.kind, &p, errors);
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
    // и проверка отсутствия коллизий 32-битного суффикса имён сетов `short_stable_id8`.
    let mut seen_addr_id8: BTreeMap<String, String> = BTreeMap::new();
    for a in &shared.objects.addresses {
        let set = build_addr_set_from_object(a);
        let id8 = short_stable_id8(&a.id);
        if let Some(prev) = seen_addr_id8.insert(id8.clone(), a.id.clone())
            && prev != a.id
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                format!("objects.addresses.{}", a.id),
                format!(
                    "коллизия короткого идентификатора nft-сета ({id8}) между '{}' и '{}'",
                    prev, a.id
                ),
            ));
        }
        out.address_sets.insert(a.id.clone(), set);
    }
    for g in &shared.groups {
        if g.kind == ObjectKind::Address {
            let expanded = expand_address_group(g, &addr_raw, &group_raw, errors);
            let id8 = short_stable_id8(&g.id);
            if let Some(prev) = seen_addr_id8.insert(id8.clone(), g.id.clone())
                && prev != g.id
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrDuplicateObjectId,
                    format!("groups.{}", g.id),
                    format!(
                        "коллизия короткого идентификатора nft-сета ({id8}) между '{}' и '{}'",
                        prev, g.id
                    ),
                ));
            }
            out.address_sets.insert(g.id.clone(), expanded);
        } else if g.kind == ObjectKind::Identity {
            let mut seen_groups = BTreeSet::new();
            let mut subjects = BTreeSet::new();
            collect_identity_members(
                g,
                &ident_raw,
                &group_raw,
                &mut seen_groups,
                &mut subjects,
                1,
            );
            out.identity_sets.insert(g.id.clone(), subjects);
        }
    }

    // Сборка одиночных сервисов и разворачивание сервисных групп (ObjectKind::Service)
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
    for g in &shared.groups {
        if g.kind == ObjectKind::Service
            && let Some(expanded) = expand_service_group(g, &svc_raw, &group_raw, errors)
        {
            out.services.insert(g.id.clone(), expanded);
        } else if g.kind == ObjectKind::Domain {
            let expanded = expand_domain_group(g, &domain_raw, &group_raw);
            out.domain_sets.insert(g.id.clone(), expanded);
        } else if g.kind == ObjectKind::Url {
            let expanded = expand_url_group(g, &url_raw, &group_raw);
            out.url_sets.insert(g.id.clone(), expanded);
        }
    }

    out
}

fn expand_domain_group(
    group: &ObjectGroupConfig,
    domain_raw: &BTreeMap<&str, &DomainObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
) -> Vec<String> {
    let mut acc = BTreeSet::new();
    let mut visited = BTreeSet::new();
    collect_domain_group_members(group, domain_raw, group_raw, &mut visited, &mut acc);
    acc.into_iter().collect()
}

fn collect_domain_group_members(
    group: &ObjectGroupConfig,
    domain_raw: &BTreeMap<&str, &DomainObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    visited: &mut BTreeSet<String>,
    acc: &mut BTreeSet<String>,
) {
    if !visited.insert(group.id.clone()) {
        return;
    }
    for m in &group.members {
        if let Some(dom) = domain_raw.get(m.as_str()) {
            for d in &dom.domains {
                let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    acc.insert(norm);
                }
            }
        } else if let Some(sub) = group_raw.get(m.as_str())
            && sub.kind == ObjectKind::Domain
        {
            collect_domain_group_members(sub, domain_raw, group_raw, visited, acc);
        }
    }
}

fn expand_url_group(
    group: &ObjectGroupConfig,
    url_raw: &BTreeMap<&str, &UrlObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
) -> Vec<String> {
    let mut acc = BTreeSet::new();
    let mut visited = BTreeSet::new();
    collect_url_group_members(group, url_raw, group_raw, &mut visited, &mut acc);
    acc.into_iter().collect()
}

fn collect_url_group_members(
    group: &ObjectGroupConfig,
    url_raw: &BTreeMap<&str, &UrlObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    visited: &mut BTreeSet<String>,
    acc: &mut BTreeSet<String>,
) {
    if !visited.insert(group.id.clone()) {
        return;
    }
    for m in &group.members {
        if let Some(url) = url_raw.get(m.as_str()) {
            for pat in &url.patterns {
                let norm = pat.trim();
                if !norm.is_empty() {
                    acc.insert(norm.to_owned());
                }
            }
        } else if let Some(sub) = group_raw.get(m.as_str())
            && sub.kind == ObjectKind::Url
        {
            collect_url_group_members(sub, url_raw, group_raw, visited, acc);
        }
    }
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
            (IpAddr::V4(s4), IpAddr::V4(e4)) if s4 <= e4 => v4_ranges.push((*s4, *e4)),
            (IpAddr::V6(s6), IpAddr::V6(e6)) if s6 <= e6 => v6_ranges.push((*s6, *e6)),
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
        interval_cache: IntervalIndexCache::default(),
    }
}

fn expand_address_group(
    group: &ObjectGroupConfig,
    addr_raw: &BTreeMap<&str, &AddressObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    errors: &mut Vec<ValidationError>,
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
        interval_cache: IntervalIndexCache::default(),
    };
    let mut seen_groups = BTreeSet::new();
    collect_addr_members(
        group,
        addr_raw,
        group_raw,
        &mut seen_groups,
        &mut acc,
        1,
        errors,
    );

    // Дедуплицируем накопленные CIDR и диапазоны из вложенных групп и `tag_selector`
    acc.v4_cidrs.sort();
    acc.v4_cidrs.dedup();
    acc.v6_cidrs.sort();
    acc.v6_cidrs.dedup();
    acc.v4_ranges.sort();
    acc.v4_ranges.dedup();
    acc.v6_ranges.sort();
    acc.v6_ranges.dedup();

    let total = acc.v4_cidrs.len() + acc.v6_cidrs.len() + acc.v4_ranges.len() + acc.v6_ranges.len();
    if group.max_entries > 0 && group.max_entries <= 65_536 && total > group.max_entries {
        let p = format!("groups.{}.max_entries", group.id);
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidTagSelector,
            &p,
            format!(
                "итоговый размер группы '{}' ({total}) превышает лимит max_entries={}",
                group.id, group.max_entries
            ),
        ));
    }

    acc
}

fn apply_group_tag_selector(
    group: &ObjectGroupConfig,
    addr_raw: &BTreeMap<&str, &AddressObjectConfig>,
    acc: &mut CompiledAddressSet,
    errors: &mut Vec<ValidationError>,
    report_errors: bool,
) {
    let Some(selector) = &group.tag_selector else {
        return;
    };
    let p = format!("groups.{}.tag_selector", group.id);
    if group.max_entries == 0 || group.max_entries > 65_536 {
        if report_errors {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidTagSelector,
                &p,
                format!(
                    "max_entries ({}) для tag_selector обязан быть в диапазоне 1..=65536",
                    group.max_entries
                ),
            ));
        }
        return;
    }
    match parse_tag_selector(selector) {
        Ok(ast) => {
            let mut local_count = 0usize;
            for a in addr_raw.values() {
                if eval_tag_selector(&ast, &a.tags) {
                    let sub = build_addr_set_from_object(a);
                    local_count += sub.v4_cidrs.len()
                        + sub.v6_cidrs.len()
                        + sub.v4_ranges.len()
                        + sub.v6_ranges.len();
                    acc.v4_cidrs.extend(sub.v4_cidrs);
                    acc.v6_cidrs.extend(sub.v6_cidrs);
                    acc.v4_ranges.extend(sub.v4_ranges);
                    acc.v6_ranges.extend(sub.v6_ranges);
                    acc.dynamic_empty_ok |= sub.dynamic_empty_ok;
                }
            }
            if report_errors && local_count > group.max_entries {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidTagSelector,
                    &p,
                    format!(
                        "tag_selector '{}' вернул {local_count} элементов, что превышает лимит max_entries={}",
                        selector, group.max_entries
                    ),
                ));
            }
        }
        Err(msg) => {
            if report_errors {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidTagSelector,
                    &p,
                    msg,
                ));
            }
        }
    }
}

/// Проверяет корректность URI машинной идентичности `SPIFFE ID` (`spiffe://<trust-domain>/<path>`).
pub fn validate_spiffe_id(uri: &str) -> Result<(), String> {
    if uri.len() > 255 || !uri.is_ascii() || uri.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!(
            "некорректный SPIFFE ID '{uri}': недопустимая длина или символы"
        ));
    }
    let Some(rest) = uri.strip_prefix("spiffe://") else {
        return Err(format!(
            "SPIFFE ID '{uri}' обязан начинаться со схемы spiffe://"
        ));
    };
    let Some((domain, path)) = rest.split_once('/') else {
        return Err(format!(
            "SPIFFE ID '{uri}' обязан содержать непустой trust-domain и путь /<workload>"
        ));
    };
    if domain.is_empty()
        || !domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(format!("некорректный trust-domain '{domain}' в SPIFFE ID"));
    }
    if path.is_empty()
        || path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(format!("некорректный путь '/{path}' в SPIFFE ID '{uri}'"));
    }
    Ok(())
}

/// Детерминированный булев AST для `tag_selector` (`OR` < `AND` < `NOT`, без скобочного взрыва).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagSelectorExpr {
    /// Дизъюнкция конъюнктов (DNF-подобная структура): `c1 OR c2 OR ...`
    Or(Vec<Vec<(bool, String)>>),
}

/// Разбирает предикат `tag_selector` (`env:prod AND role:web AND NOT tier:dev`).
pub fn parse_tag_selector(input: &str) -> Result<TagSelectorExpr, String> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 64 {
        return Err(format!(
            "tag_selector обязан содержать 1..=64 токена (получено {})",
            tokens.len()
        ));
    }
    let mut or_terms: Vec<Vec<(bool, String)>> = Vec::new();
    let mut cur_and: Vec<(bool, String)> = Vec::new();
    let mut expect_atom = true;
    let mut negated = false;

    for tok in tokens {
        if expect_atom {
            if tok == "NOT" {
                if negated {
                    return Err("двойное отрицание NOT NOT запрещено в tag_selector".to_owned());
                }
                negated = true;
                continue;
            }
            if matches!(tok, "AND" | "OR") {
                return Err(format!(
                    "неожиданный оператор '{tok}' в позиции терма tag_selector"
                ));
            }
            if !tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
            {
                return Err(format!("недопустимый тег '{tok}' в tag_selector"));
            }
            cur_and.push((negated, tok.to_owned()));
            negated = false;
            expect_atom = false;
        } else if tok == "AND" {
            expect_atom = true;
        } else if tok == "OR" {
            if cur_and.is_empty() {
                return Err("пустая ветвь перед OR в tag_selector".to_owned());
            }
            or_terms.push(core::mem::take(&mut cur_and));
            expect_atom = true;
        } else {
            return Err(format!(
                "ожидался оператор AND/OR после терма, получено '{tok}'"
            ));
        }
    }

    if expect_atom || cur_and.is_empty() {
        return Err("незавершённое выражение tag_selector".to_owned());
    }
    or_terms.push(cur_and);
    Ok(TagSelectorExpr::Or(or_terms))
}

/// Вычисляет `TagSelectorExpr` на списке тегов объекта.
#[must_use]
pub fn eval_tag_selector(expr: &TagSelectorExpr, tags: &[String]) -> bool {
    let TagSelectorExpr::Or(or_terms) = expr;
    or_terms.iter().any(|and_terms| {
        and_terms.iter().all(|(neg, tag)| {
            let has = tags.iter().any(|t| t == tag);
            if *neg { !has } else { has }
        })
    })
}

fn collect_addr_members(
    group: &ObjectGroupConfig,
    addr_raw: &BTreeMap<&str, &AddressObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    seen: &mut BTreeSet<String>,
    acc: &mut CompiledAddressSet,
    depth: usize,
    errors: &mut Vec<ValidationError>,
) {
    if depth > MAX_OBJECT_GROUP_DEPTH || !seen.insert(group.id.clone()) {
        return;
    }
    // Применяем `tag_selector` на каждом уровне DAG (включая вложенные дочерние группы!).
    // Ошибки валидации `tag_selector` репортим только на корневом проходе (`depth == 1`),
    // чтобы не дублировать ошибки для одной дочерней группы при её включении в несколько родителей.
    apply_group_tag_selector(group, addr_raw, acc, errors, depth == 1);
    for m in &group.members {
        if let Some(a) = addr_raw.get(m.as_str()) {
            let sub = build_addr_set_from_object(a);
            acc.v4_cidrs.extend(sub.v4_cidrs);
            acc.v6_cidrs.extend(sub.v6_cidrs);
            acc.v4_ranges.extend(sub.v4_ranges);
            acc.v6_ranges.extend(sub.v6_ranges);
            acc.dynamic_empty_ok |= sub.dynamic_empty_ok;
        } else if let Some(g) = group_raw.get(m.as_str()) {
            collect_addr_members(g, addr_raw, group_raw, seen, acc, depth + 1, errors);
        }
    }
}

fn collect_identity_members(
    group: &ObjectGroupConfig,
    ident_raw: &BTreeMap<&str, &IdentityObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    seen: &mut BTreeSet<String>,
    acc: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > MAX_OBJECT_GROUP_DEPTH || !seen.insert(group.id.clone()) {
        return;
    }
    for m in &group.members {
        if let Some(ident) = ident_raw.get(m.as_str()) {
            acc.extend(ident.subjects.iter().cloned());
            acc.extend(ident.spiffe_ids.iter().cloned());
        } else if let Some(sub_g) = group_raw.get(m.as_str()) {
            collect_identity_members(sub_g, ident_raw, group_raw, seen, acc, depth + 1);
        }
    }
}

fn normalized_port_ranges(ranges: &[PortRange]) -> Vec<(u16, u16)> {
    let mut v: Vec<(u16, u16)> = ranges.iter().map(|r| (r.start, r.end)).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn expand_service_group(
    group: &ObjectGroupConfig,
    svc_raw: &BTreeMap<&str, &ServiceObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    errors: &mut Vec<ValidationError>,
) -> Option<CompiledService> {
    let mut seen_groups = BTreeSet::new();
    let mut members: Vec<&ServiceObjectConfig> = Vec::new();
    collect_service_members(group, svc_raw, group_raw, &mut seen_groups, &mut members, 1);
    let Some(first) = members.first() else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            format!("groups.{}", group.id),
            format!("сервисная группа '{}' не может быть пустой", group.id),
        ));
        return None;
    };
    let proto = first.protocol;
    let first_src_norm = normalized_port_ranges(&first.src_ports);
    let any_empty_dst = members.iter().any(|s| s.dst_ports.is_empty());
    let any_non_empty_dst = members.iter().any(|s| !s.dst_ports.is_empty());
    let any_empty_icmp = members.iter().any(|s| s.icmp_types.is_empty());
    let any_non_empty_icmp = members.iter().any(|s| !s.icmp_types.is_empty());

    let mut dst_ports = Vec::new();
    let mut icmp_types = Vec::new();

    for svc in &members {
        if svc.protocol != proto {
            errors.push(ValidationError::new(
                ValidationCode::ErrObjectKindMismatch,
                format!("groups.{}", group.id),
                format!(
                    "сервисная группа '{}' смешивает разные L4-протоколы ({:?} и {:?})",
                    group.id, proto, svc.protocol
                ),
            ));
            return None;
        }
        if normalized_port_ranges(&svc.src_ports) != first_src_norm {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("groups.{}", group.id),
                format!(
                    "сервисная группа '{}' смешивает различающиеся src_ports (недопустимо при плоском объединении)",
                    group.id
                ),
            ));
            return None;
        }
        dst_ports.extend(svc.dst_ports.iter().cloned());
        for &t in &svc.icmp_types {
            if !icmp_types.contains(&t) {
                icmp_types.push(t);
            }
        }
    }

    if proto_supports_ports(proto) && any_empty_dst && any_non_empty_dst {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            format!("groups.{}", group.id),
            format!(
                "сервисная группа '{}' смешивает сервисы с заданными dst_ports и без dst_ports (любой порт)",
                group.id
            ),
        ));
        return None;
    }
    if matches!(proto, L4Proto::Icmp | L4Proto::Icmpv6) && any_empty_icmp && any_non_empty_icmp {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            format!("groups.{}", group.id),
            format!(
                "сервисная группа '{}' смешивает ICMP-сервисы с заданными icmp_types и без ограничений",
                group.id
            ),
        ));
        return None;
    }

    Some(CompiledService {
        id: group.id.clone(),
        protocol: proto,
        dst_ports,
        src_ports: first.src_ports.clone(),
        icmp_types,
    })
}

fn collect_service_members<'a>(
    group: &ObjectGroupConfig,
    svc_raw: &BTreeMap<&str, &'a ServiceObjectConfig>,
    group_raw: &BTreeMap<&str, &ObjectGroupConfig>,
    seen: &mut BTreeSet<String>,
    acc: &mut Vec<&'a ServiceObjectConfig>,
    depth: usize,
) {
    if depth > MAX_OBJECT_GROUP_DEPTH || !seen.insert(group.id.clone()) {
        return;
    }
    for m in &group.members {
        if let Some(&svc) = svc_raw.get(m.as_str()) {
            acc.push(svc);
        } else if let Some(&sub_g) = group_raw.get(m.as_str()) {
            collect_service_members(sub_g, svc_raw, group_raw, seen, acc, depth + 1);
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
