//! Кросс-валидация зон, NAT (`dnat_ref` / `1:1` / `SNAT` / `Hairpin`), правил `FORWARD/INPUT/OUTPUT`
//! и политики управления (`management_auth`: запрет однофакторных паролей и `ERR_SELF_LOCKOUT_CIDR`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use firewall_config::{
    AddressFamily, DnatRuleConfig, EndpointMatch, FirewallConfig, L4Proto, NatMode, ObjectKind,
    PortRange, RevokeMode, RuleAction, RuleChain, SnatRuleConfig, SynProtectionMode,
    WebAuthProfile, ZoneConfig,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::ct_label::{CtRuleLabel, RuleGenSnapshot, deterministic_rule_uid};
use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::CompiledNetwork;
use crate::object_dag::CompiledObjects;

/// Компиляционный контекст: IP текущей административной сессии и предыдущий `PolicyIr`.
#[derive(Clone, Debug, Default)]
pub struct CompileContext {
    /// Исходный IP администратора, выполняющего коммит (для проверки `ERR_SELF_LOCKOUT_CIDR`).
    pub active_admin_source_ip: Option<IpAddr>,
    /// Карта предыдущих поколений правил `rule_id -> (semantics_digest, rule_gen)` для `CtRuleLabel`.
    pub previous_rule_gens: BTreeMap<String, (String, u32)>,
}

/// Нормализованное правило `PolicyIr` с привязанным `CtRuleLabel` и разрешёнными ссылками.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledRule {
    pub id: String,
    pub ct_label: CtRuleLabel,
    pub chain: RuleChain,
    pub family: AddressFamily,
    pub ingress_zone: String,
    pub ingress_interface: Option<String>,
    pub egress_zone: String,
    pub egress_interface: Option<String>,
    pub nat_mode: NatMode,
    pub dnat_ref: Option<String>,
    pub source: EndpointMatch,
    pub destination: EndpointMatch,
    pub destination_ipv6_suffix: Option<std::net::Ipv6Addr>,
    pub prefix_from_interface: Option<String>,
    pub protocol: Option<L4Proto>,
    pub destination_ports: Vec<PortRange>,
    pub synproxy_enabled: bool,
    pub action: RuleAction,
    pub ips_profile: Option<String>,
    pub schedule_active: bool,
    pub revoke_mode: RevokeMode,
    pub log_enabled: bool,
    pub semantics_digest: String,
}

impl CompiledRule {
    /// Возвращает снимок поколения для планировщика отзыва `compute_revocation_plan`.
    #[must_use]
    pub fn to_gen_snapshot(&self) -> RuleGenSnapshot {
        RuleGenSnapshot {
            rule_id: self.id.clone(),
            label: self.ct_label,
            semantics_digest: self.semantics_digest.clone(),
            immediate_revoke: self.revoke_mode == RevokeMode::Immediate,
            schedule_active: self.schedule_active,
        }
    }
}

/// Проверяет зоны, NAT, правила и параметры управления, формируя нормализованный набор правил.
pub fn validate_and_compile_policy_rules(
    cfg: &FirewallConfig,
    net: &CompiledNetwork,
    objs: &mut CompiledObjects,
    ctx: &CompileContext,
    errors: &mut Vec<ValidationError>,
) -> (
    Vec<ZoneConfig>,
    BTreeMap<String, DnatRuleConfig>,
    Vec<SnatRuleConfig>,
    Vec<CompiledRule>,
) {
    let mut zones_by_name = BTreeMap::new();
    for z in &cfg.cluster_shared.zones {
        if !z.default_intra_zone_deny {
            errors.push(ValidationError::new(
                ValidationCode::ErrIntraZoneAllowForbidden,
                format!("zones.{}.default_intra_zone_deny", z.name),
                "внутризонный трафик обязан быть закрыт по умолчанию (default_intra_zone_deny = true)",
            ));
        }
        zones_by_name.insert(z.name.clone(), z.clone());
    }

    let dnat_map = validate_nat(cfg, net, &zones_by_name, errors);
    validate_management_auth(cfg, ctx, errors);

    let mut seen_rule_ids = BTreeSet::new();
    let mut compiled_rules = Vec::with_capacity(cfg.cluster_shared.rules.len());

    for r in &cfg.cluster_shared.rules {
        let rp = format!("rules.{}", r.id);
        if !seen_rule_ids.insert(r.id.clone()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateRuleId,
                &rp,
                format!("дублирующийся идентификатор правила '{}'", r.id),
            ));
            continue;
        }

        // Проверка зон и привязанных интерфейсов
        if !zones_by_name.contains_key(&r.ingress_zone) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &rp,
                format!("входная зона '{}' не объявлена", r.ingress_zone),
            ));
        }
        if !zones_by_name.contains_key(&r.egress_zone) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &rp,
                format!("выходная зона '{}' не объявлена", r.egress_zone),
            ));
        }
        validate_iface_in_zone(
            r.ingress_interface.as_deref(),
            &r.ingress_zone,
            net,
            &format!("{rp}.ingress_interface"),
            errors,
        );
        validate_iface_in_zone(
            r.egress_interface.as_deref(),
            &r.egress_zone,
            net,
            &format!("{rp}.egress_interface"),
            errors,
        );

        // Проверка эндпоинтов и границ OSI (`urls` запрещён в L3/L4, `!empty` запрещён, family изоляция)
        validate_endpoint(&r.source, r.family, &rp, "source", objs, errors);
        validate_endpoint(&r.destination, r.family, &rp, "destination", objs, errors);

        // Проверка портов без протокола (RULE-08)
        let (resolved_proto, resolved_ports) = resolve_protocol_and_ports(r, &rp, objs, errors);

        // Проверка привязки dnat_ref ↔ nat.dnat ↔ egress_zone (RULE-07)
        if r.nat_mode == NatMode::Dnat {
            match &r.dnat_ref {
                None => errors.push(ValidationError::new(
                    ValidationCode::ErrDnatNotFound,
                    &rp,
                    "при nat_mode: dnat обязательно указание dnat_ref",
                )),
                Some(ref_id) => {
                    if let Some(dnat) = dnat_map.get(ref_id) {
                        if dnat.family != r.family {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrDnatRouteMismatch,
                                &rp,
                                "семейство адресов правила не совпадает с dnat_ref",
                            ));
                        }
                        if let Some(egress_if) = &r.egress_interface
                            && let Some(route_iface) =
                                resolve_egress_interface_for_ip(dnat.translate_to, net)
                            && route_iface != *egress_if
                        {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrDnatRouteMismatch,
                                &rp,
                                format!(
                                    "translate_to ({}) маршрутизируется через '{route_iface}', а не '{egress_if}'",
                                    dnat.translate_to
                                ),
                            ));
                        }
                    } else {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrDnatNotFound,
                            &rp,
                            format!("объект dnat_ref '{ref_id}' не найден"),
                        ));
                    }
                }
            }
        }

        // Жёсткий запрет synproxy на FORWARD при nat_mode: dnat или ips_profile != none (RULE-07, IPS-05)
        let synproxy_enabled = r.syn_protection.mode == SynProtectionMode::Synproxy;
        if synproxy_enabled && r.chain == RuleChain::Forward {
            let has_ips = matches!(r.ips_profile.as_deref(), Some(p) if p != "none");
            if r.nat_mode == NatMode::Dnat || has_ips {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSynproxyForbidden,
                    format!("{rp}.syn_protection"),
                    "synproxy на FORWARD запрещён при nat_mode: dnat или активном ips_profile (ломает conntrack/ct state new)",
                ));
            }
        }

        // Расписание
        let schedule_active = if let Some(sch_id) = &r.schedule_ref {
            objs.in_use_refs
                .entry(sch_id.clone())
                .or_default()
                .push(format!("rule:{}", r.id));
            if let Some(sch) = objs.schedules.get(sch_id) {
                sch.active
            } else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrObjectNotFound,
                    format!("{rp}.schedule_ref"),
                    format!("расписание '{sch_id}' не найдено"),
                ));
                false
            }
        } else {
            true
        };

        let semantics_digest = compute_rule_semantics_digest(r, &resolved_ports);
        let uid = r.uid.unwrap_or_else(|| deterministic_rule_uid(&r.id));
        let rule_gen = match ctx.previous_rule_gens.get(&r.id) {
            Some((prev_digest, prev_gen)) if prev_digest == &semantics_digest => *prev_gen,
            Some((_, prev_gen)) => prev_gen.saturating_add(1),
            None => 1,
        };

        compiled_rules.push(CompiledRule {
            id: r.id.clone(),
            ct_label: CtRuleLabel::new(uid, rule_gen),
            chain: r.chain,
            family: r.family,
            ingress_zone: r.ingress_zone.clone(),
            ingress_interface: r.ingress_interface.clone(),
            egress_zone: r.egress_zone.clone(),
            egress_interface: r.egress_interface.clone(),
            nat_mode: r.nat_mode,
            dnat_ref: r.dnat_ref.clone(),
            source: r.source.clone(),
            destination: r.destination.clone(),
            destination_ipv6_suffix: r.destination_ipv6_suffix,
            prefix_from_interface: r.prefix_from_interface.clone(),
            protocol: resolved_proto,
            destination_ports: resolved_ports,
            synproxy_enabled,
            action: r.action,
            ips_profile: r.ips_profile.clone(),
            schedule_active,
            revoke_mode: r.revoke_mode,
            log_enabled: r.log_enabled,
            semantics_digest,
        });
    }

    (
        cfg.cluster_shared.zones.clone(),
        dnat_map,
        cfg.cluster_shared.nat.snat.clone(),
        compiled_rules,
    )
}

fn validate_nat(
    cfg: &FirewallConfig,
    net: &CompiledNetwork,
    zones: &BTreeMap<String, ZoneConfig>,
    errors: &mut Vec<ValidationError>,
) -> BTreeMap<String, DnatRuleConfig> {
    let mut dnat_map = BTreeMap::new();

    for d in &cfg.cluster_shared.nat.dnat {
        let p = format!("nat.dnat.{}", d.id);
        if !zones.contains_key(&d.ingress_zone) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &p,
                format!("входная зона DNAT '{}' не найдена", d.ingress_zone),
            ));
        }

        // Проверка HA-владения внешним адресом (IFACE-07): в HA node_addresses запрещены для DNAT!
        if let firewall_config::ExternalDestSelector::Cidr(ext_cidr) = &d.original_destination {
            check_external_ip_ownership(
                ext_cidr.addr(),
                cfg.node_local.ha_enabled,
                net,
                &p,
                errors,
            );
        }

        // Проверка согласованности translate_to с внутренней сетью интерфейса
        if resolve_egress_interface_for_ip(d.translate_to, net).is_none() {
            errors.push(ValidationError::new(
                ValidationCode::ErrDnatRouteMismatch,
                &p,
                format!(
                    "целевой адрес translate_to={} не принадлежит подсети ни одного локального интерфейса или маршрута",
                    d.translate_to
                ),
            ));
        }

        for hz in &d.hairpin.zones {
            if !zones.contains_key(hz) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrZoneNotFound,
                    format!("{p}.hairpin.zones"),
                    format!("зона hairpin '{hz}' не найдена"),
                ));
            }
        }

        dnat_map.insert(d.id.clone(), d.clone());
    }

    for b in &cfg.cluster_shared.nat.one_to_one {
        let p = format!("nat.one_to_one.{}", b.id);
        if !net.by_name.contains_key(&b.external_interface) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!("интерфейс 1:1 NAT '{}' не найден", b.external_interface),
            ));
        }
        check_external_ip_ownership(b.external_ip, cfg.node_local.ha_enabled, net, &p, errors);
    }

    dnat_map
}

fn check_external_ip_ownership(
    ip: IpAddr,
    ha_enabled: bool,
    net: &CompiledNetwork,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    let in_pool = net.routed_nat_pool_cidrs.iter().any(|c| c.contains(&ip));
    let in_vip = net
        .ordered_interfaces
        .iter()
        .flat_map(|i| i.floating_vips.iter())
        .any(|v| v.address.addr() == ip);
    let in_node_addr = net
        .ordered_interfaces
        .iter()
        .flat_map(|i| i.node_addresses.iter())
        .any(|a| a.addr() == ip);

    if ha_enabled && in_node_addr && !in_vip && !in_pool {
        errors.push(ValidationError::new(
            ValidationCode::ErrHaNodeAddressForbidden,
            path,
            format!(
                "в кластерном режиме HA запрещено привязывать NAT к node_address {ip} (используйте floating_vips или routed_nat_pools)"
            ),
        ));
        return;
    }

    if !in_pool && !in_vip && !in_node_addr {
        errors.push(ValidationError::new(
            ValidationCode::ErrDnatPoolOwnership,
            path,
            format!(
                "внешний адрес {ip} не принадлежит ни одному интерфейсу, floating_vip или routed_nat_pool"
            ),
        ));
    }
}

fn resolve_egress_interface_for_ip(ip: IpAddr, net: &CompiledNetwork) -> Option<String> {
    for iface in &net.ordered_interfaces {
        if iface.untagged_trunk || iface.master_vrf.as_deref() == Some("vrf-mgmt") {
            continue;
        }
        for net_addr in iface
            .node_addresses
            .iter()
            .chain(iface.floating_vips.iter().map(|v| &v.address))
        {
            if net_addr.contains(&ip) {
                return Some(iface.name.clone());
            }
        }
    }
    let mut best: Option<(u8, u32, String)> = None;
    for r in &net.routes {
        if r.is_blackhole || r.table_id != 254 {
            continue;
        }
        if r.destination.contains(&ip)
            && let Some(iface_name) = &r.interface
        {
            let prefix = r.destination.prefix_len();
            let replace = match &best {
                None => true,
                Some((bp, bm, _)) => prefix > *bp || (prefix == *bp && r.metric < *bm),
            };
            if replace {
                best = Some((prefix, r.metric, iface_name.clone()));
            }
        }
    }
    best.map(|(_, _, iface)| iface)
}

fn validate_iface_in_zone(
    iface_opt: Option<&str>,
    zone_name: &str,
    net: &CompiledNetwork,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    let Some(iface_name) = iface_opt else {
        return;
    };
    let Some(iface) = net.by_name.get(iface_name) else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            path,
            format!("интерфейс '{iface_name}' не найден"),
        ));
        return;
    };
    if iface.untagged_trunk || iface.zone.as_deref() != Some(zone_name) {
        errors.push(ValidationError::new(
            ValidationCode::ErrZoneNotFound,
            path,
            format!(
                "интерфейс '{iface_name}' не принадлежит зоне '{zone_name}' либо является untagged_trunk"
            ),
        ));
    }
}

fn validate_endpoint(
    ep: &EndpointMatch,
    family: AddressFamily,
    rule_path: &str,
    field: &str,
    objs: &mut CompiledObjects,
    errors: &mut Vec<ValidationError>,
) {
    let p = format!("{rule_path}.{field}");
    match ep {
        EndpointMatch::Any => {}
        EndpointMatch::Cidr(cidr) => {
            let matches_family = matches!(
                (family, cidr),
                (AddressFamily::Ipv4, IpNet::V4(_)) | (AddressFamily::Ipv6, IpNet::V6(_))
            );
            if !matches_family {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    format!("CIDR {cidr} не соответствует семейству {family:?}"),
                ));
            }
        }
        EndpointMatch::ObjectRef(id) | EndpointMatch::NegatedObjectRef(id) => {
            let is_negated = matches!(ep, EndpointMatch::NegatedObjectRef(_));
            objs.in_use_refs
                .entry(id.clone())
                .or_default()
                .push(rule_path.to_owned());

            let Some(&kind) = objs.kind_by_id.get(id) else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrObjectNotFound,
                    &p,
                    format!("объект '{id}' не найден"),
                ));
                return;
            };

            match kind {
                ObjectKind::Url => {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrObjectOsiBoundary,
                        &p,
                        format!("объект класса URL ('{id}') запрещён в L3/L4 правилах"),
                    ));
                }
                ObjectKind::Address => {
                    if let Some(set) = objs.address_sets.get(id)
                        && is_negated
                        && set.is_empty_for_family(family)
                        && !set.dynamic_empty_ok
                    {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrEmptyNegation,
                            &p,
                            format!(
                                "отрицание пустого адресного объекта '!{id}' заблокировано (fail-closed RULE-06)"
                            ),
                        ));
                    }
                }
                ObjectKind::Identity => {}
                other => {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrObjectKindMismatch,
                        &p,
                        format!("недопустимый класс объекта {other:?} в поле {field}"),
                    ));
                }
            }
        }
    }
}

fn resolve_protocol_and_ports(
    rule: &firewall_config::RuleConfig,
    rp: &str,
    objs: &mut CompiledObjects,
    errors: &mut Vec<ValidationError>,
) -> (Option<L4Proto>, Vec<PortRange>) {
    if let Some(svc_id) = &rule.service_ref {
        objs.in_use_refs
            .entry(svc_id.clone())
            .or_default()
            .push(rp.to_owned());
        if let Some(svc) = objs.services.get(svc_id) {
            return (Some(svc.protocol), svc.dst_ports.clone());
        }
        errors.push(ValidationError::new(
            ValidationCode::ErrObjectNotFound,
            format!("{rp}.service_ref"),
            format!("сервисный объект '{svc_id}' не найден"),
        ));
        return (None, Vec::new());
    }

    if !rule.destination_ports.is_empty() && rule.protocol.is_none() {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            format!("{rp}.destination_ports"),
            "запрещено указывать destination_ports без явного protocol (RULE-08)",
        ));
    }

    (rule.protocol, rule.destination_ports.clone())
}

fn validate_management_auth(
    cfg: &FirewallConfig,
    ctx: &CompileContext,
    errors: &mut Vec<ValidationError>,
) {
    let auth = &cfg.cluster_shared.management_auth;
    if auth.web_portal.auth_profile == WebAuthProfile::PasswordOnlyForbidden {
        errors.push(ValidationError::new(
            ValidationCode::ErrSingleFactorForbidden,
            "management_auth.web_portal.auth_profile",
            "однофакторный парольный вход строго запрещён схемой",
        ));
    }

    if auth.web_portal.auth_profile == WebAuthProfile::StandardMfaRestrictedIp {
        for cidr in &auth.web_portal.allowed_cidrs {
            if cidr.prefix_len() == 0 {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSingleFactorForbidden,
                    "management_auth.web_portal.allowed_cidrs",
                    "при standard_mfa_restricted_ip запрещены широкие маски 0.0.0.0/0 и ::/0",
                ));
            }
        }
    }

    if auth.web_portal.enabled
        && auth.ssh.mode != firewall_config::SshMode::Disabled
        && auth.web_portal.port == auth.ssh.port
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrMgmtPortCollision,
            "management_auth.ssh.port",
            format!(
                "коллизия портов в vrf-mgmt: web_portal и ssh используют порт {}",
                auth.web_portal.port
            ),
        ));
    }

    if let Some(admin_ip) = ctx.active_admin_source_ip
        && auth.web_portal.enabled
        && !auth.web_portal.allowed_cidrs.is_empty()
        && !auth
            .web_portal
            .allowed_cidrs
            .iter()
            .any(|c| c.contains(&admin_ip))
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrSelfLockoutCidr,
            "management_auth.web_portal.allowed_cidrs",
            format!(
                "изменение отрезает текущий IP активного администратора {admin_ip} (ERR_SELF_LOCKOUT_CIDR)"
            ),
        ));
    }
}

fn compute_rule_semantics_digest(
    rule: &firewall_config::RuleConfig,
    ports: &[PortRange],
) -> String {
    format!(
        "{:?}|{:?}|{}|{:?}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        rule.chain,
        rule.family,
        rule.ingress_zone,
        rule.ingress_interface,
        rule.egress_zone,
        rule.egress_interface,
        rule.nat_mode,
        rule.dnat_ref,
        rule.source,
        rule.destination,
        rule.protocol,
        ports,
        rule.action
    )
}
