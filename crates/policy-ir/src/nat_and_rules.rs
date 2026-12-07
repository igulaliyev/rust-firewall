//! Кросс-валидация зон, NAT (`dnat_ref` / `1:1` / `SNAT` / `Hairpin`), правил `FORWARD/INPUT/OUTPUT`,
//! `sysctl` Класса C, `BackupConfig` PQC-only и политики управления (`management_auth`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use aws_lc_rs::digest;
use firewall_config::{
    AddressFamily, DnatRuleConfig, EndpointMatch, ExternalDestSelector, FirewallConfig,
    InterfaceKind, L4Proto, NatMode, ObjectKind, PortRange, RevokeMode, RuleAction, RuleChain,
    SnatMode, SnatRuleConfig, SshMode, SynProtectionMode, WebAuthProfile, ZoneConfig,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::ct_label::{CtRuleLabel, RuleGenSnapshot, deterministic_rule_uid};
use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::CompiledNetwork;
use crate::object_dag::{CompiledObjects, proto_supports_ports, validate_port_ranges};

/// Компиляционный контекст: IP текущей административной сессии, предыдущие поколения и отозванные `CtRuleLabel`.
#[derive(Clone, Debug, Default)]
pub struct CompileContext {
    /// Исходный IP администратора, выполняющего коммит (для проверки `ERR_SELF_LOCKOUT_CIDR`).
    pub active_admin_source_ip: Option<IpAddr>,
    /// Карта предыдущих поколений правил `rule_id -> (semantics_digest, rule_gen)` для `CtRuleLabel`.
    pub previous_rule_gens: BTreeMap<String, (String, u32)>,
    /// Множество уже отозванных меток `(rule_uid, rule_gen)` из `RevocationOverlayV1`.
    pub revoked_ct_labels: BTreeSet<CtRuleLabel>,
    /// Текущая отметка времени (UTC unix seconds) для вычисления временных окон расписаний (`None` = флаг `active`).
    pub eval_unix_sec: Option<u64>,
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
    #[serde(default)]
    pub src_ports: Vec<PortRange>,
    #[serde(default)]
    pub icmp_types: Vec<u8>,
    pub synproxy_enabled: bool,
    #[serde(default)]
    pub per_src_syn_rate: Option<String>,
    #[serde(default)]
    pub max_concurrent_conns: Option<u32>,
    pub action: RuleAction,
    pub ips_profile: Option<String>,
    #[serde(default)]
    pub schedule_ref: Option<String>,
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
            is_blocking: self.action != RuleAction::Allow,
        }
    }
}

/// Проверяет зоны, NAT, правила, sysctl, бэкапы и параметры управления, формируя нормализованный набор правил.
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
        if zones_by_name.insert(z.name.clone(), z.clone()).is_some() {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                format!("zones.{}", z.name),
                format!("дублирующееся имя зоны '{}'", z.name),
            ));
        }
    }

    let dnat_map = validate_nat(cfg, net, &zones_by_name, errors);
    validate_management_auth(cfg, net, ctx, errors);
    validate_sysctl_tuning(cfg, errors);
    validate_backup_config(cfg, errors);

    let mut seen_rule_ids = BTreeSet::new();
    let mut seen_rule_uids = BTreeSet::new();
    let mut compiled_rules: Vec<CompiledRule> = Vec::with_capacity(cfg.cluster_shared.rules.len());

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
        if r.uid == Some(0) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.uid"),
                "uid правила не может быть равен 0 (зарезервировано для непомеченных потоков)",
            ));
        }
        let uid = r.uid.unwrap_or_else(|| deterministic_rule_uid(&r.id));
        if !seen_rule_uids.insert(uid) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateRuleId,
                format!("{rp}.uid"),
                format!("коллизия/дубликат rule_uid {uid} для правила '{}'", r.id),
            ));
        }
        if !r.enabled {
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

        if r.destination_ipv6_suffix.is_some() && r.family != AddressFamily::Ipv6 {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.destination_ipv6_suffix"),
                "destination_ipv6_suffix допустим только для family = ipv6",
            ));
        }
        if let Some(p_iface) = &r.prefix_from_interface
            && !net.by_name.contains_key(p_iface)
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                format!("{rp}.prefix_from_interface"),
                format!("интерфейс prefix_from_interface '{p_iface}' не найден"),
            ));
        }

        // Проверка портов, протокола, src_ports и icmp_types (RULE-08)
        let (resolved_proto, resolved_ports, resolved_src_ports, resolved_icmp_types) =
            resolve_protocol_and_ports(r, &rp, objs, errors);

        if matches!(
            (resolved_proto, r.family),
            (Some(L4Proto::Icmp), AddressFamily::Ipv6)
                | (Some(L4Proto::Icmpv6), AddressFamily::Ipv4)
        ) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.protocol"),
                format!(
                    "протокол {:?} несовместим с семейством адресов {:?}",
                    resolved_proto, r.family
                ),
            ));
        }

        if let Some(rate_spec) = &r.syn_protection.per_src_syn_rate
            && !is_valid_rate_limit_spec(rate_spec)
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.syn_protection.per_src_syn_rate"),
                format!(
                    "некорректный синтаксис per_src_syn_rate '{rate_spec}' (ожидается '<N>/(second|minute|hour)')"
                ),
            ));
        }

        // Проверка привязки dnat_ref ↔ nat.dnat / nat.one_to_one ↔ egress_zone (RULE-07)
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
                    } else if let Some(nat11) = cfg
                        .cluster_shared
                        .nat
                        .one_to_one
                        .iter()
                        .find(|b| b.enabled && b.id == *ref_id)
                    {
                        if !ip_matches_family(nat11.internal_ip, r.family) {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrDnatRouteMismatch,
                                &rp,
                                "семейство адресов правила не совпадает с 1:1 NAT dnat_ref",
                            ));
                        }
                        if let Some(egress_if) = &r.egress_interface
                            && let Some(route_iface) =
                                resolve_egress_interface_for_ip(nat11.internal_ip, net)
                            && route_iface != *egress_if
                        {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrDnatRouteMismatch,
                                &rp,
                                format!(
                                    "1:1 NAT internal_ip ({}) маршрутизируется через '{route_iface}', а не '{egress_if}'",
                                    nat11.internal_ip
                                ),
                            ));
                        }
                    } else {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrDnatNotFound,
                            &rp,
                            format!(
                                "объект dnat_ref '{ref_id}' не найден или отключён (enabled: false)"
                            ),
                        ));
                    }
                }
            }
        }

        // Жёсткий запрет synproxy на OUTPUT, не-TCP, не-Allow и на FORWARD при nat_mode: dnat или ips_profile != none
        let synproxy_enabled = r.syn_protection.mode == SynProtectionMode::Synproxy;
        if synproxy_enabled {
            if r.chain == RuleChain::Output {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSynproxyForbidden,
                    format!("{rp}.syn_protection"),
                    "synproxy недопустим в цепочке OUTPUT",
                ));
            }
            if resolved_proto != Some(L4Proto::Tcp) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSynproxyForbidden,
                    format!("{rp}.syn_protection"),
                    "synproxy допустим только для TCP-правил",
                ));
            }
            if r.action != RuleAction::Allow {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSynproxyForbidden,
                    format!("{rp}.syn_protection"),
                    "synproxy допустим только для разрешающих правил (action: allow)",
                ));
            }
            if r.chain == RuleChain::Forward {
                let has_ips = matches!(r.ips_profile.as_deref(), Some(p) if p != "none");
                if r.nat_mode == NatMode::Dnat || has_ips {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrSynproxyForbidden,
                        format!("{rp}.syn_protection"),
                        "synproxy на FORWARD запрещён при nat_mode: dnat или активном ips_profile (ломает conntrack/ct state new)",
                    ));
                }
            }
        }

        // Расписание
        let schedule_active = if let Some(sch_id) = &r.schedule_ref {
            objs.in_use_refs
                .entry(sch_id.clone())
                .or_default()
                .push(format!("rule:{}", r.id));
            if let Some(sch) = objs.schedules.get(sch_id) {
                match ctx.eval_unix_sec {
                    Some(ts) => sch.is_active_at_unix(ts),
                    None => sch.active,
                }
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

        let resolved_dnat = r.dnat_ref.as_deref().and_then(|id| dnat_map.get(id));
        let resolved_one_to_one = r.dnat_ref.as_deref().and_then(|id| {
            cfg.cluster_shared
                .nat
                .one_to_one
                .iter()
                .find(|b| b.enabled && b.id == id)
        });
        let mut semantics_digest = compute_rule_semantics_digest(
            r,
            resolved_proto,
            &resolved_ports,
            &resolved_src_ports,
            &resolved_icmp_types,
            schedule_active,
            resolved_dnat,
            resolved_one_to_one,
            objs,
        );
        // Для правил `Allow` подмешиваем в `semantics_digest` отпечатки всех активных вышестоящих
        // блокирующих правил (`Deny`/`Drop`/`Reject`) с пересекающейся областью `(chain, family, zones, proto)`.
        // Вставка/изменение/активация `Deny` поверх неизменившегося `Allow` автоматически инкрементирует
        // `rule_gen` и отправляет старую метку `Allow` в `@revoked_rule_gens`, обрывая выжившие `ESTABLISHED`-потоки!
        if r.action == RuleAction::Allow {
            let overlapping_blockers: Vec<(&str, &str)> = compiled_rules
                .iter()
                .filter(|prev| {
                    prev.action != RuleAction::Allow
                        && prev.schedule_active
                        && prev.chain == r.chain
                        && prev.family == r.family
                        && zones_may_overlap(prev.chain, prev, r)
                        && protos_may_overlap(prev.protocol, resolved_proto)
                })
                .map(|prev| (prev.id.as_str(), prev.semantics_digest.as_str()))
                .collect();
            if !overlapping_blockers.is_empty() {
                let mut ctx_h = digest::Context::new(&digest::SHA256);
                feed_lp(&mut ctx_h, "FW-ALLOW-PRECEDENCE-V1");
                feed_lp(&mut ctx_h, &semantics_digest);
                for (bid, bdig) in overlapping_blockers {
                    feed_lp(&mut ctx_h, bid);
                    feed_lp(&mut ctx_h, bdig);
                }
                let d = ctx_h.finish();
                semantics_digest = format!("sha256:{}", hex::encode(d.as_ref()));
            }
        }
        let mut rule_gen = match ctx.previous_rule_gens.get(&r.id) {
            Some((prev_digest, prev_gen)) if prev_digest == &semantics_digest => *prev_gen,
            Some((_, prev_gen)) => prev_gen.saturating_add(1),
            None => 1,
        };
        while ctx
            .revoked_ct_labels
            .contains(&CtRuleLabel::new(uid, rule_gen))
        {
            rule_gen = rule_gen.saturating_add(1);
        }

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
            src_ports: resolved_src_ports,
            icmp_types: resolved_icmp_types,
            synproxy_enabled,
            per_src_syn_rate: r.syn_protection.per_src_syn_rate.clone(),
            max_concurrent_conns: r.syn_protection.max_concurrent_conns,
            action: r.action,
            ips_profile: r.ips_profile.clone(),
            schedule_ref: r.schedule_ref.clone(),
            schedule_active,
            revoke_mode: r.revoke_mode,
            log_enabled: r.log_enabled,
            semantics_digest,
        });
    }

    (
        cfg.cluster_shared.zones.clone(),
        dnat_map,
        cfg.cluster_shared
            .nat
            .snat
            .iter()
            .filter(|s| s.enabled)
            .cloned()
            .collect(),
        compiled_rules,
    )
}

fn ip_matches_family(ip: IpAddr, family: AddressFamily) -> bool {
    matches!(
        (ip, family),
        (IpAddr::V4(_), AddressFamily::Ipv4) | (IpAddr::V6(_), AddressFamily::Ipv6)
    )
}

fn net_matches_family(cidr: IpNet, family: AddressFamily) -> bool {
    matches!(
        (cidr, family),
        (IpNet::V4(_), AddressFamily::Ipv4) | (IpNet::V6(_), AddressFamily::Ipv6)
    )
}

fn validate_nat(
    cfg: &FirewallConfig,
    net: &CompiledNetwork,
    zones: &BTreeMap<String, ZoneConfig>,
    errors: &mut Vec<ValidationError>,
) -> BTreeMap<String, DnatRuleConfig> {
    let mut dnat_map = BTreeMap::new();
    let mut seen_dnat_ids = BTreeSet::new();

    for d in &cfg.cluster_shared.nat.dnat {
        let p = format!("nat.dnat.{}", d.id);
        if !seen_dnat_ids.insert(d.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся идентификатор DNAT '{}'", d.id),
            ));
        }
        if !d.enabled {
            continue;
        }
        if !zones.contains_key(&d.ingress_zone) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &p,
                format!("входная зона DNAT '{}' не найдена", d.ingress_zone),
            ));
        }
        validate_iface_in_zone(
            d.ingress_interface.as_deref(),
            &d.ingress_zone,
            net,
            &format!("{p}.ingress_interface"),
            errors,
        );
        if !proto_supports_ports(d.protocol) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &p,
                format!(
                    "DNAT требует портовый протокол (TCP/UDP/SCTP), а не {:?}",
                    d.protocol
                ),
            ));
        }
        if d.original_port == 0 || d.translate_port == 0 {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &p,
                "порты DNAT original_port и translate_port не могут быть равны 0",
            ));
        }
        if !ip_matches_family(d.translate_to, d.family) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDnatRouteMismatch,
                &p,
                format!(
                    "целевой адрес translate_to={} не соответствует семейству {:?}",
                    d.translate_to, d.family
                ),
            ));
        }

        // Проверка HA-владения внешним адресом/подсетью (IFACE-07): в HA node_addresses запрещены для NAT!
        match &d.original_destination {
            ExternalDestSelector::Cidr(ext_cidr) => {
                if !net_matches_family(*ext_cidr, d.family) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        &p,
                        format!(
                            "original_destination {} не соответствует семейству {:?}",
                            ext_cidr, d.family
                        ),
                    ));
                }
                check_external_cidr_ownership(
                    *ext_cidr,
                    cfg.node_local.ha_enabled,
                    net,
                    &p,
                    errors,
                );
            }
            ExternalDestSelector::InterfaceIp(if_name) => {
                validate_iface_in_zone(
                    Some(if_name.as_str()),
                    &d.ingress_zone,
                    net,
                    &format!("{p}.original_destination"),
                    errors,
                );
                if cfg.node_local.ha_enabled
                    && let Some(iface) = net.by_name.get(if_name)
                    && !iface
                        .floating_vips
                        .iter()
                        .any(|v| net_matches_family(v.address, d.family))
                {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrHaNodeAddressForbidden,
                        &p,
                        format!(
                            "в HA запрещено использовать InterfaceIp('{if_name}') для DNAT без floating_vips семейства {:?}",
                            d.family
                        ),
                    ));
                }
            }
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

    let mut seen_one_to_one = BTreeSet::new();
    for b in &cfg.cluster_shared.nat.one_to_one {
        let p = format!("nat.one_to_one.{}", b.id);
        if !seen_one_to_one.insert(b.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся идентификатор 1:1 NAT '{}'", b.id),
            ));
        }
        if !b.enabled {
            continue;
        }
        if !net.by_name.contains_key(&b.external_interface) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!("интерфейс 1:1 NAT '{}' не найден", b.external_interface),
            ));
        }
        let same_family = matches!(
            (b.external_ip, b.internal_ip),
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
        );
        if !same_family {
            errors.push(ValidationError::new(
                ValidationCode::ErrDnatRouteMismatch,
                &p,
                format!(
                    "несовпадение семейства IP в 1:1 NAT: external={} и internal={}",
                    b.external_ip, b.internal_ip
                ),
            ));
        }
        if resolve_egress_interface_for_ip(b.internal_ip, net).is_none() {
            errors.push(ValidationError::new(
                ValidationCode::ErrDnatRouteMismatch,
                &p,
                format!(
                    "внутренний адрес 1:1 NAT {} не маршрутизируется через локальные интерфейсы",
                    b.internal_ip
                ),
            ));
        }
        check_external_cidr_ownership(
            IpNet::from(b.external_ip),
            cfg.node_local.ha_enabled,
            net,
            &p,
            errors,
        );
    }

    // Полная валидация SNAT (зоны, интерфейс, семейство, static_source и HA node_addresses запрет!)
    let mut seen_snat = BTreeSet::new();
    for s in &cfg.cluster_shared.nat.snat {
        let p = format!("nat.snat.{}", s.id);
        if !seen_snat.insert(s.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся идентификатор SNAT '{}'", s.id),
            ));
        }
        if !s.enabled {
            continue;
        }
        for iz in &s.ingress_zones {
            if !zones.contains_key(iz) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrZoneNotFound,
                    format!("{p}.ingress_zones"),
                    format!("входная зона SNAT '{iz}' не найдена"),
                ));
            }
        }
        if !zones.contains_key(&s.egress_zone) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                format!("{p}.egress_zone"),
                format!("выходная зона SNAT '{}' не найдена", s.egress_zone),
            ));
        }
        validate_iface_in_zone(
            s.egress_interface.as_deref(),
            &s.egress_zone,
            net,
            &format!("{p}.egress_interface"),
            errors,
        );

        match s.mode {
            SnatMode::None => {}
            SnatMode::InterfaceIp => {
                if cfg.node_local.ha_enabled {
                    let has_vip = if let Some(eif) = &s.egress_interface {
                        net.by_name.get(eif).is_some_and(|i| {
                            i.floating_vips
                                .iter()
                                .any(|v| net_matches_family(v.address, s.family))
                        })
                    } else {
                        net.ordered_interfaces
                            .iter()
                            .filter(|i| i.zone.as_deref() == Some(s.egress_zone.as_str()))
                            .any(|i| {
                                i.floating_vips
                                    .iter()
                                    .any(|v| net_matches_family(v.address, s.family))
                            })
                    };
                    if !has_vip {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrHaNodeAddressForbidden,
                            &p,
                            format!(
                                "в HA запрещён SNAT InterfaceIp без floating_vips семейства {:?} на выходном интерфейсе",
                                s.family
                            ),
                        ));
                    }
                }
            }
            SnatMode::StaticIp | SnatMode::StaticPool => {
                let Some(src_cidr) = s.static_source else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        &p,
                        format!("для SNAT режима {:?} обязателен static_source", s.mode),
                    ));
                    continue;
                };
                if !net_matches_family(src_cidr, s.family) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        &p,
                        format!(
                            "SNAT static_source {src_cidr} не соответствует семейству {:?}",
                            s.family
                        ),
                    ));
                }
                check_external_cidr_ownership(src_cidr, cfg.node_local.ha_enabled, net, &p, errors);
            }
        }
    }

    dnat_map
}

fn cidr_contains_cidr(outer: IpNet, inner: IpNet) -> bool {
    match (outer, inner) {
        (IpNet::V4(o), IpNet::V4(i)) => {
            o.prefix_len() <= i.prefix_len()
                && o.contains(&i.network())
                && o.contains(&i.broadcast())
        }
        (IpNet::V6(o), IpNet::V6(i)) => {
            o.prefix_len() <= i.prefix_len()
                && o.contains(&i.network())
                && o.contains(&i.broadcast())
        }
        _ => false,
    }
}

fn is_host_cidr(cidr: IpNet) -> bool {
    match cidr {
        IpNet::V4(n) => n.prefix_len() == 32,
        IpNet::V6(n) => n.prefix_len() == 128,
    }
}

fn check_external_cidr_ownership(
    ext_cidr: IpNet,
    ha_enabled: bool,
    net: &CompiledNetwork,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    let in_pool = net
        .routed_nat_pool_cidrs
        .iter()
        .any(|&pool| cidr_contains_cidr(pool, ext_cidr));
    let is_ip_vip = |ip: IpAddr| {
        net.ordered_interfaces
            .iter()
            .flat_map(|i| i.floating_vips.iter())
            .any(|v| v.address.addr() == ip)
    };
    let is_vip_host = is_host_cidr(ext_cidr) && is_ip_vip(ext_cidr.addr());
    let is_node_host = is_host_cidr(ext_cidr)
        && net
            .ordered_interfaces
            .iter()
            .flat_map(|i| i.node_addresses.iter())
            .any(|a| a.addr() == ext_cidr.addr());

    if ha_enabled && !in_pool {
        let overlaps_non_vip_node = net
            .ordered_interfaces
            .iter()
            .flat_map(|i| i.node_addresses.iter())
            .any(|a| ext_cidr.contains(&a.addr()) && !is_ip_vip(a.addr()));
        if overlaps_non_vip_node {
            errors.push(ValidationError::new(
                ValidationCode::ErrHaNodeAddressForbidden,
                path,
                format!(
                    "в кластерном режиме HA запрещено пересечение NAT-диапазона {ext_cidr} с node_addresses (используйте floating_vips или routed_nat_pools)"
                ),
            ));
            return;
        }
    }

    if !in_pool && !is_vip_host && !is_node_host {
        errors.push(ValidationError::new(
            ValidationCode::ErrDnatPoolOwnership,
            path,
            format!(
                "внешний адрес/подсеть {ext_cidr} не принадлежит целиком ни одному routed_nat_pool, floating_vip или node_address"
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
            if !net_matches_family(*cidr, family) {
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
                ObjectKind::Identity => {
                    if is_negated {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrEmptyNegation,
                            &p,
                            format!(
                                "отрицание объекта класса Identity ('!{id}') запрещено в L3/L4 правилах"
                            ),
                        ));
                    }
                }
                ObjectKind::Domain => {
                    if is_negated {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrEmptyNegation,
                            &p,
                            format!(
                                "отрицание динамического объекта класса Domain ('!{id}') запрещено в L3/L4 правилах"
                            ),
                        ));
                    }
                }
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
) -> (Option<L4Proto>, Vec<PortRange>, Vec<PortRange>, Vec<u8>) {
    validate_port_ranges(
        &rule.destination_ports,
        &format!("{rp}.destination_ports"),
        errors,
    );

    if let Some(svc_id) = &rule.service_ref {
        if rule.protocol.is_some() || !rule.destination_ports.is_empty() {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                rp,
                "запрещено одновременно указывать service_ref и inline protocol/destination_ports",
            ));
        }
        objs.in_use_refs
            .entry(svc_id.clone())
            .or_default()
            .push(rp.to_owned());
        if let Some(svc) = objs.services.get(svc_id) {
            return (
                Some(svc.protocol),
                svc.dst_ports.clone(),
                svc.src_ports.clone(),
                svc.icmp_types.clone(),
            );
        }
        errors.push(ValidationError::new(
            ValidationCode::ErrObjectNotFound,
            format!("{rp}.service_ref"),
            format!("сервисный объект или группа '{svc_id}' не найдены"),
        ));
        return (None, Vec::new(), Vec::new(), Vec::new());
    }

    if !rule.destination_ports.is_empty() {
        match rule.protocol {
            None => errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.destination_ports"),
                "запрещено указывать destination_ports без явного protocol (RULE-08)",
            )),
            Some(proto) if !proto_supports_ports(proto) => errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("{rp}.destination_ports"),
                format!("destination_ports недопустимы для протокола {proto:?}"),
            )),
            _ => {}
        }
    }

    (
        rule.protocol,
        rule.destination_ports.clone(),
        Vec::new(),
        Vec::new(),
    )
}

fn validate_sysctl_tuning(cfg: &FirewallConfig, errors: &mut Vec<ValidationError>) {
    let t = &cfg.cluster_shared.sysctl_tuning;
    if let Some(max_ct) = t.nf_conntrack_max_override
        && !(65_536..=4_194_304).contains(&max_ct)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.nf_conntrack_max_override",
            format!("nf_conntrack_max_override={max_ct} вне безопасных границ 65536..=4194304"),
        ));
    }
    if !(300..=86_400).contains(&t.tcp_timeout_established_sec) {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.tcp_timeout_established_sec",
            format!(
                "tcp_timeout_established_sec={} вне границ 300..=86400",
                t.tcp_timeout_established_sec
            ),
        ));
    }
    if !(10..=60).contains(&t.tcp_timeout_syn_recv_sec) {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.tcp_timeout_syn_recv_sec",
            format!(
                "tcp_timeout_syn_recv_sec={} вне границ 10..=60",
                t.tcp_timeout_syn_recv_sec
            ),
        ));
    }
    if !(10..=120).contains(&t.udp_timeout_sec) {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.udp_timeout_sec",
            format!("udp_timeout_sec={} вне границ 10..=120", t.udp_timeout_sec),
        ));
    }
    if let Some(v) = t.tcp_timeout_fin_wait_sec
        && !(10..=120).contains(&v)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.tcp_timeout_fin_wait_sec",
            format!("tcp_timeout_fin_wait_sec={v} вне границ 10..=120"),
        ));
    }
    if let Some(v) = t.udp_timeout_stream_sec
        && !(30..=300).contains(&v)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.udp_timeout_stream_sec",
            format!("udp_timeout_stream_sec={v} вне границ 30..=300"),
        ));
    }
    if let Some(v) = t.icmp_timeout_sec
        && !(10..=60).contains(&v)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidSysctlTuning,
            "sysctl_tuning.icmp_timeout_sec",
            format!("icmp_timeout_sec={v} вне границ 10..=60"),
        ));
    }
}

fn validate_backup_config(cfg: &FirewallConfig, errors: &mut Vec<ValidationError>) {
    let b = &cfg.cluster_shared.backup;
    if !b.pqc_recipients_only {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidBackupConfig,
            "backup.pqc_recipients_only",
            "запрещено отключать pqc_recipients_only: DR-бэкапы обязаны использовать только age1pq1...",
        ));
    }
    if !b.recipient_public_keys.is_empty()
        && let Err(e) = firewall_crypto::parse_pqc_only_recipients(&b.recipient_public_keys)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidBackupConfig,
            "backup.recipient_public_keys",
            format!("некорректный получатель DR-бэкапа: {e}"),
        ));
    }
}

fn validate_ssh_public_key(
    key: &str,
    allow_classic_ed25519: bool,
    ssh_mode: SshMode,
) -> Result<(), &'static str> {
    if key.is_empty()
        || key.len() > 2048
        || key
            .chars()
            .any(|c| c.is_control() || matches!(c, '\n' | '\r'))
    {
        return Err("SSH-ключ содержит управляющие символы, перевод строки или пуст");
    }
    let parts: Vec<&str> = key.split_whitespace().collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(
            "SSH-ключ обязан иметь формат '<key-type> <base64-blob> [comment]' без опций authorized_keys",
        );
    }
    let key_type = parts[0];
    let blob = parts[1];
    let allow_classic = allow_classic_ed25519 && ssh_mode == SshMode::CliEnabled;
    let type_ok = match key_type {
        "sk-ssh-ed25519@openssh.com" => true,
        "ssh-ed25519" => allow_classic,
        _ => false,
    };
    if !type_ok {
        return Err(
            "допускается только аппаратный ключ sk-ssh-ed25519@openssh.com (либо ssh-ed25519 при явном cli_enabled + allow_classic_ed25519_pubkey)",
        );
    }
    if blob.len() < 32
        || !blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err("некорректный base64-блок SSH публичного ключа");
    }
    Ok(())
}

fn validate_management_auth(
    cfg: &FirewallConfig,
    net: &CompiledNetwork,
    ctx: &CompileContext,
    errors: &mut Vec<ValidationError>,
) {
    let auth = &cfg.cluster_shared.management_auth;
    if auth.listen_vrf != "in-band" {
        let valid_vrf = net
            .by_name
            .get(&auth.listen_vrf)
            .is_some_and(|i| i.kind == InterfaceKind::VrfMgmt);
        if !valid_vrf {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                "management_auth.listen_vrf",
                format!(
                    "management_auth.listen_vrf='{}' должен быть 'in-band' или существующим интерфейсом VrfMgmt",
                    auth.listen_vrf
                ),
            ));
        }
    }
    if auth.web_portal.enabled && auth.web_portal.port == 0 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            "management_auth.web_portal.port",
            "порт web_portal не может быть равен 0",
        ));
    }
    if auth.ssh.mode != SshMode::Disabled && auth.ssh.port == 0 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            "management_auth.ssh.port",
            "порт ssh не может быть равен 0",
        ));
    }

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
        && auth.ssh.mode != SshMode::Disabled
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

    let mut seen_users = BTreeSet::new();
    for user in &auth.users {
        let up = format!("management_auth.users.{}", user.id);
        if user.id.trim().is_empty() {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &up,
                "идентификатор администратора не может быть пустым",
            ));
        } else if !seen_users.insert(user.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &up,
                format!("дублирующийся идентификатор администратора '{}'", user.id),
            ));
        }
        for key in &user.ssh_public_keys {
            if let Err(reason) =
                validate_ssh_public_key(key, auth.ssh.allow_classic_ed25519_pubkey, auth.ssh.mode)
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidSshKey,
                    format!("{up}.ssh_public_keys"),
                    reason,
                ));
            }
        }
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

fn is_valid_rate_limit_spec(spec: &str) -> bool {
    let Some((num_str, unit_str)) = spec.trim().split_once('/') else {
        return false;
    };
    let Ok(rate) = num_str.trim().parse::<u64>() else {
        return false;
    };
    if rate == 0 {
        return false;
    }
    matches!(
        unit_str.trim().to_ascii_lowercase().as_str(),
        "s" | "sec"
            | "second"
            | "seconds"
            | "m"
            | "min"
            | "minute"
            | "minutes"
            | "h"
            | "hr"
            | "hour"
            | "hours"
    )
}

fn feed_lp(ctx: &mut digest::Context, field: &str) {
    let bytes = field.as_bytes();
    ctx.update(&(bytes.len() as u32).to_be_bytes());
    ctx.update(bytes);
}

fn feed_endpoint_semantics(ctx: &mut digest::Context, ep: &EndpointMatch, objs: &CompiledObjects) {
    match ep {
        EndpointMatch::Any => feed_lp(ctx, "any"),
        EndpointMatch::Cidr(c) => {
            feed_lp(ctx, "cidr");
            feed_lp(ctx, &c.to_string());
        }
        EndpointMatch::ObjectRef(id) | EndpointMatch::NegatedObjectRef(id) => {
            feed_lp(
                ctx,
                if matches!(ep, EndpointMatch::NegatedObjectRef(_)) {
                    "!ref"
                } else {
                    "ref"
                },
            );
            feed_lp(ctx, id);
            if let Some(set) = objs.address_sets.get(id) {
                feed_lp(ctx, "addr");
                feed_lp(ctx, &format!("{:?}", set.v4_cidrs));
                feed_lp(ctx, &format!("{:?}", set.v6_cidrs));
                feed_lp(ctx, &format!("{:?}", set.v4_ranges));
                feed_lp(ctx, &format!("{:?}", set.v6_ranges));
                feed_lp(ctx, if set.dynamic_empty_ok { "1" } else { "0" });
            } else if let Some(idents) = objs.identity_sets.get(id) {
                feed_lp(ctx, "identity");
                for subj in idents {
                    feed_lp(ctx, subj);
                }
            } else {
                feed_lp(ctx, "unresolved");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_rule_semantics_digest(
    rule: &firewall_config::RuleConfig,
    resolved_proto: Option<L4Proto>,
    dst_ports: &[PortRange],
    src_ports: &[PortRange],
    icmp_types: &[u8],
    schedule_active: bool,
    resolved_dnat: Option<&DnatRuleConfig>,
    resolved_one_to_one: Option<&firewall_config::OneToOneNatConfig>,
    objs: &CompiledObjects,
) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    feed_lp(&mut ctx, "FW-RULE-SEM-V2");
    feed_lp(&mut ctx, &format!("{:?}", rule.chain));
    feed_lp(&mut ctx, &format!("{:?}", rule.family));
    feed_lp(&mut ctx, &rule.ingress_zone);
    feed_lp(&mut ctx, rule.ingress_interface.as_deref().unwrap_or(""));
    feed_lp(&mut ctx, &rule.egress_zone);
    feed_lp(&mut ctx, rule.egress_interface.as_deref().unwrap_or(""));
    feed_lp(&mut ctx, &format!("{:?}", rule.nat_mode));
    feed_lp(&mut ctx, rule.dnat_ref.as_deref().unwrap_or(""));
    if let Some(dnat) = resolved_dnat {
        feed_lp(&mut ctx, "dnat-present");
        feed_lp(&mut ctx, &format!("{:?}", dnat.family));
        feed_lp(&mut ctx, &dnat.ingress_zone);
        feed_lp(&mut ctx, dnat.ingress_interface.as_deref().unwrap_or(""));
        feed_lp(&mut ctx, &format!("{:?}", dnat.original_destination));
        feed_lp(&mut ctx, &format!("{:?}", dnat.protocol));
        feed_lp(&mut ctx, &dnat.original_port.to_string());
        feed_lp(&mut ctx, &dnat.translate_to.to_string());
        feed_lp(&mut ctx, &dnat.translate_port.to_string());
        feed_lp(&mut ctx, &format!("{:?}", dnat.hairpin.cross_vlan_snat));
        feed_lp(&mut ctx, &format!("{:?}", dnat.hairpin.zones));
    } else if let Some(b) = resolved_one_to_one {
        feed_lp(&mut ctx, "nat11-present");
        feed_lp(&mut ctx, &b.external_interface);
        feed_lp(&mut ctx, &b.external_ip.to_string());
        feed_lp(&mut ctx, &b.internal_ip.to_string());
    } else {
        feed_lp(&mut ctx, "dnat-none");
    }
    feed_endpoint_semantics(&mut ctx, &rule.source, objs);
    feed_endpoint_semantics(&mut ctx, &rule.destination, objs);
    feed_lp(&mut ctx, &format!("{:?}", rule.destination_ipv6_suffix));
    feed_lp(
        &mut ctx,
        rule.prefix_from_interface.as_deref().unwrap_or(""),
    );
    feed_lp(&mut ctx, &format!("{resolved_proto:?}"));
    feed_lp(&mut ctx, &format!("{dst_ports:?}"));
    feed_lp(&mut ctx, &format!("{src_ports:?}"));
    feed_lp(&mut ctx, &format!("{icmp_types:?}"));
    feed_lp(&mut ctx, &format!("{:?}", rule.syn_protection.mode));
    feed_lp(
        &mut ctx,
        rule.syn_protection
            .per_src_syn_rate
            .as_deref()
            .unwrap_or(""),
    );
    feed_lp(
        &mut ctx,
        &format!("{:?}", rule.syn_protection.max_concurrent_conns),
    );
    feed_lp(&mut ctx, rule.ips_profile.as_deref().unwrap_or(""));
    feed_lp(&mut ctx, rule.schedule_ref.as_deref().unwrap_or(""));
    feed_lp(&mut ctx, if schedule_active { "1" } else { "0" });
    feed_lp(&mut ctx, &format!("{:?}", rule.action));
    feed_lp(&mut ctx, if rule.log_enabled { "1" } else { "0" });
    let d = ctx.finish();
    format!("sha256:{}", hex::encode(d.as_ref()))
}

fn zone_field_overlaps(a: &str, b: &str) -> bool {
    a.is_empty() || b.is_empty() || a == "any" || b == "any" || a == b
}

fn zones_may_overlap(
    chain: RuleChain,
    prev: &CompiledRule,
    curr: &firewall_config::RuleConfig,
) -> bool {
    match chain {
        RuleChain::Input => zone_field_overlaps(&prev.ingress_zone, &curr.ingress_zone),
        RuleChain::Output => zone_field_overlaps(&prev.egress_zone, &curr.egress_zone),
        RuleChain::Forward => {
            zone_field_overlaps(&prev.ingress_zone, &curr.ingress_zone)
                && zone_field_overlaps(&prev.egress_zone, &curr.egress_zone)
        }
    }
}

fn protos_may_overlap(a: Option<L4Proto>, b: Option<L4Proto>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    }
}
