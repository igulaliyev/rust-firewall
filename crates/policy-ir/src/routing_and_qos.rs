//! Кросс-валидация `P1 Enterprise`: `Multi-WAN / PBR`, `BIRD 2` (`BGP`/`OSPF`/`BFD`/`RPKI`/`RTBH`),
//! `QoS` (`CAKE` / `SLA HTB+fq_codel`), `Port Mirroring` (`SPAN`/`RSPAN`/`ERSPAN`) и `L2 Storm Control`.

use std::collections::{BTreeMap, BTreeSet};

use firewall_config::{
    FirewallConfig, MirrorDestinationKind, PbrRuleConfig, QosProfileKind, RuleAction, RuleChain,
    ZoneConfig, ZoneRole,
};
use ipnet::IpNet;

use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::CompiledNetwork;
use crate::nat_and_rules::CompiledRule;

/// Валидирует `Multi-WAN / PBR`, `BIRD 2`, `QoS`, `Port Mirroring` и `L2 Storm Control`.
pub fn validate_p1_routing_qos_and_mirroring(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    zones: &[ZoneConfig],
    rules: &[CompiledRule],
    errors: &mut Vec<ValidationError>,
) {
    let zone_roles: BTreeMap<&str, ZoneRole> =
        zones.iter().map(|z| (z.name.as_str(), z.role)).collect();

    validate_multi_wan_and_pbr(cfg, network, &zone_roles, rules, errors);
    validate_dynamic_routing_bird2(cfg, network, &zone_roles, errors);
    validate_qos(cfg, network, errors);
    validate_mirroring_and_storm_control(cfg, network, errors);
}

fn validate_multi_wan_and_pbr(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    zone_roles: &BTreeMap<&str, ZoneRole>,
    rules: &[CompiledRule],
    errors: &mut Vec<ValidationError>,
) {
    let routing = &cfg.cluster_shared.routing;
    let mut seen_gw_ids = BTreeSet::new();
    let mut seen_tables = BTreeSet::new();
    let mut seen_marks = BTreeSet::new();
    let mut gw_zone: BTreeMap<&str, Option<&str>> = BTreeMap::new();

    for gw in &routing.gateways {
        let p = format!("routing.gateways.{}", gw.id);
        if !seen_gw_ids.insert(gw.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся gateway id '{}'", gw.id),
            ));
        }
        if !(100..=199).contains(&gw.table_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                format!(
                    "table_id {} выходит за допустимый диапазон Multi-WAN 100..=199",
                    gw.table_id
                ),
            ));
        } else if !seen_tables.insert(gw.table_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                format!("дублирующийся Multi-WAN table_id {}", gw.table_id),
            ));
        }
        if gw.mark_id == 0 || gw.mark_id > 250 {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                format!(
                    "mark_id {} вне диапазона 1..=250 (0xFE зарезервирован под BLACKHOLE)",
                    gw.mark_id
                ),
            ));
        } else if !seen_marks.insert(gw.mark_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                format!("дублирующийся Multi-WAN mark_id {}", gw.mark_id),
            ));
        }
        match network.by_name.get(&gw.interface) {
            Some(iface) => {
                if iface.is_bond_slave {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrBondSlaveHasL3OrZone,
                        &p,
                        format!(
                            "gateway '{}' не может ссылаться на slave-порт bond '{}'",
                            gw.id, gw.interface
                        ),
                    ));
                }
                gw_zone.insert(gw.id.as_str(), iface.zone.as_deref());
            }
            None => errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!("интерфейс шлюза '{}' не найден", gw.interface),
            )),
        }
    }

    let mut group_zones: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for grp in &routing.gateway_groups {
        let p = format!("routing.gateway_groups.{}", grp.id);
        if grp.members.is_empty() {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                "gateway_group не может быть пустой",
            ));
        }
        let mut has_external = false;
        let mut has_external_dedicated = false;
        let mut zones_in_grp = BTreeSet::new();
        for m in &grp.members {
            let Some(z_opt) = gw_zone.get(m.gateway.as_str()) else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidMultiWanSpec,
                    &p,
                    format!("gateway '{}' не найден в routing.gateways", m.gateway),
                ));
                continue;
            };
            if let Some(z) = z_opt {
                zones_in_grp.insert(*z);
                match zone_roles.get(z).copied() {
                    Some(ZoneRole::External) => has_external = true,
                    Some(ZoneRole::ExternalDedicated) => has_external_dedicated = true,
                    _ => {}
                }
            }
        }
        if !grp.allow_cross_zone_failover && has_external_dedicated && has_external {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                "запрещено смешивать external_dedicated и external шлюзы в одной gateway_group без allow_cross_zone_failover=true",
            ));
        }
        group_zones.insert(grp.id.as_str(), zones_in_grp);
    }

    // Проверка PBR-правил: существование зоны/группы, затенение и связность с FORWARD ACL
    let mut seen_pbr_ids = BTreeSet::new();
    let mut seen_pbr: Vec<&PbrRuleConfig> = Vec::new();
    for rule in &routing.pbr_rules {
        let p = format!("routing.pbr_rules.{}", rule.id);
        if !seen_pbr_ids.insert(rule.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся идентификатор PBR '{}'", rule.id),
            ));
        }
        if !rule.enabled {
            continue;
        }
        if !zone_roles.contains_key(rule.ingress_zone.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &p,
                format!(
                    "PBR ссылается на несуществующую зону '{}'",
                    rule.ingress_zone
                ),
            ));
        }
        let Some(target_egress_zones) = group_zones.get(rule.target_group.as_str()) else {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidMultiWanSpec,
                &p,
                format!(
                    "PBR ссылается на несуществующую gateway_group '{}'",
                    rule.target_group
                ),
            ));
            continue;
        };

        // Проверка полного затенения предыдущим PBR-правилом
        for prev in &seen_pbr {
            if pbr_shadows(prev, rule) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrPbrShadowedOrDisconnected,
                    &p,
                    format!(
                        "PBR-правило '{}' полностью затенено предыдущим правилом '{}'",
                        rule.id, prev.id
                    ),
                ));
                break;
            }
        }
        seen_pbr.push(rule);

        // Кросс-валидация PBR <-> FORWARD ACL: должно существовать разрешающее правило в целевую зону
        if !target_egress_zones.is_empty() {
            let has_acl = rules.iter().any(|r| {
                r.chain == RuleChain::Forward
                    && r.action == RuleAction::Allow
                    && r.family == rule.family
                    && r.ingress_zone == rule.ingress_zone
                    && target_egress_zones.contains(r.egress_zone.as_str())
            });
            if !has_acl {
                errors.push(ValidationError::new(
                    ValidationCode::ErrPbrShadowedOrDisconnected,
                    &p,
                    format!(
                        "PBR '{}' направляет трафик из '{}' в '{}', но отсутствует разрешающее FORWARD ACL правило",
                        rule.id, rule.ingress_zone, rule.target_group
                    ),
                ));
            }
        }
    }
}

fn pbr_shadows(earlier: &PbrRuleConfig, later: &PbrRuleConfig) -> bool {
    if earlier.family != later.family || earlier.ingress_zone != later.ingress_zone {
        return false;
    }
    let src_cov = match (earlier.source_cidr, later.source_cidr) {
        (None, _) => true,
        (Some(a), Some(b)) => cidr_contains_net(a, b),
        (Some(_), None) => false,
    };
    let dst_cov = match (earlier.destination_cidr, later.destination_cidr) {
        (None, _) => true,
        (Some(a), Some(b)) => cidr_contains_net(a, b),
        (Some(_), None) => false,
    };
    let proto_cov = earlier.protocol.is_none() || earlier.protocol == later.protocol;
    let ports_cov = earlier.destination_ports.is_empty()
        || earlier.destination_ports == later.destination_ports;
    src_cov && dst_cov && proto_cov && ports_cov
}

fn cidr_contains_net(outer: IpNet, inner: IpNet) -> bool {
    match (outer, inner) {
        (IpNet::V4(o), IpNet::V4(i)) => {
            o.prefix_len() <= i.prefix_len() && o.contains(&i.network())
        }
        (IpNet::V6(o), IpNet::V6(i)) => {
            o.prefix_len() <= i.prefix_len() && o.contains(&i.network())
        }
        _ => false,
    }
}

fn validate_dynamic_routing_bird2(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    zone_roles: &BTreeMap<&str, ZoneRole>,
    errors: &mut Vec<ValidationError>,
) {
    let Some(dyn_cfg) = &cfg.cluster_shared.dynamic_routing else {
        return;
    };

    let prefix_lists: BTreeSet<&str> = dyn_cfg
        .prefix_lists
        .iter()
        .map(|pl| pl.name.as_str())
        .collect();
    for pl in &dyn_cfg.prefix_lists {
        for entry in &pl.entries {
            let p = format!("dynamic_routing.prefix_lists.{}.seq_{}", pl.name, entry.seq);
            let (family_ok, max_len) = match (pl.family, entry.cidr) {
                (firewall_config::AddressFamily::Ipv4, IpNet::V4(_)) => (true, 32u8),
                (firewall_config::AddressFamily::Ipv6, IpNet::V6(_)) => (true, 128u8),
                (_, IpNet::V4(_)) => (false, 32u8),
                (_, IpNet::V6(_)) => (false, 128u8),
            };
            if !family_ok {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    &p,
                    format!(
                        "семейство префикса {} не совпадает с семейством {:?} prefix_list '{}'",
                        entry.cidr, pl.family, pl.name
                    ),
                ));
            }
            if entry.cidr != entry.cidr.trunc() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    &p,
                    format!(
                        "префикс {} в prefix_list '{}' содержит ненулевые биты хоста (ожидался {})",
                        entry.cidr,
                        pl.name,
                        entry.cidr.trunc()
                    ),
                ));
            }
            let base_len = entry.cidr.prefix_len();
            let ge = entry.ge.unwrap_or(base_len);
            let le = entry.le.unwrap_or(max_len);
            if ge < base_len || le > max_len || ge > le {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    &p,
                    format!(
                        "некорректный диапазон ge={ge}/le={le} для префикса {} в prefix_list '{}'",
                        entry.cidr, pl.name
                    ),
                ));
            }
        }
    }
    let bfd_profiles: BTreeSet<&str> = dyn_cfg
        .bfd_profiles
        .iter()
        .map(|b| b.name.as_str())
        .collect();

    if dyn_cfg.rpki.enabled {
        for v in &dyn_cfg.rpki.validators {
            if v.vrf != "vrf-mgmt" {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    "dynamic_routing.rpki",
                    format!(
                        "RPKI-RTR валидатор '{}' обязан работать строго через vrf-mgmt (получено '{}')",
                        v.address, v.vrf
                    ),
                ));
            }
        }
    }

    // Защищённый список IP для Policy Guard (RTBH / FlowSpec никогда не блокируют mgmt/telemetry/HA/peers/allowlist)
    let mut protected_ips: Vec<IpNet> = cfg.cluster_shared.ti_and_dns.never_block_allowlist.clone();
    for iface in network.by_name.values() {
        let is_protected_iface = matches!(
            iface.master_vrf.as_deref(),
            Some("vrf-mgmt") | Some("vrf-telemetry")
        ) || iface.name == cfg.cluster_shared.ha.sync_interface;
        if is_protected_iface {
            protected_ips.extend(iface.node_addresses.iter().copied());
        }
    }

    if dyn_cfg.bgp.enabled {
        if dyn_cfg.bgp.local_as == 0 {
            errors.push(ValidationError::new(
                ValidationCode::ErrBird2PolicyViolation,
                "dynamic_routing.bgp.local_as",
                "local_as BGP не может быть равен 0",
            ));
        }

        let mut seen_bgp_ids = BTreeSet::new();
        for n in &dyn_cfg.bgp.neighbors {
            let p = format!("dynamic_routing.bgp.neighbors.{}", n.id);
            if !seen_bgp_ids.insert(n.id.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrDuplicateObjectId,
                    &p,
                    format!("дублирующийся идентификатор BGP-соседа '{}'", n.id),
                ));
            }
            if !n.enabled {
                continue;
            }
            if !network.by_name.contains_key(&n.interface) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &p,
                    format!("интерфейс BGP-соседа '{}' не найден", n.interface),
                ));
            }
            if let Some(bfd) = &n.bfd_profile
                && !bfd_profiles.contains(bfd.as_str())
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    &p,
                    format!("BFD-профиль '{bfd}' не найден"),
                ));
            }
            let is_ebgp = n.remote_as != dyn_cfg.bgp.local_as;
            if is_ebgp && dyn_cfg.bgp.ebgp_requires_policy {
                // RFC 8212 + RFC 9234 OTC + max_prefix обязательны для eBGP!
                if n.import_policy
                    .as_deref()
                    .is_none_or(|pl| !prefix_lists.contains(pl))
                    || n.export_policy
                        .as_deref()
                        .is_none_or(|pl| !prefix_lists.contains(pl))
                {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrBird2PolicyViolation,
                        &p,
                        "RFC 8212: для eBGP-соседа обязательны валидные import_policy и export_policy",
                    ));
                }
                if n.bgp_role.is_none() {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrBird2PolicyViolation,
                        &p,
                        "RFC 9234 (OTC): для eBGP-соседа обязателен явный bgp_role (customer/provider/peer)",
                    ));
                }
                if n.max_prefix.as_ref().is_none_or(|m| m.limit == 0) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrBird2PolicyViolation,
                        &p,
                        "для eBGP-соседа обязателен ненулевой max_prefix (защита от OOM/Full View)",
                    ));
                }
            }
            protected_ips.push(IpNet::from(n.peer_ip));
        }

        // Policy Guard: RTBH префиксы обязаны быть каноничными и не имеют права перекрывать protected_ips
        for rtbh in &dyn_cfg.bgp.rtbh_prefixes {
            if *rtbh != rtbh.trunc() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBird2PolicyViolation,
                    "dynamic_routing.bgp.rtbh_prefixes",
                    format!(
                        "RTBH-префикс {rtbh} содержит ненулевые биты хоста (ожидался {})",
                        rtbh.trunc()
                    ),
                ));
            }
            for prot in &protected_ips {
                if nets_overlap(*rtbh, *prot) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrBird2PolicyViolation,
                        "dynamic_routing.bgp.rtbh_prefixes",
                        format!(
                            "RTBH-анонс {rtbh} конфликтует с защищённым диапазоном {prot} (Never-Block / VRF / HA / BGP peer)"
                        ),
                    ));
                }
            }
        }
    }

    if dyn_cfg.ospf.enabled {
        for area in &dyn_cfg.ospf.areas {
            for oif in &area.interfaces {
                let p = format!("dynamic_routing.ospf.areas.{}.{}", area.id, oif.name);
                let Some(iface) = network.by_name.get(&oif.name) else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInterfaceNotFound,
                        &p,
                        format!("OSPF-интерфейс '{}' не найден", oif.name),
                    ));
                    continue;
                };
                if !oif.passive {
                    let is_client_vlan = iface
                        .zone
                        .as_deref()
                        .and_then(|z| zone_roles.get(z).copied())
                        .is_some_and(|r| matches!(r, ZoneRole::Guest));
                    if is_client_vlan || iface.ipv6_ra_server {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrBird2PolicyViolation,
                            &p,
                            format!(
                                "запрещён активный OSPF Hello на клиентском интерфейсе '{}' (установите passive=true)",
                                oif.name
                            ),
                        ));
                    }
                }
            }
        }
    }
}

fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        (IpNet::V6(x), IpNet::V6(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        _ => false,
    }
}

fn validate_qos(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    for q in &cfg.cluster_shared.qos.interfaces {
        let p = format!("qos.interfaces.{}", q.interface);
        if !network.by_name.contains_key(&q.interface) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!(
                    "QoS ссылается на несуществующий интерфейс '{}'",
                    q.interface
                ),
            ));
        }
        if q.egress_kbps == 0 {
            errors.push(ValidationError::new(
                ValidationCode::ErrQosBandwidthExceeded,
                &p,
                "egress_kbps QoS обязан быть > 0",
            ));
        }
        if q.profile == QosProfileKind::SlaHierarchical {
            if q.sla_classes.is_empty() || q.sla_classes.len() > 8 {
                errors.push(ValidationError::new(
                    ValidationCode::ErrQosBandwidthExceeded,
                    &p,
                    format!(
                        "sla_hierarchical поддерживает 1..=8 фиксированных классов HTB, получено {}",
                        q.sla_classes.len()
                    ),
                ));
            }
            let mut sum_cir: u64 = 0;
            for cls in &q.sla_classes {
                if cls.cir_kbps > cls.pir_kbps || cls.pir_kbps > q.egress_kbps {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrQosBandwidthExceeded,
                        &p,
                        format!(
                            "класс QoS '{}': нарушен инвариант CIR({}) <= PIR({}) <= link({})",
                            cls.name, cls.cir_kbps, cls.pir_kbps, q.egress_kbps
                        ),
                    ));
                }
                sum_cir = sum_cir.saturating_add(u64::from(cls.cir_kbps));
            }
            if sum_cir > u64::from(q.egress_kbps) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrQosBandwidthExceeded,
                    &p,
                    format!(
                        "sum(CIR) = {sum_cir} кбит/с превышает egress_kbps = {} кбит/с",
                        q.egress_kbps
                    ),
                ));
            }
        }
    }
}

fn validate_mirroring_and_storm_control(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    let mirroring = &cfg.cluster_shared.mirroring;
    let mut forbidden_sources: BTreeSet<String> = BTreeSet::new();
    let mut dst_by_id = BTreeMap::new();

    for dst in &mirroring.destinations {
        let p = format!("mirroring.destinations.{}", dst.id);
        dst_by_id.insert(dst.id.as_str(), dst);
        match dst.kind {
            MirrorDestinationKind::MirrorPort => {
                let Some(ifname) = &dst.interface else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrMirrorLoopOrForbidden,
                        &p,
                        "для mirror_port обязателен interface",
                    ));
                    continue;
                };
                forbidden_sources.insert(ifname.clone());
                if let Some(iface) = network.by_name.get(ifname)
                    && (iface.zone.is_some()
                        || !iface.node_addresses.is_empty()
                        || !iface.floating_vips.is_empty()
                        || iface.is_bond_slave)
                {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrMirrorLoopOrForbidden,
                        &p,
                        format!(
                            "mirror_port '{ifname}' обязан быть TX-only без IP, зоны и участия в bond"
                        ),
                    ));
                }
            }
            MirrorDestinationKind::MirrorVlan => {
                if let Some(parent) = &dst.parent
                    && let Some(vid) = dst.vlan_id
                {
                    forbidden_sources.insert(format!("{parent}.{vid}"));
                } else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrMirrorLoopOrForbidden,
                        &p,
                        "для mirror_vlan обязательны parent и vlan_id",
                    ));
                }
            }
            MirrorDestinationKind::Erspan => {
                let Some(ersp) = &dst.erspan else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrMirrorLoopOrForbidden,
                        &p,
                        "для erspan обязательна секция erspan",
                    ));
                    continue;
                };
                forbidden_sources.insert(ersp.egress_interface.clone());
                // Защита от петли через underlay WireGuard-туннеля (IFACE-06)!
                if let Some(egress_iface) = network.by_name.get(&ersp.egress_interface)
                    && let Some(wg) = &egress_iface.wireguard
                    && let Some(underlay) = &wg.egress_wan_interface
                {
                    forbidden_sources.insert(underlay.clone());
                }
            }
        }
    }

    for sess in &mirroring.sessions {
        let p = format!("mirroring.sessions.{}", sess.id);
        if !dst_by_id.contains_key(sess.destination.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrMirrorLoopOrForbidden,
                &p,
                format!("назначение зеркала '{}' не найдено", sess.destination),
            ));
        }
        for src in &sess.sources {
            if src.interface.starts_with("ifb") {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMirrorLoopOrForbidden,
                    &p,
                    format!(
                        "виртуальный интерфейс '{}' запрещено указывать как источник зеркалирования",
                        src.interface
                    ),
                ));
            }
            if forbidden_sources.contains(&src.interface) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMirrorLoopOrForbidden,
                    &p,
                    format!(
                        "петля самозеркалирования (IFACE-06): интерфейс '{}' является выходом/underlay зеркала",
                        src.interface
                    ),
                ));
            }
            if cfg.cluster_shared.flowtable.enabled
                && cfg.cluster_shared.flowtable.hw_offload
                && cfg
                    .cluster_shared
                    .flowtable
                    .devices
                    .iter()
                    .any(|d| d == &src.interface)
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMirrorLoopOrForbidden,
                    &p,
                    format!(
                        "конфликт: аппаратный flowtable hw_offload несовместим с Port Mirroring на '{}'",
                        src.interface
                    ),
                ));
            }
        }
    }

    for sc in &cfg.cluster_shared.l2_storm_control.interfaces {
        if !network.by_name.contains_key(&sc.interface) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                format!("l2_storm_control.{}", sc.interface),
                format!("интерфейс Storm Control '{}' не найден", sc.interface),
            ));
        }
    }
}
