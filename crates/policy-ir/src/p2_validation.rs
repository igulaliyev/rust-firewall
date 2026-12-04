//! Кросс-валидация расширений `P2`:
//! - `VLAN-aware Bridge + SVI` / `Transparent Bridge` (`IFACE-05`, `PATH-04`, `L2-01..05`);
//! - `Multi-Tenant VRF-Lite` (`vrf_id 1..=4095`, `table_id 1000..=1999`, карта `@vrf_iface_to_zone`, `inter_vrf_leaks`, `ROUTE-05`);
//! - `BGP FlowSpec RX` (`Policy Guard` + `Never-Block Allowlist`, `ROUTE-03`);
//! - `QoS HighSpeedEdt` (`QOS-04`), `eBPF XDP/RTT/pwru` (`OBS-04`, `DIAG-05`) и `RustRecursor` (`TI-03`/`TI-05`).

use std::collections::{BTreeMap, BTreeSet};

use firewall_config::{
    FirewallConfig, InterfaceKind, QosProfileKind, RuleAction, RuleChain, ZoneConfig,
};
use ipnet::IpNet;

use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::{CompiledNetwork, CompiledRoute};
use crate::nat_and_rules::CompiledRule;

/// Результат кросс-валидации `P2`: карта `@vrf_iface_to_zone` (slave + master) и скомпилированные меж-VRF маршруты.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledP2Validation {
    pub vrf_iface_to_zone: BTreeMap<String, u16>,
    pub inter_vrf_routes: Vec<CompiledRoute>,
}

/// Проверяет корректность канонического MAC-адреса `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let mut parts = s.split(':');
    let mut out = [0u8; 6];
    for slot in &mut out {
        let hex_byte = parts.next()?;
        if hex_byte.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(hex_byte, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Валидирует все секции `P2` и строит детерминированную карту `@vrf_iface_to_zone` + маршруты `inter_vrf_leaks`.
pub fn validate_p2_extensions(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    _zones: &[ZoneConfig],
    rules: &[CompiledRule],
    errors: &mut Vec<ValidationError>,
) -> CompiledP2Validation {
    let mut out = CompiledP2Validation::default();
    validate_bridge_profiles(cfg, network, errors);
    validate_tenant_vrfs_and_leaks(cfg, network, rules, &mut out, errors);
    validate_flowspec_rx(cfg, network, errors);
    validate_ebpf_and_edt_and_recursor(cfg, network, errors);
    out
}

fn validate_bridge_profiles(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    let mut seen_bridges = BTreeSet::new();
    for bp in &cfg.cluster_shared.bridge_profiles {
        let p = format!("bridge_profiles.{}", bp.bridge);
        if !seen_bridges.insert(bp.bridge.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся профиль моста '{}'", bp.bridge),
            ));
        }

        match network.by_name.get(&bp.bridge) {
            Some(iface) if iface.kind == InterfaceKind::Bridge => {}
            Some(iface) => errors.push(ValidationError::new(
                ValidationCode::ErrBridgeConfigInvalid,
                &p,
                format!(
                    "интерфейс '{}' в bridge_profiles имеет тип {:?}, ожидался Bridge",
                    bp.bridge, iface.kind
                ),
            )),
            None => errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!("мост '{}' не объявлен в node_local.interfaces", bp.bridge),
            )),
        }

        // Обязательный инвариант IFACE-05: без br_netfilter IPv6-фрагменты на L2 ОБЯЗАНЫ отбрасываться!
        if !bp.drop_ipv6_fragments_in_bridge {
            errors.push(ValidationError::new(
                ValidationCode::ErrBridgeConfigInvalid,
                format!("{p}.drop_ipv6_fragments_in_bridge"),
                "без br_netfilter обязателен drop_ipv6_fragments_in_bridge=true (RFC 6980/7113)",
            ));
        }
        if bp.fdb_max_learned == 0 || bp.fdb_max_learned > 65_536 {
            errors.push(ValidationError::new(
                ValidationCode::ErrBridgeConfigInvalid,
                format!("{p}.fdb_max_learned"),
                format!(
                    "fdb_max_learned ({}) обязан быть в диапазоне 1..=65536",
                    bp.fdb_max_learned
                ),
            ));
        }
        if bp.mcast_max_groups == 0 || bp.mcast_max_groups > 16_384 {
            errors.push(ValidationError::new(
                ValidationCode::ErrBridgeConfigInvalid,
                format!("{p}.mcast_max_groups"),
                format!(
                    "mcast_max_groups ({}) обязан быть в диапазоне 1..=16384",
                    bp.mcast_max_groups
                ),
            ));
        }
        if !(2..=3).contains(&bp.igmp_version) || !(1..=2).contains(&bp.mld_version) {
            errors.push(ValidationError::new(
                ValidationCode::ErrBridgeConfigInvalid,
                &p,
                format!(
                    "недопустимые версии snooping: igmp_version={} (2..=3), mld_version={} (1..=2)",
                    bp.igmp_version, bp.mld_version
                ),
            ));
        }

        let mut seen_ports = BTreeSet::new();
        for port in &bp.ports {
            let pp = format!("{p}.ports.{}", port.name);
            if !seen_ports.insert(port.name.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrDuplicateObjectId,
                    &pp,
                    format!("порт '{}' указан в мосте '{}' дважды", port.name, bp.bridge),
                ));
            }
            match network.by_name.get(&port.name) {
                Some(pi) => {
                    if !matches!(pi.kind, InterfaceKind::Physical | InterfaceKind::Bond) {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrBridgeConfigInvalid,
                            &pp,
                            format!(
                                "slave-порт моста '{}' обязан иметь тип Physical или Bond",
                                port.name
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
                            .any(|d| d == &port.name || d == &bp.bridge)
                    {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrBridgeConfigInvalid,
                            &pp,
                            format!(
                                "аппаратный flowtable hw_offload запрещён на мосту '{}' / порту '{}'",
                                bp.bridge, port.name
                            ),
                        ));
                    }
                }
                None => errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &pp,
                    format!("slave-порт моста '{}' не найден в interfaces", port.name),
                )),
            }
        }

        for bind in &bp.static_bindings {
            let bp_path = format!("{p}.static_bindings.{}", bind.port);
            if !seen_ports.contains(bind.port.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &bp_path,
                    format!(
                        "статическая DAI/NDP привязка ссылается на порт '{}', не входящий в мост '{}'",
                        bind.port, bp.bridge
                    ),
                ));
            }
            if parse_mac_str(&bind.mac).is_none() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrBridgeConfigInvalid,
                    &bp_path,
                    format!("некорректный MAC-адрес '{}' в static_bindings", bind.mac),
                ));
            }
        }
    }
}

fn validate_tenant_vrfs_and_leaks(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    rules: &[CompiledRule],
    out: &mut CompiledP2Validation,
    errors: &mut Vec<ValidationError>,
) {
    let mut seen_names = BTreeSet::new();
    let mut seen_vrf_ids = BTreeSet::new();
    let mut seen_tables = BTreeSet::new();
    let mut vrf_by_name: BTreeMap<&str, &firewall_config::TenantVrfConfig> = BTreeMap::new();
    let mut vrf_zones: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut vrf_cidrs: BTreeMap<&str, BTreeSet<IpNet>> = BTreeMap::new();

    for vrf in &cfg.cluster_shared.tenant_vrfs {
        let p = format!("tenant_vrfs.{}", vrf.name);
        if !seen_names.insert(vrf.name.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся тенантный VRF '{}'", vrf.name),
            ));
        }
        if vrf.vrf_id == 0 || vrf.vrf_id > 4095 {
            errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                format!("vrf_id {} вне диапазона 1..=4095", vrf.vrf_id),
            ));
        } else if !seen_vrf_ids.insert(vrf.vrf_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                format!("дублирующийся vrf_id {}", vrf.vrf_id),
            ));
        }
        if !(1000..=1999).contains(&vrf.table_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                format!(
                    "table_id {} для тенантного VRF обязан быть в диапазоне 1000..=1999",
                    vrf.table_id
                ),
            ));
        } else if !seen_tables.insert(vrf.table_id) {
            errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                format!("дублирующийся table_id {} в tenant_vrfs", vrf.table_id),
            ));
        }
        if !vrf.fail_closed_unreachable {
            errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                "для тенантного VRF обязателен fail_closed_unreachable=true (unreachable default)",
            ));
        }

        match network.by_name.get(&vrf.name) {
            Some(iface) if iface.kind == InterfaceKind::VrfTenant => {
                if iface.vrf_table_id != Some(vrf.table_id) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrTenantVrfInvalid,
                        &p,
                        format!(
                            "table_id в tenant_vrfs ({}) не совпадает с interfaces.{}.vrf_table_id ({:?})",
                            vrf.table_id, vrf.name, iface.vrf_table_id
                        ),
                    ));
                }
            }
            Some(iface) => errors.push(ValidationError::new(
                ValidationCode::ErrTenantVrfInvalid,
                &p,
                format!(
                    "интерфейс '{}' имеет тип {:?}, ожидался VrfTenant",
                    vrf.name, iface.kind
                ),
            )),
            None => errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!(
                    "интерфейс VrfTenant '{}' не объявлен в interfaces",
                    vrf.name
                ),
            )),
        }

        // Pass 2: сам VRF master device ОБЯЗАН быть в @vrf_iface_to_zone!
        out.vrf_iface_to_zone.insert(vrf.name.clone(), vrf.vrf_id);

        let zones_set = vrf_zones.entry(vrf.name.as_str()).or_default();
        let cidrs_set = vrf_cidrs.entry(vrf.name.as_str()).or_default();

        // Pass 1: ВСЕ slave-интерфейсы VRF (как из vrf.interfaces, так и по iface.master_vrf == Some(vrf.name))
        for slave_name in &vrf.interfaces {
            if let Some(slave) = network.by_name.get(slave_name) {
                out.vrf_iface_to_zone.insert(slave.name.clone(), vrf.vrf_id);
                if let Some(z) = slave.zone.as_deref() {
                    zones_set.insert(z);
                }
                for net in &slave.node_addresses {
                    cidrs_set.insert(net.trunc());
                }
                for vip in &slave.floating_vips {
                    cidrs_set.insert(vip.address.trunc());
                }
            } else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    format!("{p}.interfaces.{slave_name}"),
                    format!("slave-интерфейс '{slave_name}' тенантного VRF не найден"),
                ));
            }
        }
        for iface in network.by_name.values() {
            if iface.master_vrf.as_deref() == Some(vrf.name.as_str()) {
                out.vrf_iface_to_zone.insert(iface.name.clone(), vrf.vrf_id);
                if let Some(z) = iface.zone.as_deref() {
                    zones_set.insert(z);
                }
                for net in &iface.node_addresses {
                    cidrs_set.insert(net.trunc());
                }
                for vip in &iface.floating_vips {
                    cidrs_set.insert(vip.address.trunc());
                }
            }
        }

        vrf_by_name.insert(vrf.name.as_str(), vrf);
    }

    // Проверка allowed_tenant_vrfs в BIRD 2
    if let Some(dyn_cfg) = &cfg.cluster_shared.dynamic_routing {
        for tv in &dyn_cfg.allowed_tenant_vrfs {
            if !vrf_by_name.contains_key(tv.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrTenantVrfInvalid,
                    format!("dynamic_routing.allowed_tenant_vrfs.{tv}"),
                    format!("BIRD 2 ссылается на несуществующий тенантный VRF '{tv}'"),
                ));
            }
        }
    }

    // Кросс-валидация контролируемого inter-VRF route leaking (`ROUTE-05`)
    for leak in &cfg.cluster_shared.inter_vrf_leaks {
        let p = format!("inter_vrf_leaks.{}->{}", leak.from_vrf, leak.to_vrf);
        if leak.from_vrf == leak.to_vrf {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                "from_vrf и to_vrf в inter_vrf_leaks обязаны различаться",
            ));
            continue;
        }
        let Some(src_vrf) = vrf_by_name.get(leak.from_vrf.as_str()) else {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                format!("исходный тенантный VRF '{}' не найден", leak.from_vrf),
            ));
            continue;
        };
        let Some(dst_vrf) = vrf_by_name.get(leak.to_vrf.as_str()) else {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                format!("целевой тенантный VRF '{}' не найден", leak.to_vrf),
            ));
            continue;
        };

        // Запрещаем route leaking при перекрытии одинаковых CIDR между from_vrf и to_vrf без NAT
        let src_cidrs = vrf_cidrs.get(src_vrf.name.as_str());
        let dst_cidrs = vrf_cidrs.get(dst_vrf.name.as_str());
        let dst_prefix_norm = leak.destination_cidr.trunc();
        if let Some(sc) = src_cidrs
            && sc.iter().any(|c| nets_overlap(*c, dst_prefix_norm))
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                format!(
                    "маршрут inter-VRF {} перекрывается с локальной подсетью исходного VRF '{}' (коллизия CIDR без NAT)",
                    leak.destination_cidr, src_vrf.name
                ),
            ));
        }
        if let (Some(sc), Some(dc)) = (src_cidrs, dst_cidrs)
            && sc.iter().any(|a| dc.iter().any(|b| nets_overlap(*a, *b)))
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                format!(
                    "inter-VRF route leaking между '{}' и '{}' запрещён при перекрывающихся подсетях без NAT",
                    src_vrf.name, dst_vrf.name
                ),
            ));
        }

        // Fail-closed: обязательное наличие явного разрешающего правила в filter_forward!
        let src_z = vrf_zones.get(src_vrf.name.as_str());
        let dst_z = vrf_zones.get(dst_vrf.name.as_str());
        let rule_ok = rules.iter().any(|r| {
            r.id == leak.required_forward_rule_id
                && r.chain == RuleChain::Forward
                && r.action == RuleAction::Allow
                && src_z.is_some_and(|zs| zs.contains(r.ingress_zone.as_str()))
                && dst_z.is_some_and(|zs| zs.contains(r.egress_zone.as_str()))
        });
        if !rule_ok {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterVrfLeakInvalid,
                &p,
                format!(
                    "inter-VRF маршрут требует действующее разрешающее правило FORWARD ACL '{}' между зонами '{}' и '{}'",
                    leak.required_forward_rule_id, src_vrf.name, dst_vrf.name
                ),
            ));
            continue;
        }

        out.inter_vrf_routes.push(CompiledRoute {
            destination: leak.destination_cidr,
            gateway: None,
            interface: Some(dst_vrf.name.clone()),
            table_id: src_vrf.table_id,
            metric: 150,
            is_blackhole: false,
            is_unreachable: false,
        });
    }
}

fn validate_flowspec_rx(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    let never_block = &cfg.cluster_shared.ti_and_dns.never_block_allowlist;
    let mut seen = BTreeSet::new();
    for rule in &cfg.cluster_shared.flowspec_rx_rules {
        let p = format!("flowspec_rx_rules.{}", rule.id);
        if !seen.insert(rule.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся id FlowSpec RX правила '{}'", rule.id),
            ));
        }
        // Запрещаем широкие префиксы (< /24 IPv4, < /48 IPv6) во избежание само-DoS
        let too_broad = match rule.dst_prefix {
            IpNet::V4(v4) => v4.prefix_len() < 24,
            IpNet::V6(v6) => v6.prefix_len() < 48,
        };
        if too_broad {
            errors.push(ValidationError::new(
                ValidationCode::ErrFlowSpecPolicyViolation,
                &p,
                format!(
                    "FlowSpec RX префикс {} слишком широк (минимум /24 для IPv4 и /48 для IPv6)",
                    rule.dst_prefix
                ),
            ));
        }
        if never_block
            .iter()
            .any(|nb| nets_overlap(*nb, rule.dst_prefix))
            || network
                .all_local_and_vip_ips
                .iter()
                .any(|loc| nets_overlap(loc.trunc(), rule.dst_prefix))
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrFlowSpecPolicyViolation,
                &p,
                format!(
                    "FlowSpec RX префикс {} пересекается с Never-Block Allowlist или локальными адресами/VIP шлюза",
                    rule.dst_prefix
                ),
            ));
        }
    }
}

fn validate_ebpf_and_edt_and_recursor(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    let ebpf = &cfg.cluster_shared.ebpf;
    if ebpf.xdp_enabled && ebpf.xdp_interfaces.is_empty() {
        errors.push(ValidationError::new(
            ValidationCode::ErrEbpfConfigInvalid,
            "ebpf.xdp_interfaces",
            "при xdp_enabled=true необходимо указать хотя бы один интерфейс в xdp_interfaces",
        ));
    }
    for ifname in &ebpf.xdp_interfaces {
        if !network.by_name.contains_key(ifname) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                format!("ebpf.xdp_interfaces.{ifname}"),
                format!("интерфейс XDP '{ifname}' не найден"),
            ));
        }
    }
    for ifname in &ebpf.tc_rtt_interfaces {
        if !network.by_name.contains_key(ifname) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                format!("ebpf.tc_rtt_interfaces.{ifname}"),
                format!("интерфейс eBPF RTT '{ifname}' не найден"),
            ));
        }
    }
    if ebpf.pwru_max_ttl_sec == 0 || ebpf.pwru_max_ttl_sec > 30 {
        errors.push(ValidationError::new(
            ValidationCode::ErrEbpfConfigInvalid,
            "ebpf.pwru_max_ttl_sec",
            format!(
                "pwru_max_ttl_sec ({}) обязан быть в диапазоне 1..=30 секунд (DIAG-05)",
                ebpf.pwru_max_ttl_sec
            ),
        ));
    }

    // QoS HighSpeedEdt (QOS-04): только на egress физических/slave интерфейсов без sla_classes и без hw_offload
    for q in &cfg.cluster_shared.qos.interfaces {
        let p = format!("qos.interfaces.{}", q.interface);
        if cfg.cluster_shared.flowtable.enabled
            && cfg.cluster_shared.flowtable.hw_offload
            && cfg
                .cluster_shared
                .flowtable
                .devices
                .iter()
                .any(|d| d == &q.interface)
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrQosBandwidthExceeded,
                &p,
                format!(
                    "аппаратный flowtable hw_offload несовместим с QoS на интерфейсе '{}'",
                    q.interface
                ),
            ));
        }
        if q.profile == QosProfileKind::HighSpeedEdt {
            if !q.sla_classes.is_empty() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrQosBandwidthExceeded,
                    &p,
                    "профиль high_speed_edt не использует иерархические sla_classes HTB",
                ));
            }
            if let Some(iface) = network.by_name.get(&q.interface)
                && !matches!(
                    iface.kind,
                    InterfaceKind::Physical | InterfaceKind::Bond | InterfaceKind::Vlan8021q
                )
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrQosBandwidthExceeded,
                    &p,
                    format!(
                        "high_speed_edt допустим только на физических/LAG/VLAN интерфейсах, а не {:?}",
                        iface.kind
                    ),
                ));
            }
        }
    }

    // Проверка ограничений встроенного Rust DNSSEC рекурсора
    let rec = &cfg.cluster_shared.ti_and_dns.dns_proxy.rust_recursor;
    if rec.max_delegation_depth == 0 || rec.max_delegation_depth > 16 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            "ti_and_dns.dns_proxy.rust_recursor.max_delegation_depth",
            format!(
                "max_delegation_depth ({}) обязан быть в 1..=16 (защита от NXNSAttack)",
                rec.max_delegation_depth
            ),
        ));
    }
    if rec.rpz_ns_blocklist.len() > 5_000 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            "ti_and_dns.dns_proxy.rust_recursor.rpz_ns_blocklist",
            format!(
                "rpz_ns_blocklist ({}) превышает лимит 5000 записей",
                rec.rpz_ns_blocklist.len()
            ),
        ));
    }
}

fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        (IpNet::V6(x), IpNet::V6(y)) => x.contains(&y.network()) || y.contains(&x.network()),
        _ => false,
    }
}
