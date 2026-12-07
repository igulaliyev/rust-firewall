//! Валидация и топологическая сортировка `Interface DAG` (`P0` + `P1 Enterprise`:
//! `Physical`, `Bond/LAG`, `802.1Q VLAN`, `802.1ad QinQ`, `PPPoE`, `WireGuard`, `XFRM`,
//! `Loopback`, `vrf-mgmt` (250), `vrf-telemetry` (251), `ERSPAN`, `Selective Proxy ARP/NDP`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use firewall_config::{
    BondConfig, ErspanConfig, FirewallConfig, InterfaceConfig, InterfaceKind, ProxyNeighborConfig,
    StaticRouteConfig, WireguardConfig,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::error::{ValidationCode, ValidationError};

/// Режим автогенерации IPv6 link-local адреса ядром Linux (`rtnetlink IFLA_INET6_ADDR_GEN_MODE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ipv6AddrGenMode {
    Eui64,
    None,
    StablePrivacy,
}

/// Нормализованный узел `Interface DAG`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledInterface {
    pub name: String,
    pub kind: InterfaceKind,
    pub parent: Option<String>,
    pub vlan_id: Option<u16>,
    pub vrf_table_id: Option<u32>,
    pub master_vrf: Option<String>,
    #[serde(default)]
    pub master_bridge: Option<String>,
    pub zone: Option<String>,
    pub untagged_trunk: bool,
    pub mtu: u16,
    #[serde(default)]
    pub pci_or_mac_match: Option<String>,
    pub ipv6_addr_gen_mode: Ipv6AddrGenMode,
    pub node_addresses: Vec<IpNet>,
    pub floating_vips: Vec<firewall_config::FloatingVipConfig>,
    pub dhcp4_client: bool,
    pub wan_slaac: bool,
    pub ipv6_ra_server: bool,
    #[serde(default)]
    pub bond: Option<BondConfig>,
    #[serde(default)]
    pub wireguard: Option<WireguardConfig>,
    #[serde(default)]
    pub xfrm_if_id: Option<u32>,
    #[serde(default)]
    pub erspan: Option<ErspanConfig>,
    #[serde(default)]
    pub proxy_neighbors: Vec<ProxyNeighborConfig>,
    #[serde(default)]
    pub is_bond_slave: bool,
    #[serde(default)]
    pub is_bridge_slave: bool,
}

/// Нормализованный маршрут (пользовательский, `blackhole` для `routed_nat_pools` или `unreachable` для VRF).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledRoute {
    pub destination: IpNet,
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub table_id: u32,
    pub metric: u32,
    pub is_blackhole: bool,
    #[serde(default)]
    pub is_unreachable: bool,
}

/// Проверенный граф интерфейсов и маршрутов.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNetwork {
    /// Топологический порядок создания через `rtnetlink`.
    pub ordered_interfaces: Vec<CompiledInterface>,
    pub by_name: BTreeMap<String, CompiledInterface>,
    pub routes: Vec<CompiledRoute>,
    /// Список адресов/VIP самого шлюза (исключаемых из PBR и проверяемых Anti-SSRF).
    pub all_local_and_vip_ips: Vec<IpNet>,
    /// Адреса `floating_vips` с `input_policy: drop`.
    pub vip_input_drop_ips: Vec<IpNet>,
    /// Адреса `routed_nat_pools` (никогда не попадают в `local`/`INPUT`).
    pub routed_nat_pool_cidrs: Vec<IpNet>,
    /// Имена slave-интерфейсов `vrf-mgmt` / `vrf-telemetry` (исключаемых из `mangle_output` PBR).
    #[serde(default)]
    pub vrf_slave_ifaces: Vec<String>,
}

/// Проверяет допустимость имени Linux-интерфейса (`IFNAMSIZ - 1 = 15`, защита от инъекции в `/proc/sys/net/...`).
#[must_use]
pub fn is_valid_linux_ifname(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if matches!(name, "." | ".." | "all" | "default") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Нормализует unicast MAC-адрес (`aa:bb:cc:dd:ee:ff` или `aa-bb-cc-dd-ee-ff`) в нижний регистр.
/// Отклоняет нулевой (`00:00:00:00:00:00`), broadcast (`ff:ff:ff:ff:ff:ff`) и multicast (младший бит первого октета == 1).
#[must_use]
pub fn normalize_mac_match(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let sep = if trimmed.contains(':') && !trimmed.contains('-') {
        ':'
    } else if trimmed.contains('-') && !trimmed.contains(':') {
        '-'
    } else {
        return None;
    };
    let mut octets = [0u8; 6];
    let mut count = 0usize;
    for part in trimmed.split(sep) {
        if count >= 6 || part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        octets[count] = u8::from_str_radix(part, 16).ok()?;
        count += 1;
    }
    if count != 6 {
        return None;
    }
    if octets == [0u8; 6] || (octets[0] & 0x01) != 0 {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// Нормализует PCI BDF адрес (`DDDD:BB:DD.F` или короткий `BB:DD.F`) в канонический вид `dddd:bb:dd.f`.
#[must_use]
pub fn normalize_pci_match(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (domain, rest) = match trimmed.split_once(':') {
        Some((first, after))
            if first.len() == 4 && first.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            (first.to_ascii_lowercase(), after)
        }
        Some(_) => ("0000".to_owned(), trimmed),
        None => return None,
    };
    let (bus, dev_fn) = rest.split_once(':')?;
    let (dev, func) = dev_fn.split_once('.')?;
    if bus.len() != 2
        || dev.len() != 2
        || func.len() != 1
        || !bus.bytes().all(|b| b.is_ascii_hexdigit())
        || !dev.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let dev_val = u8::from_str_radix(dev, 16).ok()?;
    if dev_val > 0x1f {
        return None;
    }
    let func_val = u8::from_str_radix(func, 16).ok()?;
    if func_val > 7 {
        return None;
    }
    Some(format!(
        "{domain}:{}:{}.{}",
        bus.to_ascii_lowercase(),
        dev.to_ascii_lowercase(),
        func.to_ascii_lowercase()
    ))
}

/// Нормализует аппаратную привязку `pci_or_mac_match`: unicast MAC или PCI BDF слот.
#[must_use]
pub fn normalize_pci_or_mac_match(raw: &str) -> Option<String> {
    normalize_mac_match(raw).or_else(|| normalize_pci_match(raw))
}

/// Валидирует и компилирует `Interface DAG`, `routed_nat_pools` и `static_routes`.
pub fn compile_interface_dag(
    cfg: &FirewallConfig,
    errors: &mut Vec<ValidationError>,
) -> CompiledNetwork {
    if cfg.version != 1 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidConfigVersion,
            "version",
            format!(
                "поддерживается только версия схемы конфигурации 1, получено {}",
                cfg.version
            ),
        ));
    }

    let mut raw_map: BTreeMap<&str, &InterfaceConfig> = BTreeMap::new();
    for iface in &cfg.node_local.interfaces {
        let p = format!("interfaces.{}", iface.name);
        if !is_valid_linux_ifname(&iface.name) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &p,
                format!(
                    "недопустимое имя интерфейса '{}': ожидалось 1..=15 символов [a-zA-Z0-9_.-] (не '.', '..', 'all', 'default')",
                    iface.name
                ),
            ));
        }
        if raw_map.insert(iface.name.as_str(), iface).is_some() {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующееся имя интерфейса '{}'", iface.name),
            ));
        }
    }

    // Собираем множество slave-портов всех LAG/Bond для проверки запрета L3/зон/VLAN
    let mut bond_slaves: BTreeSet<&str> = BTreeSet::new();
    for iface in &cfg.node_local.interfaces {
        if iface.kind == InterfaceKind::Bond {
            let p = format!("interfaces.{}", iface.name);
            let Some(bond) = &iface.bond else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    "для интерфейса kind=bond обязательна секция bond",
                ));
                continue;
            };
            if bond.slaves.is_empty() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    "bond должен содержать хотя бы один физический slave-порт",
                ));
            }
            if bond.min_links == 0 || usize::from(bond.min_links) > bond.slaves.len().max(1) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    format!(
                        "некорректный min_links={} при числе slave-портов {}",
                        bond.min_links,
                        bond.slaves.len()
                    ),
                ));
            }
            for slave_name in &bond.slaves {
                if !bond_slaves.insert(slave_name.as_str()) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        &p,
                        format!("slave-порт '{slave_name}' указан более чем в одном bond"),
                    ));
                }
                match raw_map.get(slave_name.as_str()) {
                    Some(slave_cfg) => {
                        if slave_cfg.kind != InterfaceKind::Physical {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrBondSlaveHasL3OrZone,
                                &p,
                                format!("slave '{slave_name}' обязан иметь kind=physical"),
                            ));
                        }
                        if slave_cfg.mtu < iface.mtu {
                            errors.push(ValidationError::new(
                                ValidationCode::ErrMtuCascadeViolation,
                                &p,
                                format!(
                                    "MTU slave-порта '{slave_name}' ({}) меньше MTU bond '{}' ({})",
                                    slave_cfg.mtu, iface.name, iface.mtu
                                ),
                            ));
                        }
                    }
                    None => errors.push(ValidationError::new(
                        ValidationCode::ErrInterfaceNotFound,
                        &p,
                        format!("slave-порт '{slave_name}' не найден в interfaces"),
                    )),
                }
            }
        }
    }

    let zone_names: BTreeSet<&str> = cfg
        .cluster_shared
        .zones
        .iter()
        .map(|z| z.name.as_str())
        .collect();

    // Собираем множество slave-портов мостов P2 (из master_bridge и bridge_profiles.ports)
    let mut bridge_slaves: BTreeSet<&str> = BTreeSet::new();
    for iface in &cfg.node_local.interfaces {
        if iface.master_bridge.is_some() {
            bridge_slaves.insert(iface.name.as_str());
        }
    }
    for bp in &cfg.cluster_shared.bridge_profiles {
        for port in &bp.ports {
            bridge_slaves.insert(port.name.as_str());
        }
    }

    // 1. Проверка базовых и P1 ограничений на каждый интерфейс
    let mut seen_hw_matches: BTreeSet<String> = BTreeSet::new();
    let mut normalized_hw_matches: BTreeMap<&str, String> = BTreeMap::new();
    for iface in &cfg.node_local.interfaces {
        let p = format!("interfaces.{}", iface.name);

        if let Some(raw_hw) = iface
            .pci_or_mac_match
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if iface.kind != InterfaceKind::Physical {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    "pci_or_mac_match допустим только для физических интерфейсов (kind=physical)",
                ));
            } else if let Some(norm) = normalize_pci_or_mac_match(raw_hw) {
                if !seen_hw_matches.insert(norm.clone()) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrDuplicateObjectId,
                        &p,
                        format!("дублирующаяся аппаратная привязка pci_or_mac_match '{norm}'"),
                    ));
                } else {
                    normalized_hw_matches.insert(iface.name.as_str(), norm);
                }
            } else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    format!(
                        "некорректный pci_or_mac_match '{raw_hw}': ожидался unicast MAC (aa:bb:cc:dd:ee:ff) или PCI BDF (0000:01:00.0)"
                    ),
                ));
            }
        }

        if iface.mtu < 68 {
            errors.push(ValidationError::new(
                ValidationCode::ErrMtuCascadeViolation,
                &p,
                format!("некорректный MTU {} (< 68)", iface.mtu),
            ));
        }

        if let Some(z) = &iface.zone
            && !zone_names.contains(z.as_str())
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrZoneNotFound,
                &p,
                format!("интерфейс ссылается на несуществующую зону '{z}'"),
            ));
        }

        if bond_slaves.contains(iface.name.as_str())
            && (iface.zone.is_some()
                || !iface.node_addresses.is_empty()
                || !iface.floating_vips.is_empty()
                || iface.master_vrf.is_some())
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrBondSlaveHasL3OrZone,
                &p,
                "на slave-порту bond технически запрещены IP-адреса, floating_vips, зоны и VRF",
            ));
        }

        if iface.untagged_trunk
            && (iface.zone.is_some()
                || !iface.node_addresses.is_empty()
                || !iface.floating_vips.is_empty())
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrUntaggedTrunkHasL3OrZone,
                &p,
                "на нетерминированном trunk-интерфейсе запрещены зона, node_addresses и floating_vips",
            ));
        }

        if matches!(
            iface.kind,
            InterfaceKind::Vlan8021q | InterfaceKind::Vlan8021ad
        ) {
            validate_vlan_interface(iface, &raw_map, &bond_slaves, errors);
        }

        if iface.kind == InterfaceKind::Pppoe {
            validate_pppoe_interface(iface, &raw_map, errors);
        }

        if iface.kind == InterfaceKind::VrfMgmt && iface.vrf_table_id != Some(250) {
            errors.push(ValidationError::new(
                ValidationCode::ErrVrfMgmtInvalidTable,
                &p,
                "для VrfMgmt обязательно указание vrf_table_id = 250",
            ));
        }

        if iface.kind == InterfaceKind::VrfTelemetry && iface.vrf_table_id != Some(251) {
            errors.push(ValidationError::new(
                ValidationCode::ErrVrfTelemetryInvalid,
                &p,
                "для VrfTelemetry обязательно указание vrf_table_id = 251",
            ));
        }

        if iface.kind == InterfaceKind::VrfTenant {
            match iface.vrf_table_id {
                Some(1000..=1999) => {}
                other => errors.push(ValidationError::new(
                    ValidationCode::ErrTenantVrfInvalid,
                    &p,
                    format!(
                        "для VrfTenant обязателен vrf_table_id в диапазоне 1000..=1999, получено {other:?}"
                    ),
                )),
            }
        }

        if iface.kind == InterfaceKind::BridgeSvi {
            match iface.vlan_id {
                Some(1..=4094) => {}
                other => errors.push(ValidationError::new(
                    ValidationCode::ErrBridgeConfigInvalid,
                    &p,
                    format!("для BridgeSvi обязателен vlan_id 1..=4094, получено {other:?}"),
                )),
            }
            match iface.parent.as_deref().and_then(|pn| raw_map.get(pn)) {
                Some(parent) if parent.kind == InterfaceKind::Bridge => {
                    if iface.mtu > parent.mtu {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrMtuCascadeViolation,
                            &p,
                            format!(
                                "MTU BridgeSvi ({}) превышает MTU моста '{}' ({})",
                                iface.mtu, parent.name, parent.mtu
                            ),
                        ));
                    }
                }
                Some(parent) => errors.push(ValidationError::new(
                    ValidationCode::ErrBridgeConfigInvalid,
                    &p,
                    format!(
                        "parent '{}' для BridgeSvi обязан иметь kind=bridge (получено {:?})",
                        parent.name, parent.kind
                    ),
                )),
                None => errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &p,
                    "для BridgeSvi обязателен существующий parent kind=bridge",
                )),
            }
        }

        if let Some(br_name) = &iface.master_bridge {
            match raw_map.get(br_name.as_str()) {
                Some(br) if br.kind == InterfaceKind::Bridge => {
                    if iface.mtu < br.mtu {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrMtuCascadeViolation,
                            &p,
                            format!(
                                "MTU slave-порта моста ({}) меньше MTU моста '{}' ({})",
                                iface.mtu, br.name, br.mtu
                            ),
                        ));
                    }
                }
                Some(_) => errors.push(ValidationError::new(
                    ValidationCode::ErrBridgeConfigInvalid,
                    &p,
                    format!("master_bridge '{br_name}' не имеет kind=bridge"),
                )),
                None => errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &p,
                    format!("master_bridge '{br_name}' не найден"),
                )),
            }
        }

        if bridge_slaves.contains(iface.name.as_str())
            && (iface.zone.is_some()
                || !iface.node_addresses.is_empty()
                || !iface.floating_vips.is_empty()
                || iface.master_vrf.is_some())
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrBridgeSlaveHasL3OrZone,
                &p,
                "на slave-порту моста запрещены L3-адреса, floating_vips, зоны и VRF (используйте BridgeSvi)",
            ));
        }

        if iface.kind == InterfaceKind::Wireguard {
            if iface.wireguard.is_none() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    "для интерфейса kind=wireguard обязательна секция wireguard",
                ));
            }
            if iface.zone.is_none() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrZoneNotFound,
                    &p,
                    "туннель WireGuard обязан принадлежать явной зоне доверия",
                ));
            }
        }

        if iface.kind == InterfaceKind::Xfrm {
            if iface.xfrm_if_id.unwrap_or(0) == 0 {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    "для XFRM interface обязателен ненулевой xfrm_if_id",
                ));
            }
            if iface.zone.is_none() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrZoneNotFound,
                    &p,
                    "интерфейс XFRM обязан принадлежать явной зоне доверия",
                ));
            }
        }

        if iface.kind == InterfaceKind::Erspan {
            if iface.erspan.is_none() {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMirrorLoopOrForbidden,
                    &p,
                    "для ERSPAN-интерфейса обязательна секция erspan",
                ));
            }
            if iface.zone.is_some()
                || !iface.node_addresses.is_empty()
                || !iface.floating_vips.is_empty()
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMirrorLoopOrForbidden,
                    &p,
                    "на ERSPAN-интерфейсе запрещены IP-адреса и зоны доверия (TX-only)",
                ));
            }
        }

        if let Some(master_name) = &iface.master_vrf {
            if let Some(master) = raw_map.get(master_name.as_str()) {
                if !matches!(
                    master.kind,
                    InterfaceKind::VrfMgmt | InterfaceKind::VrfTelemetry | InterfaceKind::VrfTenant
                ) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrVrfMgmtInvalidTable,
                        &p,
                        format!(
                            "master_vrf '{master_name}' не является VrfMgmt, VrfTelemetry или VrfTenant"
                        ),
                    ));
                }
            } else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &p,
                    format!("master_vrf '{master_name}' не найден"),
                ));
            }
        }
    }

    // 2. Топологическая сортировка Interface DAG и обнаружение циклов
    let ordered_names = topo_sort_interfaces(&cfg.node_local.interfaces, &raw_map, errors);
    let mut compiled = CompiledNetwork::default();

    for name in ordered_names {
        if let Some(iface) = raw_map.get(name.as_str()) {
            let is_slave = bond_slaves.contains(iface.name.as_str());
            let is_br_slave = bridge_slaves.contains(iface.name.as_str());
            let force_no_ll = iface.untagged_trunk
                || is_slave
                || is_br_slave
                || matches!(
                    iface.kind,
                    InterfaceKind::Vlan8021ad | InterfaceKind::Erspan
                );
            let addr_gen = if force_no_ll {
                // Обязательный инвариант PATH-05 / QinQ / Bond / Bridge-slave / Mirror: IN6_ADDR_GEN_MODE_NONE!
                Ipv6AddrGenMode::None
            } else {
                Ipv6AddrGenMode::StablePrivacy
            };

            for addr in &iface.node_addresses {
                compiled.all_local_and_vip_ips.push(*addr);
            }
            for vip in &iface.floating_vips {
                compiled.all_local_and_vip_ips.push(vip.address);
                if vip.input_policy == firewall_config::VipInputPolicy::Drop {
                    compiled.vip_input_drop_ips.push(vip.address);
                }
            }

            if iface.master_vrf.is_some() {
                compiled.vrf_slave_ifaces.push(iface.name.clone());
            }

            // Системные и тенантные VRF обязаны иметь замыкающий `unreachable default metric 4278198272`
            if matches!(
                iface.kind,
                InterfaceKind::VrfMgmt | InterfaceKind::VrfTelemetry | InterfaceKind::VrfTenant
            ) {
                let tbl = iface.vrf_table_id.unwrap_or(match iface.kind {
                    InterfaceKind::VrfTelemetry => 251,
                    InterfaceKind::VrfTenant => 1000,
                    _ => 250,
                });
                for default_net in ["0.0.0.0/0", "::/0"] {
                    if let Ok(dst) = default_net.parse::<IpNet>() {
                        compiled.routes.push(CompiledRoute {
                            destination: dst,
                            gateway: None,
                            interface: None,
                            table_id: tbl,
                            metric: 4_278_198_272,
                            is_blackhole: false,
                            is_unreachable: true,
                        });
                    }
                }
            }

            let ci = CompiledInterface {
                name: iface.name.clone(),
                kind: iface.kind,
                parent: iface.parent.clone(),
                vlan_id: iface.vlan_id,
                vrf_table_id: iface.vrf_table_id,
                master_vrf: iface.master_vrf.clone(),
                master_bridge: iface.master_bridge.clone(),
                zone: iface.zone.clone(),
                untagged_trunk: iface.untagged_trunk,
                mtu: iface.mtu,
                pci_or_mac_match: normalized_hw_matches.get(iface.name.as_str()).cloned(),
                ipv6_addr_gen_mode: addr_gen,
                node_addresses: iface.node_addresses.clone(),
                floating_vips: iface.floating_vips.clone(),
                dhcp4_client: iface.dhcp4_client,
                wan_slaac: iface.wan_slaac,
                ipv6_ra_server: iface.ipv6_ra_server,
                bond: iface.bond.clone(),
                wireguard: iface.wireguard.clone(),
                xfrm_if_id: iface.xfrm_if_id,
                erspan: iface.erspan.clone(),
                proxy_neighbors: iface.proxy_neighbors.clone(),
                is_bond_slave: is_slave,
                is_bridge_slave: is_br_slave,
            };
            compiled.by_name.insert(ci.name.clone(), ci.clone());
            compiled.ordered_interfaces.push(ci);
        }
    }

    // 3. routed_nat_pools -> проверка уникальности ID, владельца интерфейса и автогенерация blackhole-маршрутов
    let mut seen_pools = BTreeSet::new();
    for pool in &cfg.cluster_shared.routed_nat_pools {
        let p = format!("routed_nat_pools.{}", pool.id);
        if !seen_pools.insert(pool.id.as_str()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrDuplicateObjectId,
                &p,
                format!("дублирующийся идентификатор routed_nat_pool '{}'", pool.id),
            ));
        }
        if !compiled.by_name.contains_key(&pool.interface) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInterfaceNotFound,
                &p,
                format!("интерфейс пула '{}' не найден", pool.interface),
            ));
        }
        compiled.routed_nat_pool_cidrs.push(pool.cidr);
        // Замыкающий blackhole-маршрут в main для защиты неиспользуемых IP пула от маршрутной петли (IFACE-07).
        compiled.routes.push(CompiledRoute {
            destination: pool.cidr,
            gateway: None,
            interface: None,
            table_id: 254,
            metric: 400,
            is_blackhole: true,
            is_unreachable: false,
        });
    }

    // 4. Пользовательские статические маршруты
    for route in &cfg.node_local.static_routes {
        compile_static_route(route, &compiled.by_name, &mut compiled.routes, errors);
    }

    compiled
}

fn validate_vlan_interface(
    iface: &InterfaceConfig,
    raw_map: &BTreeMap<&str, &InterfaceConfig>,
    bond_slaves: &BTreeSet<&str>,
    errors: &mut Vec<ValidationError>,
) {
    let p = format!("interfaces.{}", iface.name);
    match iface.vlan_id {
        Some(1..=4094) => {}
        other => errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            &p,
            format!("некорректный vlan_id: {other:?}"),
        )),
    }

    // S-VLAN (802.1ad) является транспортным контейнером без L3/зоны
    if iface.kind == InterfaceKind::Vlan8021ad
        && (iface.zone.is_some()
            || !iface.node_addresses.is_empty()
            || !iface.floating_vips.is_empty())
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrUntaggedTrunkHasL3OrZone,
            &p,
            "внешний QinQ S-VLAN (802.1ad) не должен иметь L3-адресов или зоны (только дочерний C-VLAN)",
        ));
    }

    let Some(parent_name) = &iface.parent else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            &p,
            "для VLAN/QinQ обязателен parent",
        ));
        return;
    };

    if bond_slaves.contains(parent_name.as_str()) {
        errors.push(ValidationError::new(
            ValidationCode::ErrBondSlaveHasL3OrZone,
            &p,
            format!("запрещено создавать VLAN поверх slave-порта bond '{parent_name}'"),
        ));
    }

    let Some(parent) = raw_map.get(parent_name.as_str()) else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            &p,
            format!("родительский интерфейс '{parent_name}' не найден"),
        ));
        return;
    };

    // Глубина тегирования <= 2: S-VLAN только поверх Physical/Bond; C-VLAN поверх Physical/Bond/S-VLAN
    match (iface.kind, parent.kind) {
        (InterfaceKind::Vlan8021ad, InterfaceKind::Physical | InterfaceKind::Bond) => {
            if iface.mtu > parent.mtu {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMtuCascadeViolation,
                    &p,
                    format!(
                        "MTU S-VLAN ({}) превышает MTU родителя '{}' ({})",
                        iface.mtu, parent.name, parent.mtu
                    ),
                ));
            }
        }
        (InterfaceKind::Vlan8021ad, _) => {
            errors.push(ValidationError::new(
                ValidationCode::ErrVlanDepthExceeded,
                &p,
                format!(
                    "802.1ad S-VLAN разрешён только поверх physical/bond (max_vlan_depth = 2), parent '{}' имеет тип {:?}",
                    parent.name, parent.kind
                ),
            ));
        }
        (InterfaceKind::Vlan8021q, InterfaceKind::Vlan8021ad) => {
            // Инвариант QinQ: MTU(S-VLAN) >= MTU(C-VLAN) + 4
            if u32::from(parent.mtu) < u32::from(iface.mtu) + 4 {
                errors.push(ValidationError::new(
                    ValidationCode::ErrMtuCascadeViolation,
                    &p,
                    format!(
                        "для QinQ C-VLAN требуется MTU(S-VLAN '{}') >= MTU(C-VLAN) + 4 ({} < {})",
                        parent.name,
                        parent.mtu,
                        u32::from(iface.mtu) + 4
                    ),
                ));
            }
        }
        (InterfaceKind::Vlan8021q, InterfaceKind::Vlan8021q) => {
            errors.push(ValidationError::new(
                ValidationCode::ErrVlanDepthExceeded,
                &p,
                format!(
                    "запрещено вкладывать 802.1Q поверх 802.1Q '{}' (используйте 802.1ad S-VLAN, max_vlan_depth = 2)",
                    parent.name
                ),
            ));
        }
        (InterfaceKind::Vlan8021q, _) if iface.mtu > parent.mtu => {
            errors.push(ValidationError::new(
                ValidationCode::ErrMtuCascadeViolation,
                &p,
                format!(
                    "MTU VLAN ({}) превышает MTU родительского интерфейса '{}' ({})",
                    iface.mtu, parent.name, parent.mtu
                ),
            ));
        }
        _ => {}
    }
}

fn validate_pppoe_interface(
    iface: &InterfaceConfig,
    raw_map: &BTreeMap<&str, &InterfaceConfig>,
    errors: &mut Vec<ValidationError>,
) {
    let p = format!("interfaces.{}", iface.name);
    let Some(parent_name) = &iface.parent else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            &p,
            "для PPPoE обязателен родительский интерфейс parent",
        ));
        return;
    };
    let Some(parent) = raw_map.get(parent_name.as_str()) else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            &p,
            format!("родительский интерфейс PPPoE '{parent_name}' не найден"),
        ));
        return;
    };
    // RFC 4638: MTU 1500 требует MTU(parent) >= 1508; иначе MTU(pppoe) <= 1492 (overhead 8 байт)
    if u32::from(iface.mtu) + 8 > u32::from(parent.mtu) {
        errors.push(ValidationError::new(
            ValidationCode::ErrMtuCascadeViolation,
            &p,
            format!(
                "PPPoE RFC 4638: MTU({}) + 8 > MTU(parent '{}' = {})",
                iface.mtu, parent.name, parent.mtu
            ),
        ));
    }
}

fn compile_static_route(
    route: &StaticRouteConfig,
    ifaces: &BTreeMap<String, CompiledInterface>,
    out_routes: &mut Vec<CompiledRoute>,
    errors: &mut Vec<ValidationError>,
) {
    let rp = format!("static_routes.{}", route.destination);
    let Some(iface) = ifaces.get(&route.interface) else {
        errors.push(ValidationError::new(
            ValidationCode::ErrInterfaceNotFound,
            &rp,
            format!("интерфейс маршрута '{}' не найден", route.interface),
        ));
        return;
    };

    if let Some(gw) = route.gateway {
        let family_ok = matches!(
            (route.destination, gw),
            (IpNet::V4(_), IpAddr::V4(_)) | (IpNet::V6(_), IpAddr::V6(_))
        );
        if !family_ok {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                &rp,
                format!(
                    "несовпадение семейства IP между destination ({}) и gateway ({gw})",
                    route.destination
                ),
            ));
        }
    }

    if route.table_id == Some(0) {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            &rp,
            "table_id маршрута не может быть равен 0",
        ));
    }

    let default_table = match iface.master_vrf.as_deref() {
        Some("vrf-mgmt") => 250,
        Some("vrf-telemetry") => 251,
        Some(vrf_name) => ifaces
            .get(vrf_name)
            .and_then(|v| v.vrf_table_id)
            .unwrap_or(254),
        None => 254,
    };

    out_routes.push(CompiledRoute {
        destination: route.destination,
        gateway: route.gateway,
        interface: Some(route.interface.clone()),
        table_id: route.table_id.unwrap_or(default_table),
        metric: route.metric,
        is_blackhole: false,
        is_unreachable: false,
    });
}

fn topo_sort_interfaces(
    interfaces: &[InterfaceConfig],
    raw_map: &BTreeMap<&str, &InterfaceConfig>,
    errors: &mut Vec<ValidationError>,
) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Visiting,
        Visited,
    }

    fn dfs(
        name: &str,
        raw_map: &BTreeMap<&str, &InterfaceConfig>,
        state: &mut BTreeMap<String, State>,
        order: &mut Vec<String>,
        errors: &mut Vec<ValidationError>,
    ) {
        if let Some(&st) = state.get(name) {
            if st == State::Visiting {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceCycle,
                    format!("interfaces.{name}"),
                    format!("обнаружен цикл зависимостей в Interface DAG через '{name}'"),
                ));
            }
            return;
        }
        state.insert(name.to_owned(), State::Visiting);
        if let Some(cfg) = raw_map.get(name) {
            if let Some(parent) = &cfg.parent
                && raw_map.contains_key(parent.as_str())
            {
                dfs(parent, raw_map, state, order, errors);
            }
            if let Some(master) = &cfg.master_vrf
                && raw_map.contains_key(master.as_str())
            {
                dfs(master, raw_map, state, order, errors);
            }
            if let Some(master_br) = &cfg.master_bridge
                && raw_map.contains_key(master_br.as_str())
            {
                dfs(master_br, raw_map, state, order, errors);
            }
            if let Some(bond) = &cfg.bond {
                for slave in &bond.slaves {
                    if raw_map.contains_key(slave.as_str()) {
                        dfs(slave, raw_map, state, order, errors);
                    }
                }
            }
            if let Some(erspan) = &cfg.erspan
                && raw_map.contains_key(erspan.egress_interface.as_str())
            {
                dfs(&erspan.egress_interface, raw_map, state, order, errors);
            }
        }
        state.insert(name.to_owned(), State::Visited);
        order.push(name.to_owned());
    }

    let mut state = BTreeMap::new();
    let mut order = Vec::with_capacity(interfaces.len());
    for iface in interfaces {
        dfs(&iface.name, raw_map, &mut state, &mut order, errors);
    }
    order
}
