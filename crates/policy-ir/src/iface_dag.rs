//! Валидация и топологическая сортировка `Interface DAG` (NIC -> VLAN / Loopback / vrf-mgmt)
//! и расчёт каскадного MTU / `blackhole`-маршрутов для `routed_nat_pools`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use firewall_config::{FirewallConfig, InterfaceConfig, InterfaceKind, StaticRouteConfig};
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
    pub zone: Option<String>,
    pub untagged_trunk: bool,
    pub mtu: u16,
    pub ipv6_addr_gen_mode: Ipv6AddrGenMode,
    pub node_addresses: Vec<IpNet>,
    pub floating_vips: Vec<firewall_config::FloatingVipConfig>,
    pub dhcp4_client: bool,
    pub wan_slaac: bool,
    pub ipv6_ra_server: bool,
}

/// Нормализованный маршрут (пользовательский или автосгенерированный `blackhole` для `routed_nat_pools`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledRoute {
    pub destination: IpNet,
    pub gateway: Option<IpAddr>,
    pub interface: Option<String>,
    pub table_id: u32,
    pub metric: u32,
    pub is_blackhole: bool,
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

    let zone_names: BTreeSet<&str> = cfg
        .cluster_shared
        .zones
        .iter()
        .map(|z| z.name.as_str())
        .collect();

    // 1. Проверка базовых ограничений на каждый интерфейс
    for iface in &cfg.node_local.interfaces {
        let p = format!("interfaces.{}", iface.name);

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

        if iface.kind == InterfaceKind::Vlan8021q {
            match iface.vlan_id {
                Some(1..=4094) => {}
                other => errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    &p,
                    format!("некорректный 802.1Q vlan_id: {other:?}"),
                )),
            }
            if let Some(parent_name) = &iface.parent {
                if let Some(parent) = raw_map.get(parent_name.as_str()) {
                    if iface.mtu > parent.mtu {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrMtuCascadeViolation,
                            &p,
                            format!(
                                "MTU VLAN ({}) превышает MTU родительского интерфейса '{}' ({})",
                                iface.mtu, parent.name, parent.mtu
                            ),
                        ));
                    }
                } else {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInterfaceNotFound,
                        &p,
                        format!("родительский интерфейс '{parent_name}' не найден"),
                    ));
                }
            } else {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    &p,
                    "для VLAN 802.1Q обязателен parent",
                ));
            }
        }

        if iface.kind == InterfaceKind::VrfMgmt && iface.vrf_table_id != Some(250) {
            errors.push(ValidationError::new(
                ValidationCode::ErrVrfMgmtInvalidTable,
                &p,
                "для VrfMgmt обязательно указание vrf_table_id = 250",
            ));
        }

        if let Some(master_name) = &iface.master_vrf {
            if let Some(master) = raw_map.get(master_name.as_str()) {
                if master.kind != InterfaceKind::VrfMgmt {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrVrfMgmtInvalidTable,
                        &p,
                        format!("master_vrf '{master_name}' не имеет тип VrfMgmt"),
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
            let addr_gen = if iface.untagged_trunk {
                // Обязательный инвариант PATH-05: IN6_ADDR_GEN_MODE_NONE на untagged-транках!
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

            let ci = CompiledInterface {
                name: iface.name.clone(),
                kind: iface.kind,
                parent: iface.parent.clone(),
                vlan_id: iface.vlan_id,
                vrf_table_id: iface.vrf_table_id,
                master_vrf: iface.master_vrf.clone(),
                zone: iface.zone.clone(),
                untagged_trunk: iface.untagged_trunk,
                mtu: iface.mtu,
                ipv6_addr_gen_mode: addr_gen,
                node_addresses: iface.node_addresses.clone(),
                floating_vips: iface.floating_vips.clone(),
                dhcp4_client: iface.dhcp4_client,
                wan_slaac: iface.wan_slaac,
                ipv6_ra_server: iface.ipv6_ra_server,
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
        });
    }

    // 4. Пользовательские статические маршруты
    for route in &cfg.node_local.static_routes {
        compile_static_route(route, &compiled.by_name, &mut compiled.routes, errors);
    }

    compiled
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

    let default_table = if iface.master_vrf.as_deref() == Some("vrf-mgmt") {
        250
    } else {
        254
    };

    out_routes.push(CompiledRoute {
        destination: route.destination,
        gateway: route.gateway,
        interface: Some(route.interface.clone()),
        table_id: route.table_id.unwrap_or(default_table),
        metric: route.metric,
        is_blackhole: false,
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
