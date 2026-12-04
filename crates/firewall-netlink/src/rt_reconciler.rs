//! Идемпотентный `NETLINK_ROUTE` (`rtnetlink`) реконсилятор `P0` + `P1 Enterprise`:
//! `Interface DAG` (`Physical`, `Bond/LAG`, `802.1Q`, `802.1ad QinQ`, `WireGuard`, `XFRM`, `IFB`,
//! `vrf-mgmt` 250, `vrf-telemetry` 251), 7-уровневая RPDB (`RTM_NEWRULE`), `Selective Proxy ARP/NDP`
//! (`NTF_PROXY`), `RTPROT_FIREWALL` (186), `blackhole`/`unreachable` маршруты и `floating_vips` (`IFA_F_NODAD`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use firewall_config::{
    BondConfig, BondMode, BondXmitHashPolicy, BridgeMcastRouterMode, BridgePortSecurityConfig,
    BridgeProfileConfig, InterVrfLeakRouteConfig, InterfaceKind, LacpRate, MultiWanRoutingConfig,
    TenantVrfConfig,
};
use ipnet::IpNet;
use policy_ir::{CompiledInterface, CompiledNetwork, CompiledRoute, Ipv6AddrGenMode};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, AF_UNSPEC, ETH_P_8021AD, ETH_P_8021Q, FR_ACT_TO_TBL, FRA_FWMARK, FRA_FWMASK,
    FRA_IIFNAME, FRA_L3MDEV, FRA_OIFNAME, FRA_PRIORITY, FRA_SUPPRESS_PREFIXLEN, FRA_TABLE,
    IFA_ADDRESS, IFA_F_NODAD, IFA_F_PERMANENT, IFA_FLAGS, IFA_LOCAL, IFF_UP, IFLA_AF_SPEC,
    IFLA_BOND_AD_LACP_RATE, IFLA_BOND_MIIMON, IFLA_BOND_MIN_LINKS, IFLA_BOND_MODE,
    IFLA_BOND_XMIT_HASH_POLICY, IFLA_BR_FDB_MAX_LEARNED, IFLA_BR_MCAST_HASH_MAX,
    IFLA_BR_MCAST_IGMP_VERSION, IFLA_BR_MCAST_MLD_VERSION, IFLA_BR_MCAST_SNOOPING,
    IFLA_BR_STP_STATE, IFLA_BR_VLAN_FILTERING, IFLA_BRPORT_BCAST_FLOOD, IFLA_BRPORT_FAST_LEAVE,
    IFLA_BRPORT_GUARD, IFLA_BRPORT_ISOLATED, IFLA_BRPORT_LEARNING, IFLA_BRPORT_LOCKED,
    IFLA_BRPORT_MCAST_FLOOD, IFLA_BRPORT_MULTICAST_ROUTER, IFLA_BRPORT_PROTECT,
    IFLA_BRPORT_UNICAST_FLOOD, IFLA_IFNAME, IFLA_INET6_ADDR_GEN_MODE, IFLA_INFO_DATA,
    IFLA_INFO_KIND, IFLA_INFO_SLAVE_DATA, IFLA_INFO_SLAVE_KIND, IFLA_LINK, IFLA_LINKINFO,
    IFLA_MASTER, IFLA_MTU, IFLA_VLAN_ID, IFLA_VLAN_PROTOCOL, IFLA_VRF_TABLE, IFLA_XDP, IFLA_XDP_FD,
    IFLA_XDP_FLAGS, IFLA_XFRM_IF_ID, IFLA_XFRM_LINK, IN6_ADDR_GEN_MODE_EUI64,
    IN6_ADDR_GEN_MODE_NONE, IN6_ADDR_GEN_MODE_STABLE_PRIVACY, MARK_STRICT_OVERRIDE,
    MARK_WAN_BLACKHOLE, MARK_WAN_ID_MASK, NDA_DST, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CREATE,
    NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NTF_PROXY, NUD_PERMANENT, RT_SCOPE_LINK,
    RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTA_DST, RTA_GATEWAY,
    RTA_OIF, RTA_PRIORITY, RTA_TABLE, RTM_DELADDR, RTM_DELROUTE, RTM_DELRULE, RTM_GETLINK,
    RTM_GETROUTE, RTM_GETRULE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH, RTM_NEWROUTE, RTM_NEWRULE,
    RTM_SETLINK, RTN_BLACKHOLE, RTN_UNICAST, RTN_UNREACHABLE, RTPROT_FIREWALL, XDP_FLAGS_DRV_MODE,
    XDP_FLAGS_SKB_MODE,
};

pub const TABLE_MULTI_WAN_BLACKHOLE: u32 = 249;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilePlan {
    pub interfaces: Vec<CompiledInterface>,
    pub routes: Vec<CompiledRoute>,
}

/// Декларативная запись таблицы `ip rule` (RPDB через `rtnetlink`: P1 7-уровневая и P2 VRF-Lite).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpdbRuleSpec {
    pub family: u8,
    pub priority: u32,
    pub table_id: u32,
    pub fwmark: Option<(u32, u32)>,
    pub iifname: Option<String>,
    pub oifname: Option<String>,
    pub suppress_prefixlen: Option<u32>,
    /// P2 Multi-Tenant VRF-Lite: правило `from all l3mdev` (`FRA_L3MDEV = 1`, `pref 150`).
    #[serde(default)]
    pub l3mdev: bool,
}

#[must_use]
pub fn build_reconcile_plan(net: &CompiledNetwork) -> ReconcilePlan {
    ReconcilePlan {
        interfaces: net.ordered_interfaces.clone(),
        routes: net.routes.clone(),
    }
}

/// Формирует каноническую 7-уровневую RPDB для IPv4 и IPv6 (`WAN-01..05`, `ROUTE-04`):
/// `pref 0` local -> `pref 100` `vrf-mgmt` (250) -> `pref 105` `vrf-telemetry` (251) ->
/// `pref 200` strict WAN override `(0x200|N)/0x2FF` -> `pref 300` `main suppress_prefixlength 0` ->
/// `pref 400` outgoing PBR `N/0x0FF` + `0xFE -> table_blackhole` -> `pref 500` `main`.
#[must_use]
pub fn build_seven_tier_rpdb(
    net: &CompiledNetwork,
    routing: &MultiWanRoutingConfig,
) -> Vec<RpdbRuleSpec> {
    let mut rules = Vec::new();
    let has_vrf_mgmt = net
        .ordered_interfaces
        .iter()
        .any(|i| i.kind == InterfaceKind::VrfMgmt);
    let has_vrf_tel = net
        .ordered_interfaces
        .iter()
        .any(|i| i.kind == InterfaceKind::VrfTelemetry);

    for family in [AF_INET, AF_INET6] {
        // Уровень 1 (pref 0): local
        rules.push(RpdbRuleSpec {
            family,
            priority: 0,
            table_id: RT_TABLE_LOCAL,
            fwmark: None,
            iifname: None,
            oifname: None,
            suppress_prefixlen: None,
            l3mdev: false,
        });

        // Уровень 2 (pref 100): vrf-mgmt (table 250)
        if has_vrf_mgmt {
            rules.push(RpdbRuleSpec {
                family,
                priority: 100,
                table_id: 250,
                fwmark: None,
                iifname: Some("vrf-mgmt".to_owned()),
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
            rules.push(RpdbRuleSpec {
                family,
                priority: 100,
                table_id: 250,
                fwmark: None,
                iifname: None,
                oifname: Some("vrf-mgmt".to_owned()),
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }

        // Уровень 3 (pref 105): vrf-telemetry (table 251)
        if has_vrf_tel {
            rules.push(RpdbRuleSpec {
                family,
                priority: 105,
                table_id: 251,
                fwmark: None,
                iifname: Some("vrf-telemetry".to_owned()),
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
            rules.push(RpdbRuleSpec {
                family,
                priority: 105,
                table_id: 251,
                fwmark: None,
                iifname: None,
                oifname: Some("vrf-telemetry".to_owned()),
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }

        // Уровень 4 (pref 200): strict WAN reply symmetry & override-PBR
        for gw in &routing.gateways {
            let gw_family = match gw.family {
                firewall_config::AddressFamily::Ipv4 => AF_INET,
                firewall_config::AddressFamily::Ipv6 => AF_INET6,
            };
            if gw_family != family {
                continue;
            }
            rules.push(RpdbRuleSpec {
                family,
                priority: 200,
                table_id: gw.table_id,
                fwmark: Some((
                    u32::from(gw.mark_id) | MARK_STRICT_OVERRIDE,
                    MARK_WAN_ID_MASK | MARK_STRICT_OVERRIDE,
                )),
                iifname: None,
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }

        // Уровень 5 (pref 300): main suppress_prefixlength 0 (connected/static/BIRD2 до PBR!)
        if !routing.gateways.is_empty() {
            rules.push(RpdbRuleSpec {
                family,
                priority: 300,
                table_id: u32::from(RT_TABLE_MAIN),
                fwmark: None,
                iifname: None,
                oifname: None,
                suppress_prefixlen: Some(0),
                l3mdev: false,
            });
        }

        // Уровень 6 (pref 400): исходящий PBR + blackhole 0xFE
        for gw in &routing.gateways {
            let gw_family = match gw.family {
                firewall_config::AddressFamily::Ipv4 => AF_INET,
                firewall_config::AddressFamily::Ipv6 => AF_INET6,
            };
            if gw_family != family {
                continue;
            }
            rules.push(RpdbRuleSpec {
                family,
                priority: 400,
                table_id: gw.table_id,
                fwmark: Some((u32::from(gw.mark_id), MARK_WAN_ID_MASK)),
                iifname: None,
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }
        if !routing.gateways.is_empty() {
            rules.push(RpdbRuleSpec {
                family,
                priority: 400,
                table_id: TABLE_MULTI_WAN_BLACKHOLE,
                fwmark: Some((MARK_WAN_BLACKHOLE, MARK_WAN_ID_MASK)),
                iifname: None,
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }

        // Уровень 7 (pref 500): системный fallback main
        if !routing.gateways.is_empty() {
            rules.push(RpdbRuleSpec {
                family,
                priority: 500,
                table_id: u32::from(RT_TABLE_MAIN),
                fwmark: None,
                iifname: None,
                oifname: None,
                suppress_prefixlen: None,
                l3mdev: false,
            });
        }
    }
    rules
}

/// Строит план RPDB с учётом `P2 Multi-Tenant VRF-Lite` (`ROUTE-05`):
/// при наличии тенантных VRF переносит `lookup local` на `pref 160` (после `pref 110..149`
/// per-VRF local/connected и `pref 150 l3mdev`, но строго ДО `pref 200..500` Multi-WAN PBR!).
#[must_use]
pub fn build_p2_vrf_rpdb(
    net: &CompiledNetwork,
    routing: &MultiWanRoutingConfig,
    tenant_vrfs: &[TenantVrfConfig],
) -> Vec<RpdbRuleSpec> {
    if tenant_vrfs.is_empty() {
        return build_seven_tier_rpdb(net, routing);
    }

    let mut base = build_seven_tier_rpdb(net, routing);
    // В P2 VRF-Lite стандартное `pref 0 lookup local` заменяется на `pref 160 lookup local`!
    base.retain(|r| !(r.priority == 0 && r.table_id == RT_TABLE_LOCAL));

    for family in [AF_INET, AF_INET6] {
        // pref 110..149: per-VRF local/connected (`suppress_prefixlength 0`) до per-VRF PBR
        for (idx, vrf) in tenant_vrfs.iter().enumerate() {
            let prio = 110u32.saturating_add(u32::try_from(idx).unwrap_or(39).min(39));
            base.push(RpdbRuleSpec {
                family,
                priority: prio,
                table_id: vrf.table_id,
                fwmark: None,
                iifname: Some(vrf.name.clone()),
                oifname: None,
                suppress_prefixlen: Some(0),
                l3mdev: false,
            });
        }
        // pref 150: `from all l3mdev`
        base.push(RpdbRuleSpec {
            family,
            priority: 150,
            table_id: 0,
            fwmark: None,
            iifname: None,
            oifname: None,
            suppress_prefixlen: None,
            l3mdev: true,
        });
        // pref 160: `from all lookup local` — строго ПОСЛЕ `l3mdev` (150) и ДО Multi-WAN PBR (200..500)!
        base.push(RpdbRuleSpec {
            family,
            priority: 160,
            table_id: RT_TABLE_LOCAL,
            fwmark: None,
            iifname: None,
            oifname: None,
            suppress_prefixlen: None,
            l3mdev: false,
        });
    }

    base.sort_by_key(|r| (r.family, r.priority, r.table_id));
    base
}

/// Событие детектирования MAC Flapping (`L2_MAC_FLAP`, `L2-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacFlapAlert {
    pub mac: [u8; 6],
    pub from_port: String,
    pub to_port: String,
    pub moves_in_window: u32,
}

/// Детектор быстрого переноса MAC-адресов между портами моста (`mac_move_alert_threshold_per_sec`).
#[derive(Clone, Debug)]
pub struct MacFlapTracker {
    threshold_per_sec: u32,
    state: BTreeMap<[u8; 6], (String, u64, u32)>,
}

impl MacFlapTracker {
    #[must_use]
    pub const fn new(threshold_per_sec: u32) -> Self {
        Self {
            threshold_per_sec,
            state: BTreeMap::new(),
        }
    }

    /// Регистрирует наблюдение `(mac, port)` в секунду `now_unix` и возвращает `MacFlapAlert` при превышении порога.
    pub fn observe(&mut self, mac: [u8; 6], port: &str, now_unix: u64) -> Option<MacFlapAlert> {
        if self.state.len() >= 16_384 && !self.state.contains_key(&mac) {
            self.state
                .retain(|_, (_, ts, _)| now_unix.saturating_sub(*ts) <= 5);
        }
        match self.state.get_mut(&mac) {
            Some((last_port, window_sec, count)) => {
                if *last_port == port {
                    return None;
                }
                let prev_port = last_port.clone();
                *last_port = port.to_owned();
                if *window_sec == now_unix {
                    *count = count.saturating_add(1);
                } else {
                    *window_sec = now_unix;
                    *count = 1;
                }
                if *count >= self.threshold_per_sec.max(1) {
                    return Some(MacFlapAlert {
                        mac,
                        from_port: prev_port,
                        to_port: port.to_owned(),
                        moves_in_window: *count,
                    });
                }
                None
            }
            None => {
                self.state.insert(mac, (port.to_owned(), now_unix, 0));
                None
            }
        }
    }
}

/// Pure-Rust `NETLINK_ROUTE` клиент для сверки интерфейсов, VRF, VLAN/QinQ, Bond, Bridge, WireGuard, XFRM, RPDB, pneigh и маршрутов.
pub struct RtNetlinkClient {
    sock: NetlinkSocket,
}

impl RtNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Route, 0)?,
        })
    }

    /// Возвращает карту `ifname -> ifindex` текущих интерфейсов в активном network namespace.
    pub fn list_ifindexes(&mut self) -> Result<BTreeMap<String, i32>, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let mut map = BTreeMap::new();
        for (_t, payload) in replies {
            if payload.len() < 16 {
                continue;
            }
            let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
            if let Ok(nlas) = iter_nlas(&payload[16..]) {
                for a in nlas {
                    if a.attr_type == IFLA_IFNAME {
                        let name = String::from_utf8_lossy(a.payload)
                            .trim_end_matches('\0')
                            .to_owned();
                        if !name.is_empty() {
                            map.insert(name, ifindex);
                        }
                    }
                }
            }
        }
        Ok(map)
    }

    /// Применяет весь `Interface DAG`, `floating_vips`, `proxy_neighbors` (`NTF_PROXY`), `untagged_trunk` и маршруты.
    pub fn reconcile(&mut self, net: &CompiledNetwork) -> Result<(), NetlinkError> {
        let mut ifindexes = self.list_ifindexes()?;

        // 1. Создание / обновление интерфейсов в топологическом порядке Interface DAG
        for iface in &net.ordered_interfaces {
            match iface.kind {
                InterfaceKind::VrfMgmt | InterfaceKind::VrfTelemetry | InterfaceKind::VrfTenant => {
                    if !ifindexes.contains_key(&iface.name) {
                        let default_tbl = match iface.kind {
                            InterfaceKind::VrfTelemetry => 251,
                            InterfaceKind::VrfTenant => 1000,
                            _ => 250,
                        };
                        let table_id = iface.vrf_table_id.unwrap_or(default_tbl);
                        self.create_vrf(&iface.name, table_id)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Bridge => {
                    if !ifindexes.contains_key(&iface.name) {
                        self.create_bridge(&iface.name, None)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::BridgeSvi => {
                    if !ifindexes.contains_key(&iface.name) {
                        let parent_name = iface.parent.as_deref().ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "у BridgeSvi '{}' отсутствует parent",
                                iface.name
                            ))
                        })?;
                        let parent_idx = *ifindexes.get(parent_name).ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "мост '{parent_name}' для BridgeSvi '{}' не найден",
                                iface.name
                            ))
                        })?;
                        let vlan_id = iface.vlan_id.ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "у BridgeSvi '{}' отсутствует vlan_id",
                                iface.name
                            ))
                        })?;
                        self.create_vlan(&iface.name, parent_idx, vlan_id, ETH_P_8021Q)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Bond => {
                    if !ifindexes.contains_key(&iface.name)
                        && let Some(bond_cfg) = &iface.bond
                    {
                        self.create_bond(&iface.name, bond_cfg)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                    if let (Some(&bond_idx), Some(bond_cfg)) =
                        (ifindexes.get(&iface.name), &iface.bond)
                    {
                        for slave_name in &bond_cfg.slaves {
                            if let Some(&slave_idx) = ifindexes.get(slave_name) {
                                self.enslave_port_to_bond(slave_idx, bond_idx)?;
                            }
                        }
                    }
                }
                InterfaceKind::Vlan8021q | InterfaceKind::Vlan8021ad => {
                    if !ifindexes.contains_key(&iface.name) {
                        let parent_name = iface.parent.as_deref().ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "у VLAN '{}' отсутствует parent",
                                iface.name
                            ))
                        })?;
                        let parent_idx = *ifindexes.get(parent_name).ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "parent '{parent_name}' для VLAN '{}' не найден в netns",
                                iface.name
                            ))
                        })?;
                        let vlan_id = iface.vlan_id.ok_or_else(|| {
                            NetlinkError::CompileError(format!(
                                "у VLAN '{}' отсутствует vlan_id",
                                iface.name
                            ))
                        })?;
                        let proto = if iface.kind == InterfaceKind::Vlan8021ad {
                            ETH_P_8021AD
                        } else {
                            ETH_P_8021Q
                        };
                        self.create_vlan(&iface.name, parent_idx, vlan_id, proto)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Wireguard => {
                    if !ifindexes.contains_key(&iface.name) {
                        self.create_simple_link(&iface.name, "wireguard")?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Xfrm => {
                    if !ifindexes.contains_key(&iface.name)
                        && let Some(if_id) = iface.xfrm_if_id
                    {
                        let link_idx = iface
                            .parent
                            .as_deref()
                            .and_then(|p| ifindexes.get(p).copied())
                            .unwrap_or(1);
                        self.create_xfrm_iface(&iface.name, link_idx, if_id)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Physical
                | InterfaceKind::Loopback
                | InterfaceKind::Pppoe
                | InterfaceKind::Erspan => {}
            }

            if let Some(&ifindex) = ifindexes.get(&iface.name) {
                let master_idx = iface
                    .master_vrf
                    .as_deref()
                    .or(iface.master_bridge.as_deref())
                    .and_then(|m| ifindexes.get(m).copied());
                self.configure_link(ifindex, iface, master_idx)?;
                for addr in iface
                    .node_addresses
                    .iter()
                    .copied()
                    .chain(iface.floating_vips.iter().map(|v| v.address))
                {
                    let u_idx = u32::try_from(ifindex).unwrap_or(0);
                    self.ensure_address(u_idx, addr)?;
                }
                // Selective Proxy ARP/NDP (`NTF_PROXY`, при `proxy_arp = 0`)
                for pn in &iface.proxy_neighbors {
                    self.ensure_proxy_neighbor(ifindex, pn.ip)?;
                }
            } else if matches!(
                iface.kind,
                InterfaceKind::Vlan8021q
                    | InterfaceKind::Vlan8021ad
                    | InterfaceKind::VrfMgmt
                    | InterfaceKind::VrfTelemetry
                    | InterfaceKind::VrfTenant
                    | InterfaceKind::Bridge
                    | InterfaceKind::BridgeSvi
                    | InterfaceKind::Bond
            ) {
                return Err(NetlinkError::CompileError(format!(
                    "не удалось найти созданный интерфейс '{}'",
                    iface.name
                )));
            }
        }

        // 2. Маршруты (`static_routes`, `blackhole` для `routed_nat_pools`, `unreachable` для VRF)
        for route in &net.routes {
            let oif = route
                .interface
                .as_deref()
                .and_then(|n| ifindexes.get(n).copied())
                .and_then(|i| u32::try_from(i).ok());
            self.ensure_route(route, oif)?;
        }
        self.prune_stale_firewall_routes(&net.routes)?;

        Ok(())
    }

    /// Применяет 7-уровневую RPDB (`ip rule`) и персональные таблицы Multi-WAN (`table_id 100..=199` + `blackhole`).
    pub fn reconcile_multi_wan_rpdb(
        &mut self,
        net: &CompiledNetwork,
        routing: &MultiWanRoutingConfig,
    ) -> Result<(), NetlinkError> {
        let ifindexes = self.list_ifindexes()?;
        let rpdb = build_seven_tier_rpdb(net, routing);
        for rule in &rpdb {
            // pref 0 local уже существует в ядре
            if rule.priority == 0 {
                continue;
            }
            self.ensure_rpdb_rule(rule)?;
        }
        self.prune_stale_rpdb_rules(&rpdb)?;

        // Персональные таблицы Multi-WAN (100..=199) и blackhole-таблица (249)
        for gw in &routing.gateways {
            let default_dst = match gw.family {
                firewall_config::AddressFamily::Ipv4 => "0.0.0.0/0",
                firewall_config::AddressFamily::Ipv6 => "::/0",
            };
            if let Ok(dst) = default_dst.parse::<IpNet>() {
                let oif = ifindexes
                    .get(&gw.interface)
                    .copied()
                    .and_then(|i| u32::try_from(i).ok());
                let route = CompiledRoute {
                    destination: dst,
                    gateway: gw.nexthop,
                    interface: Some(gw.interface.clone()),
                    table_id: gw.table_id,
                    metric: 100,
                    is_blackhole: false,
                    is_unreachable: false,
                };
                if oif.is_some() {
                    self.ensure_route(&route, oif)?;
                }
            }
        }
        if !routing.gateways.is_empty() {
            for default_dst in ["0.0.0.0/0", "::/0"] {
                if let Ok(dst) = default_dst.parse::<IpNet>() {
                    let bh = CompiledRoute {
                        destination: dst,
                        gateway: None,
                        interface: None,
                        table_id: TABLE_MULTI_WAN_BLACKHOLE,
                        metric: 100,
                        is_blackhole: true,
                        is_unreachable: false,
                    };
                    self.ensure_route(&bh, None)?;
                }
            }
        }
        Ok(())
    }

    /// Применяет параметры `P2 Bridge / SVI` (`vlan_filtering=1`, `fdb_max_learned`, `multicast_snooping=1`,
    /// атрибуты `IFLA_BRPORT_*` и принудительный `ADMIN DOWN` slave-портов на `HA Standby`, `IFACE-05`).
    pub fn reconcile_bridge_profiles(
        &mut self,
        profiles: &[BridgeProfileConfig],
        ha_standby: bool,
    ) -> Result<(), NetlinkError> {
        let mut ifindexes = self.list_ifindexes()?;
        for bp in profiles {
            if !ifindexes.contains_key(&bp.bridge) {
                self.create_bridge(&bp.bridge, Some(bp))?;
                ifindexes = self.list_ifindexes()?;
            } else if let Some(&br_idx) = ifindexes.get(&bp.bridge) {
                self.configure_bridge_attrs(br_idx, bp)?;
            }
            let Some(&br_idx) = ifindexes.get(&bp.bridge) else {
                continue;
            };
            for port in &bp.ports {
                if let Some(&port_idx) = ifindexes.get(&port.name) {
                    self.configure_bridge_slave_port(port_idx, br_idx, port, ha_standby)?;
                }
            }
        }
        Ok(())
    }

    /// Бесшовная миграция RPDB для `P2 Multi-Tenant VRF-Lite` (`ROUTE-05`):
    /// при наличии `tenant_vrfs` сначала добавляет `pref 160 lookup local` + `pref 150 l3mdev` + `pref 110..149`,
    /// и только после `ACK` ядра удаляет `pref 0 lookup local` (при отключении `tenant_vrfs` — обратный порядок).
    pub fn reconcile_p2_vrf_rpdb(
        &mut self,
        net: &CompiledNetwork,
        routing: &MultiWanRoutingConfig,
        tenant_vrfs: &[TenantVrfConfig],
    ) -> Result<(), NetlinkError> {
        if tenant_vrfs.is_empty() {
            // Обратная миграция: сначала гарантируем `pref 0 lookup local`, затем чистим `pref 160`
            for family in [AF_INET, AF_INET6] {
                let local0 = RpdbRuleSpec {
                    family,
                    priority: 0,
                    table_id: RT_TABLE_LOCAL,
                    fwmark: None,
                    iifname: None,
                    oifname: None,
                    suppress_prefixlen: None,
                    l3mdev: false,
                };
                let _ = self.ensure_rpdb_rule(&local0);
                let _ = self.delete_rpdb_local_rule(family, 160);
            }
            return self.reconcile_multi_wan_rpdb(net, routing);
        }

        let rpdb = build_p2_vrf_rpdb(net, routing, tenant_vrfs);
        // 1. Вставляем все правила, включая `pref 160 lookup local` и `pref 150 l3mdev`
        for rule in &rpdb {
            self.ensure_rpdb_rule(rule)?;
        }
        // 2. Только после подтверждённой установки `pref 160 lookup local` удаляем `pref 0 lookup local`!
        for family in [AF_INET, AF_INET6] {
            match self.delete_rpdb_local_rule(family, 0) {
                Ok(()) | Err(NetlinkError::KernelAck { code: -2, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        self.prune_stale_rpdb_rules(&rpdb)?;
        Ok(())
    }

    /// Устанавливает контролируемые меж-VRF маршруты (`inter_vrf_leaks`, `ROUTE-05`):
    /// в таблицу исходного `from_vrf` добавляется маршрут на `destination_cidr` через `dev <to_vrf>`.
    pub fn apply_inter_vrf_leak_routes(
        &mut self,
        leaks: &[InterVrfLeakRouteConfig],
        tenant_vrfs: &[TenantVrfConfig],
    ) -> Result<(), NetlinkError> {
        if leaks.is_empty() {
            return Ok(());
        }
        let ifindexes = self.list_ifindexes()?;
        for leak in leaks {
            let Some(src_vrf) = tenant_vrfs.iter().find(|v| v.name == leak.from_vrf) else {
                continue;
            };
            let Some(&dst_idx) = ifindexes.get(&leak.to_vrf) else {
                return Err(NetlinkError::CompileError(format!(
                    "целевой VRF '{}' для меж-VRF маршрута {} не найден",
                    leak.to_vrf, leak.destination_cidr
                )));
            };
            let oif = u32::try_from(dst_idx).ok();
            let route = CompiledRoute {
                destination: leak.destination_cidr,
                gateway: None,
                interface: Some(leak.to_vrf.clone()),
                table_id: src_vrf.table_id,
                metric: 100,
                is_blackhole: false,
                is_unreachable: false,
            };
            self.ensure_route(&route, oif)?;
        }
        Ok(())
    }

    /// Прикрепляет загруженный `XDP` файловый дескриптор к интерфейсу `ifindex` через `RTM_SETLINK IFLA_XDP`.
    /// Передача `prog_fd = -1` отсоединяет XDP-программу.
    pub fn attach_xdp_fd(
        &mut self,
        ifindex: i32,
        prog_fd: i32,
        driver_mode: bool,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let bytes = encode_link_xdp_attach_msg(ifindex, prog_fd, driver_mode, seq);
        self.sock.transact_ack(&bytes, &[seq])
    }

    fn delete_rpdb_local_rule(&mut self, family: u8, priority: u32) -> Result<(), NetlinkError> {
        let mut del = NlBuf::new();
        let seq = self.sock.next_seq();
        // На RTM_DEL* флаг 0x200 означает NLM_F_BULK (а не NLM_F_ACK_TLVS) -> передаём только REQUEST | ACK!
        let m = del.begin_nlmsg(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, seq);
        del.push_fib_rule_hdr(
            family,
            u8::try_from(RT_TABLE_LOCAL).unwrap_or(255),
            FR_ACT_TO_TBL,
            0,
        );
        del.attr_ne32(FRA_PRIORITY, priority);
        del.end_nlmsg(m);
        self.sock.transact_ack(del.as_slice(), &[seq])
    }

    fn create_bridge(
        &mut self,
        name: &str,
        profile: Option<&BridgeProfileConfig>,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "bridge");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_u8(IFLA_BR_VLAN_FILTERING, 1);
                d.attr_u8(
                    IFLA_BR_MCAST_SNOOPING,
                    u8::from(profile.is_none_or(|p| p.multicast_snooping)),
                );
                d.attr_ne32(
                    IFLA_BR_STP_STATE,
                    u32::from(profile.is_some_and(|p| p.stp.enabled)),
                );
                if let Some(bp) = profile {
                    d.attr_u8(IFLA_BR_MCAST_IGMP_VERSION, bp.igmp_version);
                    d.attr_u8(IFLA_BR_MCAST_MLD_VERSION, bp.mld_version);
                    d.attr_ne32(
                        IFLA_BR_MCAST_HASH_MAX,
                        bp.mcast_max_groups.next_power_of_two().max(64),
                    );
                    d.attr_ne32(IFLA_BR_FDB_MAX_LEARNED, bp.fdb_max_learned);
                }
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn configure_bridge_attrs(
        &mut self,
        br_ifindex: i32,
        bp: &BridgeProfileConfig,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
        buf.push_ifinfomsg(AF_UNSPEC, br_ifindex, IFF_UP, IFF_UP);
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "bridge");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_u8(IFLA_BR_VLAN_FILTERING, 1);
                d.attr_u8(IFLA_BR_MCAST_SNOOPING, u8::from(bp.multicast_snooping));
                d.attr_u8(IFLA_BR_MCAST_IGMP_VERSION, bp.igmp_version);
                d.attr_u8(IFLA_BR_MCAST_MLD_VERSION, bp.mld_version);
                d.attr_ne32(IFLA_BR_FDB_MAX_LEARNED, bp.fdb_max_learned);
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn configure_bridge_slave_port(
        &mut self,
        port_ifindex: i32,
        bridge_ifindex: i32,
        port: &BridgePortSecurityConfig,
        ha_standby: bool,
    ) -> Result<(), NetlinkError> {
        // 1. Привязываем порт к мастеру-мосту и выставляем UP (Active) или ADMIN DOWN (HA Standby!)
        let (flags, change) = if ha_standby {
            (0u32, IFF_UP)
        } else {
            (IFF_UP, IFF_UP)
        };
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
        buf.push_ifinfomsg(AF_UNSPEC, port_ifindex, flags, change);
        buf.attr_ne32(IFLA_MASTER, u32::try_from(bridge_ifindex).unwrap_or(0));
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])?;

        // 2. Применяем ядерные атрибуты Port Security (`IFLA_INFO_SLAVE_KIND = "bridge"`)
        let mcast_rtr: u8 = match port.mcast_router {
            BridgeMcastRouterMode::Never => 0,
            BridgeMcastRouterMode::Auto => 1,
            BridgeMcastRouterMode::Permanent => 2,
        };
        let mut sbuf = NlBuf::new();
        let sseq = self.sock.next_seq();
        let sm = sbuf.begin_nlmsg(
            RTM_SETLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
            sseq,
        );
        sbuf.push_ifinfomsg(AF_UNSPEC, port_ifindex, 0, 0);
        sbuf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_SLAVE_KIND, "bridge");
            li.nested(IFLA_INFO_SLAVE_DATA, |d| {
                d.attr_u8(IFLA_BRPORT_GUARD, u8::from(port.bpdu_guard));
                d.attr_u8(IFLA_BRPORT_PROTECT, u8::from(port.root_guard));
                d.attr_u8(IFLA_BRPORT_FAST_LEAVE, u8::from(port.fast_leave));
                d.attr_u8(IFLA_BRPORT_LEARNING, u8::from(!port.learning_locked));
                d.attr_u8(
                    IFLA_BRPORT_UNICAST_FLOOD,
                    u8::from(port.unknown_unicast_flood),
                );
                d.attr_u8(IFLA_BRPORT_MCAST_FLOOD, u8::from(port.mcast_flood));
                d.attr_u8(IFLA_BRPORT_BCAST_FLOOD, u8::from(port.bcast_flood));
                d.attr_u8(IFLA_BRPORT_MULTICAST_ROUTER, mcast_rtr);
                d.attr_u8(IFLA_BRPORT_ISOLATED, u8::from(port.port_isolation));
                d.attr_u8(IFLA_BRPORT_LOCKED, u8::from(port.learning_locked));
            });
        });
        sbuf.end_nlmsg(sm);
        self.sock.transact_ack(sbuf.as_slice(), &[sseq])
    }
    /// (защита от утечки выделенного канала Voice/MPLS в таблицу `main`).
    pub fn set_gateway_table_blackhole(
        &mut self,
        table_id: u32,
        family: firewall_config::AddressFamily,
    ) -> Result<(), NetlinkError> {
        let dst_str = match family {
            firewall_config::AddressFamily::Ipv4 => "0.0.0.0/0",
            firewall_config::AddressFamily::Ipv6 => "::/0",
        };
        let dst: IpNet = dst_str
            .parse()
            .map_err(|_| NetlinkError::InvalidWire("bad default prefix"))?;
        self.ensure_route(
            &CompiledRoute {
                destination: dst,
                gateway: None,
                interface: None,
                table_id,
                metric: 100,
                is_blackhole: true,
                is_unreachable: false,
            },
            None,
        )
    }

    /// Назначает (`active = true`) или снимает (`active = false`) все `floating_vips` единой группой HA
    /// с флагом `IFA_F_NODAD` (исключая 1–2 с задержку IPv6 DAD для `RTO < 1 с`).
    pub fn apply_floating_vips_nodad(
        &mut self,
        vips: &[(String, IpNet)],
        active: bool,
    ) -> Result<usize, NetlinkError> {
        let ifindexes = self.list_ifindexes()?;
        let mut applied = 0usize;
        for (ifname, addr) in vips {
            if let Some(&idx) = ifindexes.get(ifname) {
                let u_idx = u32::try_from(idx).unwrap_or(0);
                if active {
                    self.ensure_address(u_idx, *addr)?;
                } else {
                    self.delete_address(u_idx, *addr)?;
                }
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Создаёт виртуальный интерфейс `ifb` (для WAN download QoS `sch_cake`).
    pub fn ensure_ifb(&mut self, name: &str) -> Result<i32, NetlinkError> {
        let mut ifindexes = self.list_ifindexes()?;
        if !ifindexes.contains_key(name) {
            self.create_simple_link(name, "ifb")?;
            ifindexes = self.list_ifindexes()?;
        }
        ifindexes.get(name).copied().ok_or_else(|| {
            NetlinkError::CompileError(format!("не удалось создать IFB-интерфейс '{name}'"))
        })
    }

    fn create_simple_link(&mut self, name: &str, kind: &str) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, kind);
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn create_bond(&mut self, name: &str, bond: &BondConfig) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        let mode_u8 = match bond.mode {
            BondMode::Ieee8023ad => 4u8,
            BondMode::ActiveBackup => 1u8,
            BondMode::BalanceXor => 2u8,
        };
        let xmit_u8 = match bond.xmit_hash_policy {
            BondXmitHashPolicy::Layer2 => 0u8,
            BondXmitHashPolicy::Layer2Plus3 => 2u8,
            BondXmitHashPolicy::Layer3Plus4 => 1u8,
        };
        let lacp_rate_u8 = match bond.lacp_rate {
            LacpRate::Slow => 0u8,
            LacpRate::Fast => 1u8,
        };
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "bond");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_u8(IFLA_BOND_MODE, mode_u8);
                d.attr_ne32(IFLA_BOND_MIIMON, bond.miimon_ms);
                d.attr_u8(IFLA_BOND_XMIT_HASH_POLICY, xmit_u8);
                d.attr_ne32(IFLA_BOND_MIN_LINKS, u32::from(bond.min_links));
                if bond.mode == BondMode::Ieee8023ad {
                    d.attr_u8(IFLA_BOND_AD_LACP_RATE, lacp_rate_u8);
                }
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn enslave_port_to_bond(
        &mut self,
        slave_ifindex: i32,
        bond_ifindex: i32,
    ) -> Result<(), NetlinkError> {
        // Перед привязкой к bond переводим slave в DOWN (требование ядра Linux)
        let mut down = NlBuf::new();
        let seq1 = self.sock.next_seq();
        let m1 = down.begin_nlmsg(
            RTM_SETLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
            seq1,
        );
        down.push_ifinfomsg(AF_UNSPEC, slave_ifindex, 0, IFF_UP);
        down.end_nlmsg(m1);
        let _ = self.sock.transact_ack(down.as_slice(), &[seq1]);

        let mut buf = NlBuf::new();
        let seq2 = self.sock.next_seq();
        let m2 = buf.begin_nlmsg(
            RTM_SETLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
            seq2,
        );
        buf.push_ifinfomsg(AF_UNSPEC, slave_ifindex, 0, 0);
        buf.attr_ne32(IFLA_MASTER, u32::try_from(bond_ifindex).unwrap_or(0));
        buf.end_nlmsg(m2);
        self.sock.transact_ack(buf.as_slice(), &[seq2])
    }

    fn create_xfrm_iface(
        &mut self,
        name: &str,
        link_ifindex: i32,
        if_id: u32,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "xfrm");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_ne32(IFLA_XFRM_LINK, u32::try_from(link_ifindex).unwrap_or(1));
                d.attr_ne32(IFLA_XFRM_IF_ID, if_id);
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn create_vrf(&mut self, name: &str, table_id: u32) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "vrf");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_ne32(IFLA_VRF_TABLE, table_id);
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn create_vlan(
        &mut self,
        name: &str,
        parent_ifindex: i32,
        vlan_id: u16,
        protocol: u16,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.attr_str(IFLA_IFNAME, name);
        buf.attr_ne32(IFLA_LINK, u32::try_from(parent_ifindex).unwrap_or(0));
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "vlan");
            li.nested(IFLA_INFO_DATA, |d| {
                d.attr_be16(IFLA_VLAN_PROTOCOL, protocol);
                d.attr_ne16(IFLA_VLAN_ID, vlan_id);
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn configure_link(
        &mut self,
        ifindex: i32,
        iface: &CompiledInterface,
        master_ifindex: Option<i32>,
    ) -> Result<(), NetlinkError> {
        let gen_mode = match iface.ipv6_addr_gen_mode {
            Ipv6AddrGenMode::Eui64 => IN6_ADDR_GEN_MODE_EUI64,
            Ipv6AddrGenMode::None => IN6_ADDR_GEN_MODE_NONE,
            Ipv6AddrGenMode::StablePrivacy => IN6_ADDR_GEN_MODE_STABLE_PRIVACY,
        };
        match self.send_setlink(ifindex, iface.mtu, master_ifindex, gen_mode) {
            Err(NetlinkError::KernelAck { code: -22, .. })
                if iface.ipv6_addr_gen_mode == Ipv6AddrGenMode::StablePrivacy =>
            {
                self.send_setlink(ifindex, iface.mtu, master_ifindex, IN6_ADDR_GEN_MODE_EUI64)
            }
            other => other,
        }
    }

    fn send_setlink(
        &mut self,
        ifindex: i32,
        mtu: u16,
        master_ifindex: Option<i32>,
        gen_mode: u8,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
        buf.push_ifinfomsg(AF_UNSPEC, ifindex, IFF_UP, IFF_UP);
        buf.attr_ne32(IFLA_MTU, u32::from(mtu));
        if let Some(m_idx) = master_ifindex {
            buf.attr_ne32(IFLA_MASTER, u32::try_from(m_idx).unwrap_or(0));
        }
        buf.nested(IFLA_AF_SPEC, |af| {
            af.nested(u16::from(AF_INET6), |in6| {
                in6.attr_u8(IFLA_INET6_ADDR_GEN_MODE, gen_mode);
            });
        });
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    fn ensure_proxy_neighbor(&mut self, ifindex: i32, ip: IpAddr) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWNEIGH,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        match ip {
            IpAddr::V4(v4) => {
                buf.push_ndmsg(AF_INET, ifindex, NUD_PERMANENT, NTF_PROXY, RTN_UNICAST);
                buf.attr(NDA_DST, &v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push_ndmsg(AF_INET6, ifindex, NUD_PERMANENT, NTF_PROXY, RTN_UNICAST);
                buf.attr(NDA_DST, &v6.octets());
            }
        }
        buf.end_nlmsg(m);
        match self.sock.transact_ack(buf.as_slice(), &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn ensure_rpdb_rule(&mut self, rule: &RpdbRuleSpec) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_rpdb_rule_msg(rule, seq);
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn ensure_address(&mut self, ifindex: u32, net: IpNet) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWADDR,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        match net {
            IpNet::V4(v4) => {
                buf.push_ifaddrmsg(AF_INET, v4.prefix_len(), 0, RT_SCOPE_UNIVERSE, ifindex);
                buf.attr(IFA_LOCAL, &v4.addr().octets());
                buf.attr(IFA_ADDRESS, &v4.addr().octets());
                buf.attr_ne32(IFA_FLAGS, IFA_F_PERMANENT);
            }
            IpNet::V6(v6) => {
                buf.push_ifaddrmsg(AF_INET6, v6.prefix_len(), 0, RT_SCOPE_UNIVERSE, ifindex);
                buf.attr(IFA_LOCAL, &v6.addr().octets());
                buf.attr(IFA_ADDRESS, &v6.addr().octets());
                buf.attr_ne32(IFA_FLAGS, IFA_F_NODAD | IFA_F_PERMANENT);
            }
        }
        buf.end_nlmsg(m);
        match self.sock.transact_ack(buf.as_slice(), &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn delete_address(&mut self, ifindex: u32, net: IpNet) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK, seq);
        match net {
            IpNet::V4(v4) => {
                buf.push_ifaddrmsg(AF_INET, v4.prefix_len(), 0, RT_SCOPE_UNIVERSE, ifindex);
                buf.attr(IFA_LOCAL, &v4.addr().octets());
                buf.attr(IFA_ADDRESS, &v4.addr().octets());
            }
            IpNet::V6(v6) => {
                buf.push_ifaddrmsg(AF_INET6, v6.prefix_len(), 0, RT_SCOPE_UNIVERSE, ifindex);
                buf.attr(IFA_LOCAL, &v6.addr().octets());
                buf.attr(IFA_ADDRESS, &v6.addr().octets());
            }
        }
        buf.end_nlmsg(m);
        match self.sock.transact_ack(buf.as_slice(), &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -99 | -2, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn ensure_route(
        &mut self,
        route: &CompiledRoute,
        oif: Option<u32>,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
            seq,
        );
        let (family, prefix_len, dst_bytes): (u8, u8, Vec<u8>) = match route.destination {
            IpNet::V4(v4) => (AF_INET, v4.prefix_len(), v4.network().octets().to_vec()),
            IpNet::V6(v6) => (AF_INET6, v6.prefix_len(), v6.network().octets().to_vec()),
        };
        let table_u8 = u8::try_from(route.table_id).unwrap_or(RT_TABLE_MAIN);
        let scope = if route.is_blackhole || route.is_unreachable {
            RT_SCOPE_NOWHERE
        } else if route.gateway.is_some() {
            RT_SCOPE_UNIVERSE
        } else {
            RT_SCOPE_LINK
        };
        let rtm_type = if route.is_blackhole {
            RTN_BLACKHOLE
        } else if route.is_unreachable {
            RTN_UNREACHABLE
        } else {
            RTN_UNICAST
        };
        buf.push_rtmsg(
            family,
            prefix_len,
            0,
            table_u8,
            RTPROT_FIREWALL,
            scope,
            rtm_type,
            0,
        );
        if route.table_id >= 256 {
            buf.attr_ne32(RTA_TABLE, route.table_id);
        }
        if prefix_len > 0 {
            buf.attr(RTA_DST, &dst_bytes);
        }
        if !route.is_blackhole && !route.is_unreachable {
            if let Some(gw) = route.gateway {
                match gw {
                    IpAddr::V4(v4) => buf.attr(RTA_GATEWAY, &v4.octets()),
                    IpAddr::V6(v6) => buf.attr(RTA_GATEWAY, &v6.octets()),
                }
            }
            if let Some(if_idx) = oif {
                buf.attr_ne32(RTA_OIF, if_idx);
            }
        }
        if route.metric > 0 {
            buf.attr_ne32(RTA_PRIORITY, route.metric);
        }
        buf.end_nlmsg(m);

        match self.sock.transact_ack(buf.as_slice(), &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Удаляет устаревшие маршруты, созданные ранее этим межсетевым экраном (`RTPROT_FIREWALL`),
    /// если они отсутствуют в новом плане (гарантирует чистый откат при rollback / обновлении политики).
    fn prune_stale_firewall_routes(
        &mut self,
        desired: &[CompiledRoute],
    ) -> Result<(), NetlinkError> {
        let mut desired_keys = std::collections::BTreeSet::new();
        for r in desired {
            let (fam, plen, dst) = match r.destination {
                IpNet::V4(v4) => (AF_INET, v4.prefix_len(), v4.network().octets().to_vec()),
                IpNet::V6(v6) => (AF_INET6, v6.prefix_len(), v6.network().octets().to_vec()),
            };
            desired_keys.insert((fam, r.table_id, plen, dst));
        }

        for family in [AF_INET, AF_INET6] {
            let mut dump_buf = NlBuf::new();
            let seq = self.sock.next_seq();
            let m = dump_buf.begin_nlmsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
            dump_buf.push_rtmsg(family, 0, 0, 0, 0, 0, 0, 0);
            dump_buf.end_nlmsg(m);
            let Ok(replies) = self.sock.dump(dump_buf.as_slice(), seq) else {
                continue;
            };
            for (_t, payload) in replies {
                if payload.len() < 12 {
                    continue;
                }
                let rtm_family = payload[0];
                let dst_len = payload[1];
                let rtm_table_u8 = payload[4];
                let rtm_proto = payload[5];
                let rtm_scope = payload[6];
                let rtm_type = payload[7];
                if rtm_proto != RTPROT_FIREWALL {
                    continue;
                }
                let mut table_id = u32::from(rtm_table_u8);
                let mut dst_bytes: Vec<u8> = if rtm_family == AF_INET {
                    vec![0u8; 4]
                } else {
                    vec![0u8; 16]
                };
                if let Ok(nlas) = iter_nlas(&payload[12..]) {
                    for a in nlas {
                        if a.attr_type == RTA_TABLE && a.payload.len() == 4 {
                            table_id = u32::from_ne_bytes([
                                a.payload[0],
                                a.payload[1],
                                a.payload[2],
                                a.payload[3],
                            ]);
                        } else if a.attr_type == RTA_DST {
                            dst_bytes = a.payload.to_vec();
                        }
                    }
                }
                // Не трогаем персональные Multi-WAN таблицы 100..=199 и blackhole 249 во время обычного reconcile()
                if (100..=199).contains(&table_id) || table_id == TABLE_MULTI_WAN_BLACKHOLE {
                    continue;
                }
                if !desired_keys.contains(&(rtm_family, table_id, dst_len, dst_bytes.clone())) {
                    let mut del = NlBuf::new();
                    let dseq = self.sock.next_seq();
                    let dm = del.begin_nlmsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, dseq);
                    let tbl_hdr = u8::try_from(table_id).unwrap_or(0);
                    del.push_rtmsg(
                        rtm_family,
                        dst_len,
                        0,
                        tbl_hdr,
                        RTPROT_FIREWALL,
                        rtm_scope,
                        rtm_type,
                        0,
                    );
                    if table_id >= 256 {
                        del.attr_ne32(RTA_TABLE, table_id);
                    }
                    if dst_len > 0 {
                        del.attr(RTA_DST, &dst_bytes);
                    }
                    del.end_nlmsg(dm);
                    let _ = self.sock.transact_ack(del.as_slice(), &[dseq]);
                }
            }
        }
        Ok(())
    }

    /// Удаляет устаревшие правила RPDB в управляемом диапазоне приоритетов `100 | 105 | 200 | 300 | 400 | 500`.
    fn prune_stale_rpdb_rules(&mut self, desired: &[RpdbRuleSpec]) -> Result<(), NetlinkError> {
        let managed_prios = [100u32, 105, 200, 300, 400, 500];
        for family in [AF_INET, AF_INET6] {
            let mut dump_buf = NlBuf::new();
            let seq = self.sock.next_seq();
            let m = dump_buf.begin_nlmsg(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq);
            dump_buf.push_fib_rule_hdr(family, 0, 0, 0);
            dump_buf.end_nlmsg(m);
            let Ok(replies) = self.sock.dump(dump_buf.as_slice(), seq) else {
                continue;
            };
            for (_t, payload) in replies {
                if payload.len() < 12 {
                    continue;
                }
                let r_family = payload[0];
                let mut table_id = u32::from(payload[4]);
                let mut prio = None;
                let mut fwmark = None;
                let mut fwmask = None;
                let mut iifname = None;
                let mut oifname = None;
                if let Ok(nlas) = iter_nlas(&payload[12..]) {
                    for a in nlas {
                        match a.attr_type {
                            FRA_PRIORITY if a.payload.len() == 4 => {
                                prio = Some(u32::from_ne_bytes([
                                    a.payload[0],
                                    a.payload[1],
                                    a.payload[2],
                                    a.payload[3],
                                ]));
                            }
                            FRA_TABLE if a.payload.len() == 4 => {
                                table_id = u32::from_ne_bytes([
                                    a.payload[0],
                                    a.payload[1],
                                    a.payload[2],
                                    a.payload[3],
                                ]);
                            }
                            FRA_FWMARK if a.payload.len() == 4 => {
                                fwmark = Some(u32::from_ne_bytes([
                                    a.payload[0],
                                    a.payload[1],
                                    a.payload[2],
                                    a.payload[3],
                                ]));
                            }
                            FRA_FWMASK if a.payload.len() == 4 => {
                                fwmask = Some(u32::from_ne_bytes([
                                    a.payload[0],
                                    a.payload[1],
                                    a.payload[2],
                                    a.payload[3],
                                ]));
                            }
                            FRA_IIFNAME => {
                                let s = String::from_utf8_lossy(
                                    a.payload.split(|&b| b == 0).next().unwrap_or(&[]),
                                )
                                .into_owned();
                                if !s.is_empty() {
                                    iifname = Some(s);
                                }
                            }
                            FRA_OIFNAME => {
                                let s = String::from_utf8_lossy(
                                    a.payload.split(|&b| b == 0).next().unwrap_or(&[]),
                                )
                                .into_owned();
                                if !s.is_empty() {
                                    oifname = Some(s);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let Some(priority) = prio else {
                    continue;
                };
                if !managed_prios.contains(&priority) {
                    continue;
                }
                let mark_pair = fwmark.map(|m| (m, fwmask.unwrap_or(u32::MAX)));
                let exists_in_desired = desired.iter().any(|d| {
                    d.family == r_family
                        && d.priority == priority
                        && d.table_id == table_id
                        && d.fwmark == mark_pair
                        && d.iifname == iifname
                        && d.oifname == oifname
                });
                if !exists_in_desired {
                    let del_spec = RpdbRuleSpec {
                        family: r_family,
                        priority,
                        table_id,
                        fwmark: mark_pair,
                        iifname,
                        oifname,
                        suppress_prefixlen: None,
                        l3mdev: false,
                    };
                    let mut del = NlBuf::new();
                    let dseq = self.sock.next_seq();
                    let dm = del.begin_nlmsg(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, dseq);
                    let tbl_u8 = u8::try_from(del_spec.table_id).unwrap_or(0);
                    del.push_fib_rule_hdr(del_spec.family, tbl_u8, FR_ACT_TO_TBL, 0);
                    if del_spec.table_id >= 256 {
                        del.attr_ne32(FRA_TABLE, del_spec.table_id);
                    }
                    del.attr_ne32(FRA_PRIORITY, del_spec.priority);
                    if let Some((mark, mask)) = del_spec.fwmark {
                        del.attr_ne32(FRA_FWMARK, mark);
                        del.attr_ne32(FRA_FWMASK, mask);
                    }
                    if let Some(ref iif) = del_spec.iifname {
                        del.attr_str(FRA_IIFNAME, iif);
                    }
                    if let Some(ref oif) = del_spec.oifname {
                        del.attr_str(FRA_OIFNAME, oif);
                    }
                    del.end_nlmsg(dm);
                    let _ = self.sock.transact_ack(del.as_slice(), &[dseq]);
                }
            }
        }
        Ok(())
    }
}

/// Сериализует `RTM_NEWRULE` для 7-уровневой RPDB (`P1`) и `Multi-Tenant VRF-Lite` (`P2`).
#[must_use]
pub fn encode_rpdb_rule_msg(rule: &RpdbRuleSpec, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    let table_u8 = if rule.l3mdev {
        0
    } else {
        u8::try_from(rule.table_id).unwrap_or(0)
    };
    buf.push_fib_rule_hdr(rule.family, table_u8, FR_ACT_TO_TBL, 0);
    if rule.l3mdev {
        buf.attr_u8(FRA_L3MDEV, 1);
    } else if rule.table_id >= 256 {
        buf.attr_ne32(FRA_TABLE, rule.table_id);
    }
    buf.attr_ne32(FRA_PRIORITY, rule.priority);
    if let Some((mark, mask)) = rule.fwmark {
        buf.attr_ne32(FRA_FWMARK, mark);
        buf.attr_ne32(FRA_FWMASK, mask);
    }
    if let Some(iif) = &rule.iifname {
        buf.attr_str(FRA_IIFNAME, iif);
    }
    if let Some(oif) = &rule.oifname {
        buf.attr_str(FRA_OIFNAME, oif);
    }
    if let Some(sp) = rule.suppress_prefixlen {
        buf.attr_ne32(FRA_SUPPRESS_PREFIXLEN, sp);
    }
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_SETLINK` с `IFLA_XDP` для прикрепления (`prog_fd >= 0`) или отсоединения (`prog_fd = -1`) XDP.
#[must_use]
pub fn encode_link_xdp_attach_msg(
    ifindex: i32,
    prog_fd: i32,
    driver_mode: bool,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
    buf.push_ifinfomsg(AF_UNSPEC, ifindex, 0, 0);
    buf.nested(IFLA_XDP, |xdp| {
        xdp.attr_ne32(IFLA_XDP_FD, u32::from_ne_bytes(prog_fd.to_ne_bytes()));
        let flags = if driver_mode {
            XDP_FLAGS_DRV_MODE
        } else {
            XDP_FLAGS_SKB_MODE
        };
        xdp.attr_ne32(IFLA_XDP_FLAGS, flags);
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}
