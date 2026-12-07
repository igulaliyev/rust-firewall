//! Идемпотентный `NETLINK_ROUTE` (`rtnetlink`) реконсилятор `P0` + `P1 Enterprise`:
//! `Interface DAG` (`Physical`, `Bond/LAG`, `802.1Q`, `802.1ad QinQ`, `WireGuard`, `XFRM`, `IFB`,
//! `vrf-mgmt` 250, `vrf-telemetry` 251), 7-уровневая RPDB (`RTM_NEWRULE`), `Selective Proxy ARP/NDP`
//! (`NTF_PROXY`), `RTPROT_FIREWALL` (186), `blackhole`/`unreachable` маршруты и `floating_vips` (`IFA_F_NODAD`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use firewall_config::{
    BondConfig, BondMode, BondXmitHashPolicy, BridgeMcastRouterMode, BridgePortSecurityConfig,
    BridgeProfileConfig, InterVrfLeakRouteConfig, InterfaceKind, LacpRate, MultiWanRoutingConfig,
    TenantVrfConfig,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use policy_ir::{
    CompiledInterface, CompiledNetwork, CompiledRoute, Ipv6AddrGenMode, normalize_pci_match,
};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_BRIDGE, AF_INET, AF_INET6, AF_UNSPEC, BRIDGE_FLAGS_MASTER, BRIDGE_FLAGS_SELF,
    BRIDGE_VLAN_INFO_PVID, BRIDGE_VLAN_INFO_RANGE_BEGIN, BRIDGE_VLAN_INFO_RANGE_END,
    BRIDGE_VLAN_INFO_UNTAGGED, ETH_P_8021AD, ETH_P_8021Q, FR_ACT_TO_TBL, FRA_FWMARK, FRA_FWMASK,
    FRA_IIFNAME, FRA_L3MDEV, FRA_OIFNAME, FRA_PRIORITY, FRA_SUPPRESS_PREFIXLEN, FRA_TABLE,
    IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO, IFA_F_NODAD, IFA_F_PERMANENT, IFA_FLAGS, IFA_LOCAL,
    IFF_UP, IFLA_ADDRESS, IFLA_AF_SPEC, IFLA_BOND_AD_LACP_RATE, IFLA_BOND_MIIMON,
    IFLA_BOND_MIN_LINKS, IFLA_BOND_MODE, IFLA_BOND_XMIT_HASH_POLICY, IFLA_BR_FDB_MAX_LEARNED,
    IFLA_BR_MCAST_HASH_MAX, IFLA_BR_MCAST_IGMP_VERSION, IFLA_BR_MCAST_MLD_VERSION,
    IFLA_BR_MCAST_SNOOPING, IFLA_BR_STP_STATE, IFLA_BR_VLAN_FILTERING, IFLA_BRIDGE_FLAGS,
    IFLA_BRIDGE_VLAN_INFO, IFLA_BRPORT_BCAST_FLOOD, IFLA_BRPORT_FAST_LEAVE, IFLA_BRPORT_GUARD,
    IFLA_BRPORT_ISOLATED, IFLA_BRPORT_LEARNING, IFLA_BRPORT_LOCKED, IFLA_BRPORT_MCAST_FLOOD,
    IFLA_BRPORT_MULTICAST_ROUTER, IFLA_BRPORT_PROTECT, IFLA_BRPORT_UNICAST_FLOOD, IFLA_IFNAME,
    IFLA_INET6_ADDR_GEN_MODE, IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_INFO_SLAVE_DATA,
    IFLA_INFO_SLAVE_KIND, IFLA_LINK, IFLA_LINKINFO, IFLA_MASTER, IFLA_MTU, IFLA_VLAN_ID,
    IFLA_VLAN_PROTOCOL, IFLA_VRF_TABLE, IFLA_XDP, IFLA_XDP_FD, IFLA_XDP_FLAGS, IFLA_XFRM_IF_ID,
    IFLA_XFRM_LINK, IN6_ADDR_GEN_MODE_EUI64, IN6_ADDR_GEN_MODE_NONE,
    IN6_ADDR_GEN_MODE_STABLE_PRIVACY, MARK_STRICT_OVERRIDE, MARK_WAN_BLACKHOLE, MARK_WAN_ID_MASK,
    NDA_DST, NDA_LLADDR, NDA_MASTER, NDA_VLAN, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NTF_EXT_LEARNED, NTF_MASTER, NTF_OFFLOADED,
    NTF_PROXY, NTF_ROUTER, NTF_SELF, NTF_STICKY, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP,
    NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE, NUD_STALE, RT_SCOPE_LINK, RT_SCOPE_NOWHERE,
    RT_SCOPE_UNIVERSE, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTA_DST, RTA_GATEWAY, RTA_OIF, RTA_PRIORITY,
    RTA_TABLE, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_DELRULE, RTM_GETADDR, RTM_GETLINK,
    RTM_GETNEIGH, RTM_GETROUTE, RTM_GETRULE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH, RTM_NEWROUTE,
    RTM_NEWRULE, RTM_SETLINK, RTN_BLACKHOLE, RTN_BROADCAST, RTN_LOCAL, RTN_UNICAST,
    RTN_UNREACHABLE, RTPROT_DHCP, RTPROT_FIREWALL, XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE,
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

/// Сведения о сетевом интерфейсе ядра Linux из дампа `RTM_GETLINK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelLinkInfo {
    pub ifindex: i32,
    pub name: String,
    pub mac: Option<[u8; 6]>,
    pub info_kind: Option<String>,
    pub master_ifindex: Option<i32>,
    pub is_up: bool,
}

/// Сведения об IPv4/IPv6-адресе интерфейса ядра из дампа `RTM_GETADDR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelIfAddr {
    pub ifindex: u32,
    pub address: IpNet,
    pub scope: u8,
    pub flags: u32,
}

/// Pure-Rust `NETLINK_ROUTE` клиент для сверки интерфейсов, VRF, VLAN/QinQ, Bond, Bridge, WireGuard, XFRM, RPDB, pneigh и маршрутов.
pub struct RtNetlinkClient {
    sock: NetlinkSocket,
}

/// Живая запись таблиц соседей ядра (`ARP` / `NDP` / `Bridge FDB`, `RTM_GETNEIGH`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborEntryDto {
    /// `"arp"` | `"ndp"` | `"fdb"`
    pub table: String,
    pub family: String,
    pub interface: String,
    pub ifindex: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_interface: Option<String>,
    pub state: String,
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Запись таблицы маршрутизации ядра (`RTM_GETROUTE` dump, Looking Glass).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelRouteEntryDto {
    pub family: String,
    pub table_id: u32,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub protocol: String,
    pub scope: String,
    pub route_type: String,
    pub metric: u32,
}

/// Запись таблицы правил маршрутизации ядра RPDB (`RTM_GETRULE` dump, Looking Glass).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelRpdbRuleDto {
    pub family: String,
    pub priority: u32,
    pub table_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppress_prefixlen: Option<u32>,
    #[serde(default)]
    pub l3mdev: bool,
}

impl RtNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Route, 0)?,
        })
    }

    /// Возвращает расширенную карту `ifname -> KernelLinkInfo` (`RTM_GETLINK` dump).
    pub fn list_links(&mut self) -> Result<BTreeMap<String, KernelLinkInfo>, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
        buf.push_ifinfomsg(AF_UNSPEC, 0, 0, 0);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let mut map = BTreeMap::new();
        for (_t, payload) in replies {
            if let Some(info) = parse_rtm_link_payload(&payload) {
                map.insert(info.name.clone(), info);
            }
        }
        Ok(map)
    }

    /// Возвращает список IPv4/IPv6-адресов всех интерфейсов в активном network namespace (`RTM_GETADDR` dump).
    pub fn list_addresses(&mut self) -> Result<Vec<KernelIfAddr>, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
        buf.push_ifaddrmsg(AF_UNSPEC, 0, 0, 0, 0);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let mut out = Vec::new();
        for (_t, payload) in replies {
            if let Some(addr) = parse_rtm_addr_payload(&payload) {
                out.push(addr);
            }
        }
        Ok(out)
    }

    /// Возвращает карту `ifname -> ifindex` текущих интерфейсов в активном network namespace.
    pub fn list_ifindexes(&mut self) -> Result<BTreeMap<String, i32>, NetlinkError> {
        Ok(self
            .list_links()?
            .into_iter()
            .map(|(name, info)| (name, info.ifindex))
            .collect())
    }

    /// Возвращает живые таблицы соседей ядра (`ARP` IPv4, `NDP` IPv6, `Bridge FDB` MAC) через `RTM_GETNEIGH`.
    pub fn list_neighbors(&mut self) -> Result<Vec<NeighborEntryDto>, NetlinkError> {
        let links = self.list_links().unwrap_or_default();
        let ifnames_by_idx: BTreeMap<i32, String> = links
            .into_iter()
            .map(|(name, info)| (info.ifindex, name))
            .collect();
        let mut out = Vec::new();
        for family in [AF_INET, AF_INET6, AF_BRIDGE] {
            let mut buf = NlBuf::new();
            let seq = self.sock.next_seq();
            let m = buf.begin_nlmsg(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);
            buf.push_ndmsg(family, 0, 0, 0, 0);
            buf.end_nlmsg(m);
            let Ok(replies) = self.sock.dump(buf.as_slice(), seq) else {
                continue;
            };
            for (_t, payload) in replies {
                if let Some(entry) = parse_rtm_neigh_payload(&payload, &ifnames_by_idx) {
                    out.push(entry);
                }
            }
        }
        Ok(out)
    }

    /// Возвращает таблицу маршрутов ядра Linux (`RTM_GETROUTE` dump, опционально с фильтром `table_filter`).
    pub fn dump_routes(
        &mut self,
        table_filter: Option<u32>,
    ) -> Result<Vec<KernelRouteEntryDto>, NetlinkError> {
        let links = self.list_links().unwrap_or_default();
        let ifnames_by_idx: BTreeMap<i32, String> = links
            .into_iter()
            .map(|(name, info)| (info.ifindex, name))
            .collect();
        let mut out = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let mut buf = NlBuf::new();
            let seq = self.sock.next_seq();
            let m = buf.begin_nlmsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
            buf.push_rtmsg(family, 0, 0, 0, 0, 0, 0, 0);
            buf.end_nlmsg(m);
            let Ok(replies) = self.sock.dump(buf.as_slice(), seq) else {
                continue;
            };
            for (_t, payload) in replies {
                if let Some(entry) = parse_rtm_route_payload(&payload, &ifnames_by_idx) {
                    if table_filter.is_some_and(|t| entry.table_id != t) {
                        continue;
                    }
                    out.push(entry);
                }
            }
        }
        out.sort_by(|a, b| {
            a.table_id
                .cmp(&b.table_id)
                .then_with(|| a.family.cmp(&b.family))
                .then_with(|| a.destination.cmp(&b.destination))
                .then_with(|| a.metric.cmp(&b.metric))
        });
        Ok(out)
    }

    /// Возвращает таблицу правил маршрутизации RPDB (`RTM_GETRULE` dump для IPv4 и IPv6).
    pub fn dump_rpdb_rules(&mut self) -> Result<Vec<KernelRpdbRuleDto>, NetlinkError> {
        let mut out = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let mut buf = NlBuf::new();
            let seq = self.sock.next_seq();
            let m = buf.begin_nlmsg(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq);
            buf.push_fib_rule_hdr(family, 0, 0, 0);
            buf.end_nlmsg(m);
            let Ok(replies) = self.sock.dump(buf.as_slice(), seq) else {
                continue;
            };
            for (_t, payload) in replies {
                if let Some(rule) = parse_rtm_rule_payload(&payload) {
                    out.push(rule);
                }
            }
        }
        out.sort_by(|a, b| {
            a.family
                .cmp(&b.family)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.table_id.cmp(&b.table_id))
        });
        Ok(out)
    }

    /// Переводит интерфейс в состояние DOWN и переименовывает его через `RTM_SETLINK IFLA_IFNAME`.
    pub fn rename_link(&mut self, ifindex: i32, new_name: &str) -> Result<(), NetlinkError> {
        let mut down = NlBuf::new();
        let seq_down = self.sock.next_seq();
        let m_down = down.begin_nlmsg(
            RTM_SETLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
            seq_down,
        );
        down.push_ifinfomsg(AF_UNSPEC, ifindex, 0, IFF_UP);
        down.end_nlmsg(m_down);
        self.sock.transact_ack(down.as_slice(), &[seq_down])?;

        let seq_ren = self.sock.next_seq();
        let msg = encode_link_rename_msg(ifindex, new_name, seq_ren);
        self.sock.transact_ack(&msg, &[seq_ren])
    }

    /// Удаляет виртуальный сетевой интерфейс по `ifindex` через `RTM_DELLINK` (идемпотентно).
    pub fn delete_link(&mut self, ifindex: i32) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_dellink_msg(ifindex, seq);
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -2 | -19, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Применяет весь `Interface DAG`, `floating_vips` (в режиме Active/Standalone), `proxy_neighbors` (`NTF_PROXY`),
    /// `untagged_trunk` и маршруты.
    pub fn reconcile(&mut self, net: &CompiledNetwork) -> Result<(), NetlinkError> {
        self.reconcile_with_ha(net, false)
    }

    /// Применяет `Interface DAG` и маршруты с учётом состояния HA (`ha_standby`):
    /// на узле `Standby` плавающие адреса `floating_vips` НИКОГДА не поднимаются (и принудительно удаляются),
    /// предотвращая L2/ARP split-brain.
    pub fn reconcile_with_ha(
        &mut self,
        net: &CompiledNetwork,
        ha_standby: bool,
    ) -> Result<(), NetlinkError> {
        self.reconcile_with_ha_ext(net, ha_standby, None)
    }

    /// Расширенная сверка `Interface DAG`:
    /// - удаляет (`RTM_DELLINK`) виртуальные интерфейсы, присутствовавшие в `prev_net`, но удалённые из `net`;
    /// - проверяет наличие физических NIC и применяет `pci_or_mac_match` (включая переименование `IFLA_IFNAME`);
    /// - очищает устаревшие постоянные глобальные IP-адреса (`RTM_DELADDR`) на управляемых интерфейсах.
    pub fn reconcile_with_ha_ext(
        &mut self,
        net: &CompiledNetwork,
        ha_standby: bool,
        prev_net: Option<&CompiledNetwork>,
    ) -> Result<(), NetlinkError> {
        let mut links = self.list_links()?;

        // 0. Безопасное удаление виртуальных интерфейсов, снятых с конфигурации (в обратном топологическом порядке)
        if let Some(prev) = prev_net {
            for old_iface in prev.ordered_interfaces.iter().rev() {
                if !is_managed_virtual_kind(old_iface.kind)
                    || net.by_name.contains_key(&old_iface.name)
                {
                    continue;
                }
                if let Some(link) = links.get(&old_iface.name) {
                    let idx = link.ifindex;
                    self.delete_link(idx)?;
                    links = self.list_links()?;
                }
            }
        }

        // 0b. Разрешение аппаратных привязок `pci_or_mac_match` и строгая проверка физических NIC
        let sysfs_net = Path::new("/sys/class/net");
        for iface in &net.ordered_interfaces {
            if iface.kind != InterfaceKind::Physical {
                continue;
            }
            if let Some(hw_match) = iface.pci_or_mac_match.as_deref() {
                let matched = links
                    .values()
                    .find(|link| link_matches_hardware(link, hw_match, sysfs_net))
                    .cloned();
                let Some(actual) = matched else {
                    return Err(NetlinkError::CompileError(format!(
                        "физический интерфейс '{}' с аппаратной привязкой '{}' не найден в системе",
                        iface.name, hw_match
                    )));
                };
                if actual.name != iface.name {
                    if links.contains_key(&iface.name) {
                        return Err(NetlinkError::CompileError(format!(
                            "конфликт переименования '{}' -> '{}': целевое имя уже занято другим интерфейсом",
                            actual.name, iface.name
                        )));
                    }
                    if net.by_name.contains_key(&actual.name) {
                        return Err(NetlinkError::CompileError(format!(
                            "конфликт привязки '{}': интерфейс '{}' также заявлен отдельно в конфигурации",
                            hw_match, actual.name
                        )));
                    }
                    self.rename_link(actual.ifindex, &iface.name)?;
                    links = self.list_links()?;
                }
            } else if !links.contains_key(&iface.name) {
                return Err(NetlinkError::CompileError(format!(
                    "физический интерфейс '{}' отсутствует в системе (/sys/class/net)",
                    iface.name
                )));
            }
        }

        let mut ifindexes: BTreeMap<String, i32> = links
            .into_iter()
            .map(|(name, info)| (name, info.ifindex))
            .collect();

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
                let u_idx = u32::try_from(ifindex).unwrap_or(0);
                for addr in &iface.node_addresses {
                    self.ensure_address(u_idx, *addr)?;
                }
                for vip in &iface.floating_vips {
                    if ha_standby {
                        let _ = self.delete_address(u_idx, vip.address);
                    } else {
                        self.ensure_address(u_idx, vip.address)?;
                    }
                }
                if iface.kind == InterfaceKind::Bridge {
                    // Программируем VLAN-таблицу моста `SELF` (PVID 1 + тегированные 2..=4094),
                    // чтобы SVI `br0.<vid>` и тегированные кадры не отбрасывались при `vlan_filtering=1`.
                    self.program_bridge_vlans(ifindex, BRIDGE_FLAGS_SELF, Some(1), &[(2, 4094)])?;
                } else if let Some(br_name) = iface.master_bridge.as_deref() {
                    // Не открываем слепо все 2..=4094 на slave-порту: программируем только VLAN IDs
                    // дочерних BridgeSvi этого моста (а детальный allowlist/PVID задаётся в `reconcile_bridge_profiles`).
                    let svi_ranges: Vec<(u16, u16)> = net
                        .ordered_interfaces
                        .iter()
                        .filter(|s| {
                            s.kind == InterfaceKind::BridgeSvi
                                && s.parent.as_deref() == Some(br_name)
                        })
                        .filter_map(|s| s.vlan_id.filter(|&v| (2..=4094).contains(&v)))
                        .map(|v| (v, v))
                        .collect();
                    if !svi_ranges.is_empty() {
                        self.program_bridge_vlans(
                            ifindex,
                            BRIDGE_FLAGS_MASTER,
                            Some(1),
                            &svi_ranges,
                        )?;
                    }
                }
                // Selective Proxy ARP/NDP (`NTF_PROXY`, при `proxy_arp = 0`)
                for pn in &iface.proxy_neighbors {
                    self.ensure_proxy_neighbor(ifindex, pn.ip)?;
                }
            } else if matches!(
                iface.kind,
                InterfaceKind::Physical
                    | InterfaceKind::Vlan8021q
                    | InterfaceKind::Vlan8021ad
                    | InterfaceKind::VrfMgmt
                    | InterfaceKind::VrfTelemetry
                    | InterfaceKind::VrfTenant
                    | InterfaceKind::Bridge
                    | InterfaceKind::BridgeSvi
                    | InterfaceKind::Bond
            ) {
                return Err(NetlinkError::CompileError(format!(
                    "не удалось найти интерфейс '{}' в системе",
                    iface.name
                )));
            }
        }

        // 1b. Очистка устаревших глобальных IP-адресов на управляемых интерфейсах
        // Динамические адреса (`!IFA_F_PERMANENT`) сохраняются только если для данного семейства включён DHCPv4/PPPoE или SLAAC.
        if let Ok(existing_addrs) = self.list_addresses() {
            for iface in &net.ordered_interfaces {
                if iface.kind == InterfaceKind::Loopback || iface.name == "lo" {
                    continue;
                }
                let Some(&ifindex) = ifindexes.get(&iface.name) else {
                    continue;
                };
                let Ok(u_idx) = u32::try_from(ifindex) else {
                    continue;
                };
                let mut desired_addrs: BTreeSet<IpNet> =
                    iface.node_addresses.iter().copied().collect();
                if !ha_standby {
                    for vip in &iface.floating_vips {
                        desired_addrs.insert(vip.address);
                    }
                }
                for ka in &existing_addrs {
                    let allow_dynamic = match ka.address {
                        IpNet::V4(_) => iface.dhcp4_client || iface.kind == InterfaceKind::Pppoe,
                        IpNet::V6(_) => iface.wan_slaac,
                    };
                    if ka.ifindex != u_idx
                        || ka.scope != RT_SCOPE_UNIVERSE
                        || ka.address.addr().is_loopback()
                        || ((ka.flags & IFA_F_PERMANENT) == 0 && allow_dynamic)
                    {
                        continue;
                    }
                    if !desired_addrs.contains(&ka.address) {
                        let _ = self.delete_address(u_idx, ka.address);
                    }
                }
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

        // 2b. Снимаем устаревшие `RTPROT_DHCP` маршруты с интерфейсов, где DHCPv4 выключен (или в HA Standby)
        for iface in &net.ordered_interfaces {
            if iface.kind == InterfaceKind::Loopback || iface.name == "lo" {
                continue;
            }
            if (!iface.dhcp4_client || ha_standby)
                && let Some(&ifindex) = ifindexes.get(&iface.name)
                && let Ok(u_idx) = u32::try_from(ifindex)
            {
                let _ = self.flush_dhcp_ipv4_routes_for_oif(u_idx);
            }
        }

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
            self.program_bridge_vlans(br_idx, BRIDGE_FLAGS_SELF, Some(1), &[(2, 4094)])?;
            for port in &bp.ports {
                if let Some(&port_idx) = ifindexes.get(&port.name) {
                    self.configure_bridge_slave_port(port_idx, br_idx, port, ha_standby)?;
                    self.program_bridge_port_vlans(port_idx, port)?;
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

    fn program_bridge_port_vlans(
        &mut self,
        port_ifindex: i32,
        port: &BridgePortSecurityConfig,
    ) -> Result<(), NetlinkError> {
        let (delete_ranges, pvid, tagged_ranges) = compute_bridge_port_vlan_plan(port);
        if !delete_ranges.is_empty() {
            self.delete_bridge_vlans(port_ifindex, BRIDGE_FLAGS_MASTER, &delete_ranges)?;
        }
        self.program_bridge_vlans(port_ifindex, BRIDGE_FLAGS_MASTER, pvid, &tagged_ranges)
    }

    /// Удаляет запрещённые/устаревшие VLAN с порта моста (`RTM_DELLINK`, `AF_BRIDGE`),
    /// гарантируя строгую L2-изоляцию `allowed_vlans` и снятие дефолтного `VLAN 1 UNTAGGED` при `pvid != 1`.
    fn delete_bridge_vlans(
        &mut self,
        ifindex: i32,
        bridge_flags: u16,
        ranges: &[(u16, u16)],
    ) -> Result<(), NetlinkError> {
        if ranges.is_empty() {
            return Ok(());
        }
        let seq = self.sock.next_seq();
        let bytes = encode_bridge_vlan_dellink_msg(ifindex, bridge_flags, ranges, seq);
        match self.sock.transact_ack(&bytes, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -2, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Программирует таблицу VLAN моста (`RTM_SETLINK`, `AF_BRIDGE`, `IFLA_AF_SPEC -> IFLA_BRIDGE_VLAN_INFO`),
    /// предотвращая отбрасывание всех тегированных кадров `VLAN != 1` при `IFLA_BR_VLAN_FILTERING = 1`.
    fn program_bridge_vlans(
        &mut self,
        ifindex: i32,
        bridge_flags: u16,
        pvid_untagged: Option<u16>,
        tagged_ranges: &[(u16, u16)],
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let bytes = encode_bridge_vlan_setlink_msg(
            ifindex,
            bridge_flags,
            pvid_untagged,
            tagged_ranges,
            seq,
        );
        match self.sock.transact_ack(&bytes, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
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

    /// Создаёт виртуальный интерфейс `ifb` (для WAN download QoS `sch_cake`) и переводит его в состояние `IFF_UP`
    /// (иначе `act_mirred` redirect в `DOWN` IFB будет молча отбрасывать весь входящий трафик!).
    pub fn ensure_ifb(&mut self, name: &str) -> Result<i32, NetlinkError> {
        let mut ifindexes = self.list_ifindexes()?;
        if !ifindexes.contains_key(name) {
            self.create_simple_link(name, "ifb")?;
            ifindexes = self.list_ifindexes()?;
        }
        let idx = ifindexes.get(name).copied().ok_or_else(|| {
            NetlinkError::CompileError(format!("не удалось создать IFB-интерфейс '{name}'"))
        })?;
        // Принудительно поднимаем IFB административно (IFF_UP), без перезаписи MTU/IPv6
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
        buf.push_ifinfomsg(AF_UNSPEC, idx, IFF_UP, IFF_UP);
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])?;
        Ok(idx)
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

    /// Устанавливает или обновляет динамический IPv4-адрес аренды DHCP (`IFA_CACHEINFO`, без `IFA_F_PERMANENT`).
    pub fn ensure_dynamic_ipv4_address(
        &mut self,
        ifindex: u32,
        net: Ipv4Net,
        valid_lft_sec: u32,
        preferred_lft_sec: u32,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_dynamic_ipv4_addr_msg(ifindex, net, valid_lft_sec, preferred_lft_sec, seq);
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Удаляет IPv4-адрес с интерфейса (`RTM_DELADDR`).
    pub fn delete_ipv4_address(&mut self, ifindex: u32, net: Ipv4Net) -> Result<(), NetlinkError> {
        self.delete_address(ifindex, IpNet::V4(net))
    }

    /// Устанавливает IPv4-маршрут, полученный от DHCP-сервера (`RTPROT_DHCP = 16`).
    pub fn ensure_dhcp_ipv4_route(
        &mut self,
        destination: Ipv4Net,
        gateway: Option<Ipv4Addr>,
        oif: u32,
        table_id: u32,
        metric: u32,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = encode_dhcp_ipv4_route_msg(destination, gateway, oif, table_id, metric, seq);
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Удаляет все IPv4-маршруты протокола `RTPROT_DHCP` (`16`) для указанного `oif`.
    pub fn flush_dhcp_ipv4_routes_for_oif(&mut self, oif: u32) -> Result<(), NetlinkError> {
        let mut dump_buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = dump_buf.begin_nlmsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
        dump_buf.push_rtmsg(AF_INET, 0, 0, 0, 0, 0, 0, 0);
        dump_buf.end_nlmsg(m);
        let replies = self.sock.dump(dump_buf.as_slice(), seq)?;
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
            if rtm_family != AF_INET || rtm_proto != RTPROT_DHCP {
                continue;
            }
            let mut table_id = u32::from(rtm_table_u8);
            let mut dst_bytes: Option<[u8; 4]> = None;
            let mut gw_bytes: Option<[u8; 4]> = None;
            let mut route_oif: Option<u32> = None;
            let mut metric: u32 = 0;
            if let Ok(nlas) = iter_nlas(&payload[12..]) {
                for a in nlas {
                    match a.attr_type {
                        RTA_TABLE if a.payload.len() == 4 => {
                            table_id = u32::from_ne_bytes([
                                a.payload[0],
                                a.payload[1],
                                a.payload[2],
                                a.payload[3],
                            ]);
                        }
                        RTA_DST if a.payload.len() == 4 => {
                            dst_bytes =
                                Some([a.payload[0], a.payload[1], a.payload[2], a.payload[3]]);
                        }
                        RTA_GATEWAY if a.payload.len() == 4 => {
                            gw_bytes =
                                Some([a.payload[0], a.payload[1], a.payload[2], a.payload[3]]);
                        }
                        RTA_OIF if a.payload.len() == 4 => {
                            route_oif = Some(u32::from_ne_bytes([
                                a.payload[0],
                                a.payload[1],
                                a.payload[2],
                                a.payload[3],
                            ]));
                        }
                        RTA_PRIORITY if a.payload.len() == 4 => {
                            metric = u32::from_ne_bytes([
                                a.payload[0],
                                a.payload[1],
                                a.payload[2],
                                a.payload[3],
                            ]);
                        }
                        _ => {}
                    }
                }
            }
            if route_oif != Some(oif) {
                continue;
            }
            let mut del = NlBuf::new();
            let dseq = self.sock.next_seq();
            let dm = del.begin_nlmsg(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, dseq);
            let tbl_hdr = u8::try_from(table_id).unwrap_or(0);
            del.push_rtmsg(
                AF_INET,
                dst_len,
                0,
                tbl_hdr,
                RTPROT_DHCP,
                rtm_scope,
                rtm_type,
                0,
            );
            if table_id >= 256 {
                del.attr_ne32(RTA_TABLE, table_id);
            }
            if dst_len > 0
                && let Some(dst) = dst_bytes
            {
                del.attr(RTA_DST, &dst);
            }
            if let Some(gw) = gw_bytes {
                del.attr(RTA_GATEWAY, &gw);
            }
            del.attr_ne32(RTA_OIF, oif);
            if metric > 0 {
                del.attr_ne32(RTA_PRIORITY, metric);
            }
            del.end_nlmsg(dm);
            match self.sock.transact_ack(del.as_slice(), &[dseq]) {
                Ok(()) | Err(NetlinkError::KernelAck { code: -3 | -2, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Собирает актуальные динамические глобальные адреса ядра для `dhcp4_client` / `wan_slaac` / `pppoe` интерфейсов.
    pub fn collect_dynamic_iface_ips(
        &mut self,
        net: &CompiledNetwork,
    ) -> Result<BTreeMap<String, Vec<IpAddr>>, NetlinkError> {
        let mut result: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        let has_dynamic_ifaces = net
            .ordered_interfaces
            .iter()
            .any(|i| i.dhcp4_client || i.wan_slaac || i.kind == InterfaceKind::Pppoe);
        if !has_dynamic_ifaces {
            return Ok(result);
        }
        let links = self.list_links()?;
        let ifindex_by_name: BTreeMap<String, u32> = links
            .into_iter()
            .filter_map(|(name, info)| u32::try_from(info.ifindex).ok().map(|idx| (name, idx)))
            .collect();
        let addrs = self.list_addresses()?;
        for iface in &net.ordered_interfaces {
            let allow_v4 = iface.dhcp4_client || iface.kind == InterfaceKind::Pppoe;
            let allow_v6 = iface.wan_slaac;
            if !allow_v4 && !allow_v6 {
                continue;
            }
            let Some(&u_idx) = ifindex_by_name.get(&iface.name) else {
                continue;
            };
            let mut configured_static: BTreeSet<IpAddr> =
                iface.node_addresses.iter().map(IpNet::addr).collect();
            for vip in &iface.floating_vips {
                configured_static.insert(vip.address.addr());
            }
            let mut dyn_list: Vec<IpAddr> = Vec::new();
            for ka in &addrs {
                if ka.ifindex != u_idx
                    || ka.scope != RT_SCOPE_UNIVERSE
                    || ka.address.addr().is_loopback()
                    || configured_static.contains(&ka.address.addr())
                {
                    continue;
                }
                let take = match ka.address {
                    IpNet::V4(_) => allow_v4,
                    IpNet::V6(_) => allow_v6 && (ka.flags & IFA_F_PERMANENT) == 0,
                };
                if take && !dyn_list.contains(&ka.address.addr()) {
                    dyn_list.push(ka.address.addr());
                }
            }
            if !dyn_list.is_empty() {
                result.insert(iface.name.clone(), dyn_list);
            }
        }
        Ok(result)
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

/// План программирования VLAN для slave-порта моста: `(delete_ranges, pvid_untagged, tagged_ranges)`.
pub type BridgePortVlanPlan = (Vec<(u16, u16)>, Option<u16>, Vec<(u16, u16)>);

/// Вычисляет план программирования VLAN для slave-порта моста:
/// `(delete_ranges, pvid_untagged, tagged_ranges)`.
///
/// Гарантирует удаление всех неразрешённых VLAN из `1..=4094`, а также явный сброс
/// дефолтного `VLAN 1` (`PVID | UNTAGGED`), если `pvid != Some(1)`.
#[must_use]
pub fn compute_bridge_port_vlan_plan(port: &BridgePortSecurityConfig) -> BridgePortVlanPlan {
    let pvid = port.pvid.filter(|&v| (1..=4094).contains(&v)).or(Some(1));
    if port.allowed_vlans.is_empty() {
        let mut delete_ranges = Vec::new();
        let mut tagged = Vec::new();
        if let Some(p) = pvid
            && p != 1
        {
            // Снимаем дефолтные флаги PVID|UNTAGGED с VLAN 1, затем возвращаем VLAN 1 как тегированный.
            delete_ranges.push((1, 1));
            if p > 1 {
                tagged.push((1, p - 1));
            }
            if p < 4094 {
                tagged.push((p + 1, 4094));
            }
        } else {
            tagged.push((2, 4094));
        }
        return (delete_ranges, pvid, tagged);
    }

    let mut allowed = std::collections::BTreeSet::new();
    if let Some(p) = pvid {
        allowed.insert(p);
    }
    for &vid in &port.allowed_vlans {
        if (1..=4094).contains(&vid) {
            allowed.insert(vid);
        }
    }

    let mut delete_ranges = Vec::new();
    // При `pvid != Some(1)` всегда сначала удаляем VLAN 1 (чтобы снять kernel default UNTAGGED/PVID),
    // даже если VLAN 1 присутствует в `allowed_vlans` как тегированный.
    let force_del_v1 = pvid != Some(1);
    let mut range_start: Option<u16> = None;
    for vid in 1u16..=4094u16 {
        let should_del = !allowed.contains(&vid) || (vid == 1 && force_del_v1);
        match (should_del, range_start) {
            (true, None) => range_start = Some(vid),
            (false, Some(s)) => {
                delete_ranges.push((s, vid - 1));
                range_start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = range_start {
        delete_ranges.push((s, 4094));
    }

    let tagged: Vec<(u16, u16)> = allowed
        .into_iter()
        .filter(|&v| Some(v) != pvid)
        .map(|v| (v, v))
        .collect();
    (delete_ranges, pvid, tagged)
}

/// Сериализует `RTM_DELLINK` (`AF_BRIDGE`) с `IFLA_AF_SPEC -> { IFLA_BRIDGE_FLAGS, IFLA_BRIDGE_VLAN_INFO... }`
/// для удаления неразрешённых/устаревших VLAN с порта моста.
#[must_use]
pub fn encode_bridge_vlan_dellink_msg(
    ifindex: i32,
    bridge_flags: u16,
    ranges: &[(u16, u16)],
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    buf.push_ifinfomsg(AF_BRIDGE, ifindex, 0, 0);
    buf.nested(IFLA_AF_SPEC, |af| {
        af.attr_ne16(IFLA_BRIDGE_FLAGS, bridge_flags);
        for &(start, end) in ranges {
            if !(1..=4094).contains(&start) || !(1..=4094).contains(&end) || start > end {
                continue;
            }
            if start == end {
                let mut vinfo = [0u8; 4];
                vinfo[0..2].copy_from_slice(&0u16.to_ne_bytes());
                vinfo[2..4].copy_from_slice(&start.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &vinfo);
            } else {
                let mut begin_vinfo = [0u8; 4];
                begin_vinfo[0..2].copy_from_slice(&BRIDGE_VLAN_INFO_RANGE_BEGIN.to_ne_bytes());
                begin_vinfo[2..4].copy_from_slice(&start.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &begin_vinfo);

                let mut end_vinfo = [0u8; 4];
                end_vinfo[0..2].copy_from_slice(&BRIDGE_VLAN_INFO_RANGE_END.to_ne_bytes());
                end_vinfo[2..4].copy_from_slice(&end.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &end_vinfo);
            }
        }
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_SETLINK` (`AF_BRIDGE`) с `IFLA_AF_SPEC -> { IFLA_BRIDGE_FLAGS, IFLA_BRIDGE_VLAN_INFO... }`
/// для программирования таблицы VLAN на мосту (`BRIDGE_FLAGS_SELF`) и slave-портах (`BRIDGE_FLAGS_MASTER`).
#[must_use]
pub fn encode_bridge_vlan_setlink_msg(
    ifindex: i32,
    bridge_flags: u16,
    pvid_untagged: Option<u16>,
    tagged_ranges: &[(u16, u16)],
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    buf.push_ifinfomsg(AF_BRIDGE, ifindex, 0, 0);
    buf.nested(IFLA_AF_SPEC, |af| {
        af.attr_ne16(IFLA_BRIDGE_FLAGS, bridge_flags);
        if let Some(pvid) = pvid_untagged
            && (1..=4094).contains(&pvid)
        {
            let mut vinfo = [0u8; 4];
            let flags = BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED;
            vinfo[0..2].copy_from_slice(&flags.to_ne_bytes());
            vinfo[2..4].copy_from_slice(&pvid.to_ne_bytes());
            af.attr(IFLA_BRIDGE_VLAN_INFO, &vinfo);
        }
        for &(start, end) in tagged_ranges {
            if !(1..=4094).contains(&start) || !(1..=4094).contains(&end) || start > end {
                continue;
            }
            if start == end {
                let mut vinfo = [0u8; 4];
                vinfo[0..2].copy_from_slice(&0u16.to_ne_bytes());
                vinfo[2..4].copy_from_slice(&start.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &vinfo);
            } else {
                let mut begin_vinfo = [0u8; 4];
                begin_vinfo[0..2].copy_from_slice(&BRIDGE_VLAN_INFO_RANGE_BEGIN.to_ne_bytes());
                begin_vinfo[2..4].copy_from_slice(&start.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &begin_vinfo);

                let mut end_vinfo = [0u8; 4];
                end_vinfo[0..2].copy_from_slice(&BRIDGE_VLAN_INFO_RANGE_END.to_ne_bytes());
                end_vinfo[2..4].copy_from_slice(&end.to_ne_bytes());
                af.attr(IFLA_BRIDGE_VLAN_INFO, &end_vinfo);
            }
        }
    });
    buf.end_nlmsg(m);
    buf.into_vec()
}

const fn is_managed_virtual_kind(kind: InterfaceKind) -> bool {
    matches!(
        kind,
        InterfaceKind::Vlan8021q
            | InterfaceKind::Vlan8021ad
            | InterfaceKind::Bridge
            | InterfaceKind::BridgeSvi
            | InterfaceKind::Bond
            | InterfaceKind::VrfMgmt
            | InterfaceKind::VrfTelemetry
            | InterfaceKind::VrfTenant
            | InterfaceKind::Wireguard
            | InterfaceKind::Xfrm
    )
}

/// Форматирует 6-байтный MAC-адрес в канонический вид `aa:bb:cc:dd:ee:ff`.
#[must_use]
pub fn format_mac_bytes(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Читает `PCI_SLOT_NAME=...` из `/sys/class/net/<ifname>/device/uevent` и нормализует BDF.
#[must_use]
pub fn read_sysfs_pci_slot(sysfs_net_root: &Path, ifname: &str) -> Option<String> {
    let uevent = std::fs::read_to_string(sysfs_net_root.join(ifname).join("device/uevent")).ok()?;
    for line in uevent.lines() {
        if let Some(val) = line.strip_prefix("PCI_SLOT_NAME=") {
            return normalize_pci_match(val);
        }
    }
    None
}

fn link_matches_hardware(link: &KernelLinkInfo, normalized_match: &str, sysfs_net: &Path) -> bool {
    if let Some(mac) = link.mac
        && format_mac_bytes(mac) == normalized_match
    {
        return true;
    }
    if let Some(pci) = read_sysfs_pci_slot(sysfs_net, &link.name)
        && pci == normalized_match
    {
        return true;
    }
    false
}

/// Декодирует полезную нагрузку `RTM_NEWLINK` (`ifinfomsg` + NLAs) в `KernelLinkInfo`.
#[must_use]
pub fn parse_rtm_link_payload(payload: &[u8]) -> Option<KernelLinkInfo> {
    if payload.len() < 16 {
        return None;
    }
    let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ifi_flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let is_up = (ifi_flags & IFF_UP) != 0;
    let mut name = String::new();
    let mut mac = None;
    let mut info_kind = None;
    let mut master_ifindex = None;

    if let Ok(nlas) = iter_nlas(&payload[16..]) {
        for a in nlas {
            match a.attr_type {
                IFLA_IFNAME => {
                    name =
                        String::from_utf8_lossy(a.payload.split(|&b| b == 0).next().unwrap_or(&[]))
                            .into_owned();
                }
                IFLA_ADDRESS if a.payload.len() == 6 => {
                    mac = Some([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                        a.payload[4],
                        a.payload[5],
                    ]);
                }
                IFLA_MASTER if a.payload.len() == 4 => {
                    master_ifindex = Some(i32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]));
                }
                IFLA_LINKINFO => {
                    if let Ok(sub_nlas) = iter_nlas(a.payload) {
                        for sub in sub_nlas {
                            if sub.attr_type == IFLA_INFO_KIND {
                                let k = String::from_utf8_lossy(
                                    sub.payload.split(|&b| b == 0).next().unwrap_or(&[]),
                                )
                                .into_owned();
                                if !k.is_empty() {
                                    info_kind = Some(k);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if name.is_empty() {
        return None;
    }
    Some(KernelLinkInfo {
        ifindex,
        name,
        mac,
        info_kind,
        master_ifindex,
        is_up,
    })
}

/// Декодирует полезную нагрузку `RTM_NEWADDR` (`ifaddrmsg` + NLAs) в `KernelIfAddr`.
#[must_use]
pub fn parse_rtm_addr_payload(payload: &[u8]) -> Option<KernelIfAddr> {
    if payload.len() < 8 {
        return None;
    }
    let family = payload[0];
    let prefixlen = payload[1];
    let mut flags = u32::from(payload[2]);
    let scope = payload[3];
    let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);

    let mut addr_attr: Option<&[u8]> = None;
    let mut local_attr: Option<&[u8]> = None;

    if let Ok(nlas) = iter_nlas(&payload[8..]) {
        for a in nlas {
            match a.attr_type {
                IFA_ADDRESS => addr_attr = Some(a.payload),
                IFA_LOCAL => local_attr = Some(a.payload),
                IFA_FLAGS if a.payload.len() == 4 => {
                    flags = u32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]);
                }
                _ => {}
            }
        }
    }

    let address = match family {
        AF_INET => {
            let raw = local_attr.or(addr_attr)?;
            if raw.len() != 4 {
                return None;
            }
            let ip = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            IpNet::V4(Ipv4Net::new(ip, prefixlen).ok()?)
        }
        AF_INET6 => {
            let raw = addr_attr.or(local_attr)?;
            if raw.len() != 16 {
                return None;
            }
            let octets: [u8; 16] = raw.try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            IpNet::V6(Ipv6Net::new(ip, prefixlen).ok()?)
        }
        _ => return None,
    };

    Some(KernelIfAddr {
        ifindex,
        address,
        scope,
        flags,
    })
}

fn format_nud_state(state: u16) -> String {
    if state == 0 {
        return "NONE".to_owned();
    }
    let mut parts = Vec::new();
    if (state & NUD_PERMANENT) != 0 {
        parts.push("PERMANENT");
    }
    if (state & NUD_REACHABLE) != 0 {
        parts.push("REACHABLE");
    }
    if (state & NUD_STALE) != 0 {
        parts.push("STALE");
    }
    if (state & NUD_DELAY) != 0 {
        parts.push("DELAY");
    }
    if (state & NUD_PROBE) != 0 {
        parts.push("PROBE");
    }
    if (state & NUD_INCOMPLETE) != 0 {
        parts.push("INCOMPLETE");
    }
    if (state & NUD_FAILED) != 0 {
        parts.push("FAILED");
    }
    if (state & NUD_NOARP) != 0 {
        parts.push("NOARP");
    }
    if parts.is_empty() {
        format!("0x{state:02x}")
    } else {
        parts.join("|")
    }
}

/// Разбирает полезную нагрузку `RTM_NEWNEIGH` (`struct ndmsg` + `NDA_*`) в `NeighborEntryDto`.
#[must_use]
pub fn parse_rtm_neigh_payload(
    payload: &[u8],
    ifnames_by_idx: &BTreeMap<i32, String>,
) -> Option<NeighborEntryDto> {
    if payload.len() < 12 {
        return None;
    }
    let ndm_family = payload[0];
    let (table, family) = match ndm_family {
        AF_INET => ("arp", "ipv4"),
        AF_INET6 => ("ndp", "ipv6"),
        AF_BRIDGE => ("fdb", "bridge"),
        _ => return None,
    };
    let ifindex = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let state_bits = u16::from_ne_bytes([payload[8], payload[9]]);
    let flag_bits = payload[10];

    let mut ip: Option<IpAddr> = None;
    let mut mac: Option<String> = None;
    let mut vlan: Option<u16> = None;
    let mut master_ifindex: Option<i32> = None;

    if let Ok(nlas) = iter_nlas(&payload[12..]) {
        for a in nlas {
            match a.attr_type {
                NDA_DST => {
                    if a.payload.len() == 4 {
                        ip = Some(IpAddr::V4(Ipv4Addr::new(
                            a.payload[0],
                            a.payload[1],
                            a.payload[2],
                            a.payload[3],
                        )));
                    } else if a.payload.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(a.payload);
                        ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
                    }
                }
                NDA_LLADDR if a.payload.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(a.payload);
                    mac = Some(format_mac_bytes(m));
                }
                NDA_VLAN if a.payload.len() == 2 => {
                    vlan = Some(u16::from_ne_bytes([a.payload[0], a.payload[1]]));
                }
                NDA_MASTER if a.payload.len() == 4 => {
                    master_ifindex = Some(i32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]));
                }
                _ => {}
            }
        }
    }

    if ip.is_none() && mac.is_none() {
        return None;
    }

    let mut flags = Vec::new();
    if (flag_bits & NTF_SELF) != 0 {
        flags.push("self".to_owned());
    }
    if (flag_bits & NTF_MASTER) != 0 {
        flags.push("master".to_owned());
    }
    if (flag_bits & NTF_PROXY) != 0 {
        flags.push("proxy".to_owned());
    }
    if (flag_bits & NTF_EXT_LEARNED) != 0 {
        flags.push("extern_learn".to_owned());
    }
    if (flag_bits & NTF_OFFLOADED) != 0 {
        flags.push("offload".to_owned());
    }
    if (flag_bits & NTF_STICKY) != 0 {
        flags.push("sticky".to_owned());
    }
    if (flag_bits & NTF_ROUTER) != 0 {
        flags.push("router".to_owned());
    }

    let interface = ifnames_by_idx
        .get(&ifindex)
        .cloned()
        .unwrap_or_else(|| format!("if#{ifindex}"));
    let master_interface = master_ifindex.map(|idx| {
        ifnames_by_idx
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("if#{idx}"))
    });

    Some(NeighborEntryDto {
        table: table.to_owned(),
        family: family.to_owned(),
        interface,
        ifindex,
        ip,
        mac,
        vlan,
        master_interface,
        state: format_nud_state(state_bits),
        flags,
    })
}

/// Разбирает полезную нагрузку `RTM_NEWROUTE` (`struct rtmsg` + `RTA_*`) в `KernelRouteEntryDto`.
#[must_use]
pub fn parse_rtm_route_payload(
    payload: &[u8],
    ifnames_by_idx: &BTreeMap<i32, String>,
) -> Option<KernelRouteEntryDto> {
    if payload.len() < 12 {
        return None;
    }
    let rtm_family = payload[0];
    let dst_len = payload[1];
    let rtm_table_u8 = payload[4];
    let rtm_proto = payload[5];
    let rtm_scope = payload[6];
    let rtm_type = payload[7];

    let family = match rtm_family {
        AF_INET => "ipv4",
        AF_INET6 => "ipv6",
        _ => return None,
    };

    let mut table_id = u32::from(rtm_table_u8);
    let mut dst_ip: Option<IpAddr> = None;
    let mut gateway: Option<IpAddr> = None;
    let mut oif: Option<i32> = None;
    let mut metric: u32 = 0;

    if let Ok(nlas) = iter_nlas(&payload[12..]) {
        for a in nlas {
            match a.attr_type {
                RTA_TABLE if a.payload.len() == 4 => {
                    table_id = u32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]);
                }
                RTA_DST => {
                    if rtm_family == AF_INET && a.payload.len() == 4 {
                        dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                            a.payload[0],
                            a.payload[1],
                            a.payload[2],
                            a.payload[3],
                        )));
                    } else if rtm_family == AF_INET6 && a.payload.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(a.payload);
                        dst_ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
                    }
                }
                RTA_GATEWAY => {
                    if rtm_family == AF_INET && a.payload.len() == 4 {
                        gateway = Some(IpAddr::V4(Ipv4Addr::new(
                            a.payload[0],
                            a.payload[1],
                            a.payload[2],
                            a.payload[3],
                        )));
                    } else if rtm_family == AF_INET6 && a.payload.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(a.payload);
                        gateway = Some(IpAddr::V6(Ipv6Addr::from(b)));
                    }
                }
                RTA_OIF if a.payload.len() == 4 => {
                    oif = Some(i32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]));
                }
                RTA_PRIORITY if a.payload.len() == 4 => {
                    metric = u32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]);
                }
                _ => {}
            }
        }
    }

    let destination = match (dst_ip, rtm_family) {
        (Some(ip), _) => format!("{ip}/{dst_len}"),
        (None, AF_INET) => format!("0.0.0.0/{dst_len}"),
        (None, _) => format!("::/{dst_len}"),
    };
    let protocol = match rtm_proto {
        2 => "kernel".to_owned(),
        3 => "boot".to_owned(),
        4 => "static".to_owned(),
        12 => "bird".to_owned(),
        16 => "dhcp".to_owned(),
        186 => "firewall".to_owned(),
        other => format!("proto({other})"),
    };
    let scope = match rtm_scope {
        RT_SCOPE_UNIVERSE => "global".to_owned(),
        RT_SCOPE_LINK => "link".to_owned(),
        254 => "host".to_owned(),
        RT_SCOPE_NOWHERE => "nowhere".to_owned(),
        other => format!("scope({other})"),
    };
    let route_type = match rtm_type {
        RTN_UNICAST => "unicast".to_owned(),
        RTN_LOCAL => "local".to_owned(),
        RTN_BROADCAST => "broadcast".to_owned(),
        RTN_BLACKHOLE => "blackhole".to_owned(),
        RTN_UNREACHABLE => "unreachable".to_owned(),
        other => format!("type({other})"),
    };
    let interface = oif.map(|idx| {
        ifnames_by_idx
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| format!("if#{idx}"))
    });

    Some(KernelRouteEntryDto {
        family: family.to_owned(),
        table_id,
        destination,
        gateway,
        interface,
        protocol,
        scope,
        route_type,
        metric,
    })
}

/// Разбирает полезную нагрузку `RTM_NEWRULE` (`struct fib_rule_hdr` + `FRA_*`) в `KernelRpdbRuleDto`.
#[must_use]
pub fn parse_rtm_rule_payload(payload: &[u8]) -> Option<KernelRpdbRuleDto> {
    if payload.len() < 12 {
        return None;
    }
    let family = match payload[0] {
        AF_INET => "ipv4",
        AF_INET6 => "ipv6",
        _ => return None,
    };
    let mut table_id = u32::from(payload[4]);
    let mut priority: u32 = 0;
    let mut fwmark: Option<u32> = None;
    let mut fwmask: Option<u32> = None;
    let mut iifname: Option<String> = None;
    let mut oifname: Option<String> = None;
    let mut suppress_prefixlen: Option<u32> = None;
    let mut l3mdev = false;

    if let Ok(nlas) = iter_nlas(&payload[12..]) {
        for a in nlas {
            match a.attr_type {
                FRA_PRIORITY if a.payload.len() == 4 => {
                    priority = u32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]);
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
                    let s =
                        String::from_utf8_lossy(a.payload.split(|&b| b == 0).next().unwrap_or(&[]))
                            .into_owned();
                    if !s.is_empty() {
                        iifname = Some(s);
                    }
                }
                FRA_OIFNAME => {
                    let s =
                        String::from_utf8_lossy(a.payload.split(|&b| b == 0).next().unwrap_or(&[]))
                            .into_owned();
                    if !s.is_empty() {
                        oifname = Some(s);
                    }
                }
                FRA_SUPPRESS_PREFIXLEN if a.payload.len() == 4 => {
                    let v = u32::from_ne_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                    ]);
                    if v != u32::MAX {
                        suppress_prefixlen = Some(v);
                    }
                }
                FRA_L3MDEV if !a.payload.is_empty() && a.payload[0] != 0 => {
                    l3mdev = true;
                }
                _ => {}
            }
        }
    }

    let fwmark_str = fwmark.map(|m| match fwmask {
        Some(mask) if mask != u32::MAX => format!("0x{m:x}/0x{mask:x}"),
        _ => format!("0x{m:x}"),
    });

    Some(KernelRpdbRuleDto {
        family: family.to_owned(),
        priority,
        table_id,
        fwmark: fwmark_str,
        iifname,
        oifname,
        suppress_prefixlen,
        l3mdev,
    })
}

/// Собирает живые динамические IPv4/IPv6 адреса интерфейсов ядра для `dhcp4_client` / `wan_slaac` / `pppoe`.
/// Безопасно возвращает пустую карту, если в политике нет динамических интерфейсов или `rtnetlink` недоступен.
#[must_use]
pub fn collect_live_dynamic_iface_ips(net: &CompiledNetwork) -> BTreeMap<String, Vec<IpAddr>> {
    if !net
        .ordered_interfaces
        .iter()
        .any(|i| i.dhcp4_client || i.wan_slaac || i.kind == InterfaceKind::Pppoe)
    {
        return BTreeMap::new();
    }
    RtNetlinkClient::open()
        .and_then(|mut rt| rt.collect_dynamic_iface_ips(net))
        .unwrap_or_default()
}

/// Сериализует `RTM_NEWADDR` для динамического IPv4-адреса DHCP с `IFA_CACHEINFO` (без `IFA_F_PERMANENT`).
#[must_use]
pub fn encode_dynamic_ipv4_addr_msg(
    ifindex: u32,
    net: Ipv4Net,
    valid_lft_sec: u32,
    preferred_lft_sec: u32,
    seq: u32,
) -> Vec<u8> {
    let valid = valid_lft_sec.max(60);
    let preferred = preferred_lft_sec.clamp(60, valid);
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_ifaddrmsg(AF_INET, net.prefix_len(), 0, RT_SCOPE_UNIVERSE, ifindex);
    buf.attr(IFA_LOCAL, &net.addr().octets());
    buf.attr(IFA_ADDRESS, &net.addr().octets());
    if net.prefix_len() <= 30 {
        buf.attr(IFA_BROADCAST, &net.broadcast().octets());
    }
    buf.attr_ne32(IFA_FLAGS, 0);
    let mut cacheinfo = [0u8; 16];
    cacheinfo[0..4].copy_from_slice(&preferred.to_ne_bytes());
    cacheinfo[4..8].copy_from_slice(&valid.to_ne_bytes());
    buf.attr(IFA_CACHEINFO, &cacheinfo);
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_NEWROUTE` для IPv4-маршрута, полученного от DHCP-сервера (`RTPROT_DHCP = 16`).
#[must_use]
pub fn encode_dhcp_ipv4_route_msg(
    destination: Ipv4Net,
    gateway: Option<Ipv4Addr>,
    oif: u32,
    table_id: u32,
    metric: u32,
    seq: u32,
) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let prefix_len = destination.prefix_len();
    let table_u8 = u8::try_from(table_id).unwrap_or(0);
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    buf.push_rtmsg(
        AF_INET,
        prefix_len,
        0,
        table_u8,
        RTPROT_DHCP,
        scope,
        RTN_UNICAST,
        0,
    );
    if table_id >= 256 {
        buf.attr_ne32(RTA_TABLE, table_id);
    }
    if prefix_len > 0 {
        buf.attr(RTA_DST, &destination.network().octets());
    }
    if let Some(gw) = gateway {
        buf.attr(RTA_GATEWAY, &gw.octets());
    }
    buf.attr_ne32(RTA_OIF, oif);
    if metric > 0 {
        buf.attr_ne32(RTA_PRIORITY, metric);
    }
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_SETLINK` с `IFLA_IFNAME` для переименования сетевого интерфейса.
#[must_use]
pub fn encode_link_rename_msg(ifindex: i32, new_name: &str, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS, seq);
    buf.push_ifinfomsg(AF_UNSPEC, ifindex, 0, 0);
    buf.attr_str(IFLA_IFNAME, new_name);
    buf.end_nlmsg(m);
    buf.into_vec()
}

/// Сериализует `RTM_DELLINK` для удаления виртуального сетевого интерфейса по `ifindex`.
#[must_use]
pub fn encode_dellink_msg(ifindex: i32, seq: u32) -> Vec<u8> {
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    buf.push_ifinfomsg(AF_UNSPEC, ifindex, 0, 0);
    buf.end_nlmsg(m);
    buf.into_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl_wire::iter_nlmsgs;

    #[test]
    fn encodes_rename_and_dellink_netlink_messages_cleanly() {
        let ren = encode_link_rename_msg(7, "wan0", 42);
        let msgs = match iter_nlmsgs(&ren) {
            Ok(v) => v,
            Err(e) => panic!("valid rename nlmsg: {e}"),
        };
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].nlmsg_type, RTM_SETLINK);
        assert_eq!(msgs[0].nlmsg_seq, 42);
        let Some(link) = parse_rtm_link_payload(msgs[0].payload) else {
            panic!("parse ifinfomsg + ifname failed");
        };
        assert_eq!(link.ifindex, 7);
        assert_eq!(link.name, "wan0");

        let del = encode_dellink_msg(9, 43);
        let del_msgs = match iter_nlmsgs(&del) {
            Ok(v) => v,
            Err(e) => panic!("valid dellink nlmsg: {e}"),
        };
        assert_eq!(del_msgs.len(), 1);
        assert_eq!(del_msgs[0].nlmsg_type, RTM_DELLINK);
        assert_eq!(del_msgs[0].nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(del_msgs[0].nlmsg_seq, 43);
        let del_idx = i32::from_ne_bytes([
            del_msgs[0].payload[4],
            del_msgs[0].payload[5],
            del_msgs[0].payload[6],
            del_msgs[0].payload[7],
        ]);
        assert_eq!(del_idx, 9);
    }

    #[test]
    fn parses_rtm_link_and_addr_payloads() {
        let mut link_buf = NlBuf::new();
        link_buf.push_ifinfomsg(AF_UNSPEC, 3, IFF_UP, 0);
        link_buf.attr_str(IFLA_IFNAME, "br0.10");
        link_buf.attr(IFLA_ADDRESS, &[0x00, 0x15, 0x5d, 0x01, 0x46, 0x08]);
        link_buf.attr_ne32(IFLA_MASTER, 2);
        link_buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "vlan");
        });
        let Some(info) = parse_rtm_link_payload(link_buf.as_slice()) else {
            panic!("valid KernelLinkInfo expected");
        };
        assert_eq!(info.ifindex, 3);
        assert_eq!(info.name, "br0.10");
        assert_eq!(info.mac, Some([0x00, 0x15, 0x5d, 0x01, 0x46, 0x08]));
        assert_eq!(info.master_ifindex, Some(2));
        assert_eq!(info.info_kind.as_deref(), Some("vlan"));
        assert!(info.is_up);

        let mut addr_buf = NlBuf::new();
        addr_buf.push_ifaddrmsg(AF_INET, 24, 0, RT_SCOPE_UNIVERSE, 3);
        addr_buf.attr(IFA_LOCAL, &[192, 168, 1, 71]);
        addr_buf.attr(IFA_ADDRESS, &[192, 168, 1, 71]);
        addr_buf.attr_ne32(IFA_FLAGS, IFA_F_PERMANENT);
        let Some(addr) = parse_rtm_addr_payload(addr_buf.as_slice()) else {
            panic!("valid KernelIfAddr expected");
        };
        assert_eq!(addr.ifindex, 3);
        assert_eq!(addr.address.to_string(), "192.168.1.71/24");
        assert_eq!(addr.scope, RT_SCOPE_UNIVERSE);
        assert_eq!(addr.flags, IFA_F_PERMANENT);
    }

    #[test]
    fn unprivileged_rtnetlink_dumps_loopback_link_and_addr() {
        let Ok(mut rt) = RtNetlinkClient::open() else {
            return;
        };
        let links = match rt.list_links() {
            Ok(v) => v,
            Err(e) => panic!("RTM_GETLINK dump should succeed: {e}"),
        };
        let Some(lo) = links.get("lo") else {
            panic!("lo must exist");
        };
        let addrs = match rt.list_addresses() {
            Ok(v) => v,
            Err(e) => panic!("RTM_GETADDR dump should succeed: {e}"),
        };
        assert!(
            addrs
                .iter()
                .any(|a| a.ifindex == u32::try_from(lo.ifindex).unwrap_or(0)),
            "expected at least one address on lo"
        );
        // Unprivileged RTM_GETNEIGH / RTM_GETROUTE / RTM_GETRULE dumps must also succeed cleanly
        let _neighs = match rt.list_neighbors() {
            Ok(v) => v,
            Err(e) => panic!("RTM_GETNEIGH dump should succeed: {e}"),
        };
        let routes = match rt.dump_routes(None) {
            Ok(v) => v,
            Err(e) => panic!("RTM_GETROUTE dump should succeed: {e}"),
        };
        assert!(!routes.is_empty(), "expected at least one kernel route");
        let rules = match rt.dump_rpdb_rules() {
            Ok(v) => v,
            Err(e) => panic!("RTM_GETRULE dump should succeed: {e}"),
        };
        assert!(!rules.is_empty(), "expected at least one kernel RPDB rule");
    }

    #[test]
    fn parses_rtm_neigh_route_and_rpdb_rule_payloads() {
        let mut ifnames = BTreeMap::new();
        ifnames.insert(2, "lan0".to_owned());
        ifnames.insert(5, "br0".to_owned());

        let mut arp_buf = NlBuf::new();
        arp_buf.push_ndmsg(AF_INET, 2, NUD_REACHABLE, NTF_ROUTER, 0);
        arp_buf.attr(NDA_DST, &[10, 0, 10, 50]);
        arp_buf.attr(NDA_LLADDR, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        let arp = parse_rtm_neigh_payload(arp_buf.as_slice(), &ifnames)
            .unwrap_or_else(|| panic!("expected ARP entry"));
        assert_eq!(arp.table, "arp");
        assert_eq!(arp.interface, "lan0");
        assert_eq!(arp.ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 10, 50))));
        assert_eq!(arp.mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(arp.state, "REACHABLE");
        assert!(arp.flags.contains(&"router".to_owned()));

        let mut fdb_buf = NlBuf::new();
        fdb_buf.push_ndmsg(AF_BRIDGE, 2, NUD_PERMANENT, NTF_MASTER, 0);
        fdb_buf.attr(NDA_LLADDR, &[0x02, 0x00, 0x00, 0x00, 0x00, 0x42]);
        fdb_buf.attr_ne16(NDA_VLAN, 100);
        fdb_buf.attr_ne32(NDA_MASTER, 5);
        let fdb = parse_rtm_neigh_payload(fdb_buf.as_slice(), &ifnames)
            .unwrap_or_else(|| panic!("expected Bridge FDB entry"));
        assert_eq!(fdb.table, "fdb");
        assert_eq!(fdb.vlan, Some(100));
        assert_eq!(fdb.master_interface.as_deref(), Some("br0"));

        let mut rt_buf = NlBuf::new();
        rt_buf.push_rtmsg(
            AF_INET,
            24,
            0,
            RT_TABLE_MAIN,
            RTPROT_FIREWALL,
            RT_SCOPE_UNIVERSE,
            RTN_UNICAST,
            0,
        );
        rt_buf.attr(RTA_DST, &[192, 168, 50, 0]);
        rt_buf.attr(RTA_GATEWAY, &[10, 0, 10, 1]);
        rt_buf.attr_ne32(RTA_OIF, 2);
        rt_buf.attr_ne32(RTA_PRIORITY, 100);
        let route = parse_rtm_route_payload(rt_buf.as_slice(), &ifnames)
            .unwrap_or_else(|| panic!("expected route entry"));
        assert_eq!(route.destination, "192.168.50.0/24");
        assert_eq!(route.gateway, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1))));
        assert_eq!(route.interface.as_deref(), Some("lan0"));
        assert_eq!(route.protocol, "firewall");
        assert_eq!(route.metric, 100);

        let mut rule_buf = NlBuf::new();
        rule_buf.push_fib_rule_hdr(AF_INET, 250, FR_ACT_TO_TBL, 0);
        rule_buf.attr_ne32(FRA_PRIORITY, 100);
        rule_buf.attr_ne32(FRA_FWMARK, 0x0201);
        rule_buf.attr_ne32(FRA_FWMASK, 0x02ff);
        rule_buf.attr_str(FRA_IIFNAME, "vrf-mgmt");
        let rule = parse_rtm_rule_payload(rule_buf.as_slice())
            .unwrap_or_else(|| panic!("expected RPDB rule"));
        assert_eq!(rule.priority, 100);
        assert_eq!(rule.table_id, 250);
        assert_eq!(rule.fwmark.as_deref(), Some("0x201/0x2ff"));
        assert_eq!(rule.iifname.as_deref(), Some("vrf-mgmt"));
    }

    #[test]
    fn encodes_dynamic_dhcp_addr_with_cacheinfo_and_rtprot_dhcp_route() {
        let lease_net = Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 70), 24)
            .unwrap_or_else(|e| panic!("valid ipv4net: {e}"));
        let addr_msg = encode_dynamic_ipv4_addr_msg(2, lease_net, 3600, 1800, 77);
        let msgs = iter_nlmsgs(&addr_msg).unwrap_or_else(|e| panic!("addr nlmsg: {e}"));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].nlmsg_type, RTM_NEWADDR);
        let parsed_addr = parse_rtm_addr_payload(msgs[0].payload)
            .unwrap_or_else(|| panic!("parse dynamic addr payload"));
        assert_eq!(parsed_addr.ifindex, 2);
        assert_eq!(parsed_addr.address.to_string(), "192.168.1.70/24");
        assert_eq!(parsed_addr.flags & IFA_F_PERMANENT, 0);
        let nlas = iter_nlas(&msgs[0].payload[8..]).unwrap_or_else(|e| panic!("addr nlas: {e}"));
        let ci = nlas
            .iter()
            .find(|a| a.attr_type == IFA_CACHEINFO)
            .unwrap_or_else(|| panic!("IFA_CACHEINFO missing"));
        assert_eq!(ci.payload.len(), 16);
        assert_eq!(
            u32::from_ne_bytes([ci.payload[0], ci.payload[1], ci.payload[2], ci.payload[3]]),
            1800
        );
        assert_eq!(
            u32::from_ne_bytes([ci.payload[4], ci.payload[5], ci.payload[6], ci.payload[7]]),
            3600
        );

        let default_dst = Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
            .unwrap_or_else(|e| panic!("valid default net: {e}"));
        let rt_msg = encode_dhcp_ipv4_route_msg(
            default_dst,
            Some(Ipv4Addr::new(192, 168, 1, 254)),
            2,
            254,
            200,
            78,
        );
        let rt_msgs = iter_nlmsgs(&rt_msg).unwrap_or_else(|e| panic!("route nlmsg: {e}"));
        assert_eq!(rt_msgs.len(), 1);
        assert_eq!(rt_msgs[0].nlmsg_type, RTM_NEWROUTE);
        let mut ifnames = BTreeMap::new();
        ifnames.insert(2, "wan0".to_owned());
        let parsed_rt = parse_rtm_route_payload(rt_msgs[0].payload, &ifnames)
            .unwrap_or_else(|| panic!("parse dhcp route payload"));
        assert_eq!(parsed_rt.destination, "0.0.0.0/0");
        assert_eq!(
            parsed_rt.gateway,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254)))
        );
        assert_eq!(parsed_rt.interface.as_deref(), Some("wan0"));
        assert_eq!(parsed_rt.protocol, "dhcp");
        assert_eq!(parsed_rt.table_id, 254);
        assert_eq!(parsed_rt.metric, 200);
    }
}
