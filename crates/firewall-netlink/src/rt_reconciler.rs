//! Идемпотентный `NETLINK_ROUTE` (`rtnetlink`) реконсилятор `Interface DAG`, адресов и `blackhole`-маршрутов.

use std::collections::BTreeMap;
use std::net::IpAddr;

use firewall_config::InterfaceKind;
use ipnet::IpNet;
use policy_ir::{CompiledInterface, CompiledNetwork, CompiledRoute, Ipv6AddrGenMode};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, AF_UNSPEC, IFA_ADDRESS, IFA_F_NODAD, IFA_F_PERMANENT, IFA_FLAGS, IFA_LOCAL,
    IFF_UP, IFLA_AF_SPEC, IFLA_IFNAME, IFLA_INET6_ADDR_GEN_MODE, IFLA_INFO_DATA, IFLA_INFO_KIND,
    IFLA_LINK, IFLA_LINKINFO, IFLA_MASTER, IFLA_MTU, IFLA_VLAN_ID, IFLA_VRF_TABLE,
    IN6_ADDR_GEN_MODE_EUI64, IN6_ADDR_GEN_MODE_NONE, IN6_ADDR_GEN_MODE_STABLE_PRIVACY, NLM_F_ACK,
    NLM_F_ACK_TLVS, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTA_DST, RTA_GATEWAY,
    RTA_OIF, RTA_PRIORITY, RTA_TABLE, RTM_GETLINK, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE,
    RTM_SETLINK, RTN_BLACKHOLE, RTN_UNICAST, RTPROT_STATIC,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilePlan {
    pub interfaces: Vec<CompiledInterface>,
    pub routes: Vec<CompiledRoute>,
}

#[must_use]
pub fn build_reconcile_plan(net: &CompiledNetwork) -> ReconcilePlan {
    ReconcilePlan {
        interfaces: net.ordered_interfaces.clone(),
        routes: net.routes.clone(),
    }
}

/// Pure-Rust `NETLINK_ROUTE` клиент для сверки интерфейсов, VRF, VLAN, адресов и маршрутов.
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

    /// Применяет весь `Interface DAG`, `floating_vips`, `untagged_trunk` (`IN6_ADDR_GEN_MODE_NONE`) и маршруты.
    pub fn reconcile(&mut self, net: &CompiledNetwork) -> Result<(), NetlinkError> {
        let mut ifindexes = self.list_ifindexes()?;

        // 1. Создание / обновление интерфейсов в топологическом порядке Interface DAG
        for iface in &net.ordered_interfaces {
            match iface.kind {
                InterfaceKind::VrfMgmt => {
                    if !ifindexes.contains_key(&iface.name) {
                        let table_id = iface.vrf_table_id.unwrap_or(250);
                        self.create_vrf(&iface.name, table_id)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Vlan8021q => {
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
                        self.create_vlan(&iface.name, parent_idx, vlan_id)?;
                        ifindexes = self.list_ifindexes()?;
                    }
                }
                InterfaceKind::Physical | InterfaceKind::Loopback => {}
            }

            if let Some(&ifindex) = ifindexes.get(&iface.name) {
                let master_idx = iface
                    .master_vrf
                    .as_deref()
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
            } else if matches!(
                iface.kind,
                InterfaceKind::Vlan8021q | InterfaceKind::VrfMgmt
            ) {
                return Err(NetlinkError::CompileError(format!(
                    "не удалось найти созданный интерфейс '{}'",
                    iface.name
                )));
            }
        }

        // 2. Маршруты (`static_routes` + `blackhole` для `routed_nat_pools`)
        for route in &net.routes {
            let oif = route
                .interface
                .as_deref()
                .and_then(|n| ifindexes.get(n).copied())
                .and_then(|i| u32::try_from(i).ok());
            self.ensure_route(route, oif)?;
        }

        Ok(())
    }

    fn create_vrf(&mut self, name: &str, table_id: u32) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, IFF_UP, IFF_UP);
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
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_EXCL,
            seq,
        );
        buf.push_ifinfomsg(AF_UNSPEC, 0, IFF_UP, IFF_UP);
        buf.attr_str(IFLA_IFNAME, name);
        buf.attr_ne32(IFLA_LINK, u32::try_from(parent_ifindex).unwrap_or(0));
        buf.nested(IFLA_LINKINFO, |li| {
            li.attr_str(IFLA_INFO_KIND, "vlan");
            li.nested(IFLA_INFO_DATA, |d| {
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
            // Если ядро в пустом netns ещё не имеет stable_secret, безопасно откатываем StablePrivacy на Eui64,
            // но для untagged_trunk (IN6_ADDR_GEN_MODE_NONE) откат запрещён.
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
                // Отключаем DAD на loopback/lab/veth и VIPs чтобы избежать зависаний tentative!
                buf.attr_ne32(IFA_FLAGS, IFA_F_NODAD | IFA_F_PERMANENT);
            }
        }
        buf.end_nlmsg(m);
        match self.sock.transact_ack(buf.as_slice(), &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()), // EEXIST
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
        let scope = if route.is_blackhole {
            RT_SCOPE_NOWHERE
        } else if route.gateway.is_some() {
            RT_SCOPE_UNIVERSE
        } else {
            RT_SCOPE_LINK
        };
        let rtm_type = if route.is_blackhole {
            RTN_BLACKHOLE
        } else {
            RTN_UNICAST
        };
        buf.push_rtmsg(
            family,
            prefix_len,
            0,
            table_u8,
            RTPROT_STATIC,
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
        if !route.is_blackhole {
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
}
