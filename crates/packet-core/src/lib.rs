//! Базовый крейт разбора L2-L4 заголовков, Community ID v1 и структур симулятора.

pub mod arp;
pub mod community_id;
pub mod error;
pub mod ethernet;
pub mod ipv4;
pub mod ipv6;
pub mod l4;
pub mod sim;

pub use arp::{ArpHeader, ArpOperation, parse_arp};
pub use community_id::{DEFAULT_COMMUNITY_ID_SEED, community_id_v1};
pub use error::ParseError;
pub use ethernet::{
    ETHERTYPE_ARP, ETHERTYPE_EAPOL, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_LLDP,
    ETHERTYPE_SLOW_PROTOCOLS, ETHERTYPE_VLAN_8021AD, ETHERTYPE_VLAN_8021Q, EthernetHeader, MacAddr,
    VlanTag, parse_ethernet,
};
pub use ipv4::{IPV4_MIN_HEADER_LEN, Ipv4Header, parse_ipv4, parse_ipv4_nfq_slice};
pub use ipv6::{
    IPV6_BASE_HEADER_LEN, Ipv6Header, MAX_EXT_HEADERS, is_v6_loopback_or_v4_mapped, parse_ipv6,
    parse_ipv6_nfq_slice,
};
pub use l4::{
    IPV4_MIN_SAFE_MTU, IPV6_MIN_SAFE_MTU, Icmpv4Header, Icmpv6Header, PROTO_ICMP, PROTO_ICMPV6,
    PROTO_SCTP, PROTO_TCP, PROTO_UDP, TcpFlags, TcpHeader, UdpHeader, clamp_tcp_mss, parse_icmpv4,
    parse_icmpv6, parse_tcp, parse_udp,
};
pub use sim::{
    DynamicHeaderSlice, FlowDirection, FlowFiveTuple, HEADERS_ONLY_MAX_CAP, NetworkLayer,
    ParsedPacket, SimulatedConnState, SimulatedPacket, TransportLayer, compute_l2_l3_l4_slice,
    parse_frame,
};
