//! Единый разбор кадра L2-L4, динамическая граница среза заголовков (0 байт L7) и структуры симулятора.

use std::net::IpAddr;

use crate::arp::{ArpHeader, parse_arp};
use crate::community_id::{DEFAULT_COMMUNITY_ID_SEED, community_id_v1};
use crate::error::ParseError;
use crate::ethernet::{
    ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, EthernetHeader, parse_ethernet,
};
use crate::ipv4::{Ipv4Header, parse_ipv4};
use crate::ipv6::{Ipv6Header, parse_ipv6};
use crate::l4::{
    Icmpv4Header, Icmpv6Header, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, TcpFlags,
    TcpHeader, UdpHeader, parse_icmpv4, parse_icmpv6, parse_tcp, parse_udp,
};

/// Стандартный жёсткий потолок динамического среза для Headers-Only PCAPNG (`DIAG-03`).
pub const HEADERS_ONLY_MAX_CAP: usize = 128;

/// Разобранный уровень L3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkLayer {
    Arp(ArpHeader),
    Ipv4(Ipv4Header),
    Ipv6(Ipv6Header),
    Other(u16),
}

/// Разобранный уровень L4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportLayer {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Icmpv4(Icmpv4Header),
    Icmpv6(Icmpv6Header),
    NoneOrFragment,
}

/// Полностью разобранный пакет уровня L2-L4 без извлечения L7 payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedPacket {
    pub l2: EthernetHeader,
    pub l3: NetworkLayer,
    pub l4: TransportLayer,
    /// Точное смещение конца последнего заголовка (L2 + L3 + L4).
    pub header_end_offset: usize,
}

/// Результат динамического расчёта среза заголовков (`0` байт L7 для `diag-pcap`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicHeaderSlice {
    pub l2_len: usize,
    pub l3_len: usize,
    pub l4_len: usize,
    pub total_header_len: usize,
    /// Фактическая длина среза с учётом жёсткого потолка `max_cap` и длины кадра.
    pub clamped_len: usize,
}

/// Разбирает сырой Ethernet-кадр от L2 до L4 включительно.
pub fn parse_frame(frame: &[u8]) -> Result<ParsedPacket, ParseError> {
    let l2 = parse_ethernet(frame)?;
    let l3_slice = &frame[l2.header_len..];

    let (l3, l3_len, l3_packet_end, l4_proto, is_non_first_fragment) = match l2.ether_type {
        ETHERTYPE_ARP => {
            let arp = parse_arp(l3_slice)?;
            let total = l2.header_len + arp.header_len;
            return Ok(ParsedPacket {
                l2,
                l3: NetworkLayer::Arp(arp),
                l4: TransportLayer::NoneOrFragment,
                header_end_offset: total,
            });
        }
        ETHERTYPE_IPV4 => {
            let v4 = parse_ipv4(l3_slice)?;
            let end = (l2.header_len + usize::from(v4.total_len)).min(frame.len());
            (
                NetworkLayer::Ipv4(v4),
                v4.header_len,
                end,
                v4.protocol,
                v4.frag_offset_bytes > 0,
            )
        }
        ETHERTYPE_IPV6 => {
            let v6 = parse_ipv6(l3_slice)?;
            let end = (l2.header_len + 40 + usize::from(v6.payload_len)).min(frame.len());
            (
                NetworkLayer::Ipv6(v6),
                v6.header_len,
                end,
                v6.upper_layer_proto,
                v6.frag_offset_bytes > 0,
            )
        }
        other => {
            return Ok(ParsedPacket {
                l2,
                l3: NetworkLayer::Other(other),
                l4: TransportLayer::NoneOrFragment,
                header_end_offset: l2.header_len,
            });
        }
    };

    let l4_offset = l2.header_len + l3_len;
    if is_non_first_fragment || l4_offset >= l3_packet_end {
        return Ok(ParsedPacket {
            l2,
            l3,
            l4: TransportLayer::NoneOrFragment,
            header_end_offset: l4_offset.min(l3_packet_end),
        });
    }

    // Ограничиваем L4-срез точной границей L3-пакета (исключая L2 Ethernet padding!)
    let l4_slice = &frame[l4_offset..l3_packet_end];
    let (l4, l4_len) = match l4_proto {
        PROTO_TCP => {
            let tcp = parse_tcp(l4_slice)?;
            let len = tcp.header_len;
            (TransportLayer::Tcp(tcp), len)
        }
        PROTO_UDP => {
            let udp = parse_udp(l4_slice)?;
            let len = udp.header_len;
            (TransportLayer::Udp(udp), len)
        }
        PROTO_ICMP => {
            let icmp = parse_icmpv4(l4_slice)?;
            let len = icmp.header_len;
            (TransportLayer::Icmpv4(icmp), len)
        }
        PROTO_ICMPV6 => {
            let icmp6 = parse_icmpv6(l4_slice)?;
            let len = icmp6.header_len;
            (TransportLayer::Icmpv6(icmp6), len)
        }
        _ => (TransportLayer::NoneOrFragment, 0),
    };

    Ok(ParsedPacket {
        l2,
        l3,
        l4,
        header_end_offset: l4_offset + l4_len,
    })
}

/// Вычисляет точную длину среза строго по границе `L2 + L3 + L4` (`0` байт прикладного L7-payload).
pub fn compute_l2_l3_l4_slice(
    frame: &[u8],
    max_cap: usize,
) -> Result<DynamicHeaderSlice, ParseError> {
    let parsed = parse_frame(frame)?;
    let l2_len = parsed.l2.header_len;
    let l3_len = match parsed.l3 {
        NetworkLayer::Arp(a) => a.header_len,
        NetworkLayer::Ipv4(v4) => v4.header_len,
        NetworkLayer::Ipv6(v6) => v6.header_len,
        NetworkLayer::Other(_) => 0,
    };
    let l4_len = match parsed.l4 {
        TransportLayer::Tcp(t) => t.header_len,
        TransportLayer::Udp(u) => u.header_len,
        TransportLayer::Icmpv4(i) => i.header_len,
        TransportLayer::Icmpv6(i6) => i6.header_len,
        TransportLayer::NoneOrFragment => 0,
    };
    let total_header_len = l2_len + l3_len + l4_len;
    let clamped_len = total_header_len.min(max_cap).min(frame.len());

    Ok(DynamicHeaderSlice {
        l2_len,
        l3_len,
        l4_len,
        total_header_len,
        clamped_len,
    })
}

/// Состояние conntrack для эталонной симуляции в `policy-core` и `firewall-diag`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulatedConnState {
    New,
    Established,
    Related,
    Invalid,
    Untracked,
}

/// Направление пакета относительно conntrack-записи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDirection {
    Original,
    Reply,
}

/// Канонический 5-tuple потока для симулятора, логов и Community ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowFiveTuple {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub src_port_or_type: u16,
    pub dst_port_or_code: u16,
}

impl FlowFiveTuple {
    /// Возвращает канонический идентификатор Community ID v1 с seed по умолчанию.
    #[must_use]
    pub fn community_id(&self) -> String {
        community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            self.src_ip,
            self.dst_ip,
            self.proto,
            Some(self.src_port_or_type),
            Some(self.dst_port_or_code),
        )
    }
}

/// Синтетический контекст пакета для `policy-core` и `Packet Flow Simulator`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedPacket {
    pub ingress_iface: String,
    pub vrf_name: Option<String>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub tcp_mss: Option<u16>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub icmp_payload_len: usize,
    pub pmtud_mtu: Option<u32>,
    pub hoplimit_or_ttl: u8,
    pub is_fragment: bool,
    pub conn_state: SimulatedConnState,
    pub direction: FlowDirection,
    pub is_dnat_marked: bool,
    pub ct_rule_uid: Option<u32>,
    pub ct_rule_gen: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_stops_strictly_before_l7_payload() {
        // Ethernet (14) + IPv4 (20) + UDP (8) + 12 bytes DNS payload = 54 bytes
        let mut frame = Vec::with_capacity(54);
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        // IPv4 total_len = 40 (20 + 8 + 12)
        frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ]);
        // UDP len = 20 (8 + 12)
        frame.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35, 0x00, 0x14, 0, 0]);
        // L7 DNS payload (12 байт)
        frame.extend_from_slice(b"SECRET_QUERY");

        let slice = match compute_l2_l3_l4_slice(&frame, HEADERS_ONLY_MAX_CAP) {
            Ok(s) => s,
            Err(e) => panic!("ожидался валидный кадр: {e}"),
        };
        assert_eq!(slice.l2_len, 14);
        assert_eq!(slice.l3_len, 20);
        assert_eq!(slice.l4_len, 8);
        assert_eq!(slice.total_header_len, 42);
        assert_eq!(slice.clamped_len, 42);
        assert_eq!(&frame[slice.clamped_len..], b"SECRET_QUERY");
    }
}
