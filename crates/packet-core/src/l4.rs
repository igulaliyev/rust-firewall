//! Разбор L4-заголовков (TCP, UDP, ICMPv4, ICMPv6), расчёт MSS clamping и защита от Fake PMTUD.

use crate::error::ParseError;

/// Минимальный безопасный IPv4 Path MTU для защиты от Fake PMTUD.
pub const IPV4_MIN_SAFE_MTU: u16 = 576;
/// Минимальный безопасный IPv6 Path MTU (RFC 8200).
pub const IPV6_MIN_SAFE_MTU: u32 = 1280;

/// Номера транспортных протоколов IANA.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;
pub const PROTO_SCTP: u8 = 132;

/// Флаги заголовка TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    #[must_use]
    pub const fn syn(self) -> bool {
        (self.0 & Self::SYN) != 0
    }

    #[must_use]
    pub const fn ack(self) -> bool {
        (self.0 & Self::ACK) != 0
    }

    #[must_use]
    pub const fn rst(self) -> bool {
        (self.0 & Self::RST) != 0
    }

    #[must_use]
    pub const fn fin(self) -> bool {
        (self.0 & Self::FIN) != 0
    }

    /// Проверяет чистый SYN либо SYN+ACK (кандидат на MSS clamping в `NFT_RT_TCPMSS`).
    #[must_use]
    pub const fn is_syn_without_rst(self) -> bool {
        self.syn() && !self.rst()
    }
}

/// Декодированный заголовок TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub header_len: usize,
    pub flags: TcpFlags,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
    /// Значение TCP-опции MSS (Kind=2, Len=4), если присутствует.
    pub mss_option: Option<u16>,
}

/// Разбирает заголовок TCP и его опции (включая MSS).
pub fn parse_tcp(segment: &[u8]) -> Result<TcpHeader, ParseError> {
    if segment.len() < 20 {
        return Err(ParseError::Truncated {
            expected: 20,
            actual: segment.len(),
        });
    }

    let doff = segment[12] >> 4;
    if doff < 5 {
        return Err(ParseError::InvalidTcpDataOffset(doff));
    }
    let header_len = usize::from(doff) * 4;
    if segment.len() < header_len {
        return Err(ParseError::Truncated {
            expected: header_len,
            actual: segment.len(),
        });
    }

    let mss_option = parse_tcp_mss_option(&segment[20..header_len])?;

    Ok(TcpHeader {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        header_len,
        flags: TcpFlags(segment[13]),
        window: u16::from_be_bytes([segment[14], segment[15]]),
        checksum: u16::from_be_bytes([segment[16], segment[17]]),
        urgent_ptr: u16::from_be_bytes([segment[18], segment[19]]),
        mss_option,
    })
}

fn parse_tcp_mss_option(options: &[u8]) -> Result<Option<u16>, ParseError> {
    let mut i = 0;
    let mut mss = None;

    while i < options.len() {
        let kind = options[i];
        match kind {
            0 => break, // End of Option List
            1 => {
                i += 1; // NOP
            }
            _ => {
                let len_idx = i.checked_add(1).ok_or(ParseError::InvalidTcpOption)?;
                if len_idx >= options.len() {
                    return Err(ParseError::InvalidTcpOption);
                }
                let opt_len = usize::from(options[len_idx]);
                if opt_len < 2 {
                    return Err(ParseError::InvalidTcpOption);
                }
                let end = i.checked_add(opt_len).ok_or(ParseError::InvalidTcpOption)?;
                if end > options.len() {
                    return Err(ParseError::InvalidTcpOption);
                }
                if kind == 2 && opt_len == 4 {
                    mss = Some(u16::from_be_bytes([options[i + 2], options[i + 3]]));
                }
                i = end;
            }
        }
    }

    Ok(mss)
}

/// Эталонная семантика `NFT_RT_TCPMSS`: ограничивает MSS по MTU маршрута (`MTU - 40` для IPv4
/// с полом 536, `MTU - 60` для IPv6 с полом 1220), никогда не увеличивая уже меньший клиентский MSS.
#[must_use]
pub fn clamp_tcp_mss(current_mss: Option<u16>, path_mtu: u16, is_ipv6: bool) -> Option<u16> {
    let (ip_tcp_overhead, min_mss): (u16, u16) = if is_ipv6 { (60, 1220) } else { (40, 536) };
    let target_max_mss = path_mtu.saturating_sub(ip_tcp_overhead).max(min_mss);
    current_mss.map(|cur| cur.min(target_max_mss))
}

/// Декодированный заголовок UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub header_len: usize,
}

/// Разбирает 8-байтный заголовок UDP.
pub fn parse_udp(datagram: &[u8]) -> Result<UdpHeader, ParseError> {
    if datagram.len() < 8 {
        return Err(ParseError::Truncated {
            expected: 8,
            actual: datagram.len(),
        });
    }
    let length = u16::from_be_bytes([datagram[4], datagram[5]]);
    let length_usize = usize::from(length);
    if length_usize < 8 || length_usize > datagram.len() {
        return Err(ParseError::InvalidUdpLength {
            length,
            available: datagram.len(),
        });
    }

    Ok(UdpHeader {
        src_port: u16::from_be_bytes([datagram[0], datagram[1]]),
        dst_port: u16::from_be_bytes([datagram[2], datagram[3]]),
        length,
        checksum: u16::from_be_bytes([datagram[6], datagram[7]]),
        header_len: 8,
    })
}

/// Декодированный базовый заголовок ICMPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmpv4Header {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    /// Заявленный Next-Hop MTU для Type 3 Code 4 (Fragmentation Needed).
    pub reported_mtu: Option<u16>,
    pub header_len: usize,
}

impl Icmpv4Header {
    /// Проверяет подозрительно низкий MTU в ICMP Frag Needed (защита от Fake PMTUD).
    #[must_use]
    pub const fn is_fake_pmtud(&self) -> bool {
        match self.reported_mtu {
            Some(mtu) => mtu < IPV4_MIN_SAFE_MTU,
            None => false,
        }
    }
}

/// Разбирает 8-байтный заголовок ICMPv4.
pub fn parse_icmpv4(packet: &[u8]) -> Result<Icmpv4Header, ParseError> {
    if packet.len() < 8 {
        return Err(ParseError::Truncated {
            expected: 8,
            actual: packet.len(),
        });
    }
    let icmp_type = packet[0];
    let code = packet[1];
    let reported_mtu = if icmp_type == 3 && code == 4 {
        Some(u16::from_be_bytes([packet[6], packet[7]]))
    } else {
        None
    };

    Ok(Icmpv4Header {
        icmp_type,
        code,
        checksum: u16::from_be_bytes([packet[2], packet[3]]),
        reported_mtu,
        header_len: 8,
    })
}

/// Декодированный базовый заголовок ICMPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmpv6Header {
    pub icmp_type: u8,
    pub code: u8,
    pub checksum: u16,
    /// Заявленный MTU для Type 2 (Packet Too Big).
    pub reported_mtu: Option<u32>,
    pub header_len: usize,
}

impl Icmpv6Header {
    /// Проверяет нарушение минимального IPv6 MTU 1280 байт (защита от Fake PMTUD).
    #[must_use]
    pub const fn is_fake_pmtud(&self) -> bool {
        match self.reported_mtu {
            Some(mtu) => mtu < IPV6_MIN_SAFE_MTU,
            None => false,
        }
    }
}

/// Разбирает 8-байтный базовый заголовок ICMPv6.
pub fn parse_icmpv6(packet: &[u8]) -> Result<Icmpv6Header, ParseError> {
    if packet.len() < 8 {
        return Err(ParseError::Truncated {
            expected: 8,
            actual: packet.len(),
        });
    }
    let icmp_type = packet[0];
    let code = packet[1];
    let reported_mtu = if icmp_type == 2 {
        Some(u32::from_be_bytes([
            packet[4], packet[5], packet[6], packet[7],
        ]))
    } else {
        None
    };

    Ok(Icmpv6Header {
        icmp_type,
        code,
        checksum: u16::from_be_bytes([packet[2], packet[3]]),
        reported_mtu,
        header_len: 8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_mss_clamp_never_increases_smaller_mss() {
        assert_eq!(clamp_tcp_mss(Some(1460), 1400, false), Some(1360));
        assert_eq!(clamp_tcp_mss(Some(1200), 1400, false), Some(1200));
        assert_eq!(clamp_tcp_mss(Some(1440), 1400, true), Some(1340));
        assert_eq!(clamp_tcp_mss(Some(1460), 300, false), Some(536));
        assert_eq!(clamp_tcp_mss(Some(1440), 500, true), Some(1220));
        assert_eq!(clamp_tcp_mss(None, 1400, false), None);
    }

    #[test]
    fn parse_tcp_with_mss_option() {
        let mut seg = [0u8; 24];
        seg[0..2].copy_from_slice(&51234u16.to_be_bytes());
        seg[2..4].copy_from_slice(&443u16.to_be_bytes());
        seg[12] = 6 << 4; // 24 bytes
        seg[13] = TcpFlags::SYN;
        seg[20] = 2; // MSS kind
        seg[21] = 4; // len
        seg[22..24].copy_from_slice(&1460u16.to_be_bytes());

        let hdr = match parse_tcp(&seg) {
            Ok(h) => h,
            Err(e) => panic!("ожидался корректный TCP: {e}"),
        };
        assert_eq!(hdr.mss_option, Some(1460));
        assert!(hdr.flags.is_syn_without_rst());
    }

    #[test]
    fn detect_fake_pmtud_icmpv6() {
        let mut pkt = [0u8; 8];
        pkt[0] = 2; // Packet Too Big
        pkt[4..8].copy_from_slice(&1000u32.to_be_bytes());
        let hdr = match parse_icmpv6(&pkt) {
            Ok(h) => h,
            Err(e) => panic!("ожидался ICMPv6: {e}"),
        };
        assert!(hdr.is_fake_pmtud());
    }
}
