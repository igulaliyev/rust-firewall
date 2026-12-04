//! Разбор заголовка IPv4 с проверкой границ IHL, Total Length и фрагментации.

use std::net::Ipv4Addr;

use crate::error::ParseError;

/// Минимальный размер заголовка IPv4.
pub const IPV4_MIN_HEADER_LEN: usize = 20;

/// Декодированный заголовок IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub header_len: usize,
    pub dscp: u8,
    pub ecn: u8,
    pub total_len: u16,
    pub identification: u16,
    pub dont_fragment: bool,
    pub more_fragments: bool,
    pub frag_offset_bytes: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
}

impl Ipv4Header {
    /// Возвращает `true`, если пакет является IP-фрагментом (`MF=1` или `offset > 0`).
    #[must_use]
    pub const fn is_fragment(&self) -> bool {
        self.more_fragments || self.frag_offset_bytes > 0
    }

    /// Проверяет признак LAND-атаки (`src_ip == dst_ip`).
    #[must_use]
    pub fn is_land(&self) -> bool {
        self.src_ip == self.dst_ip
    }

    /// Проверяет наличие loopback-адреса `127.0.0.0/8` в источнике или получателе.
    #[must_use]
    pub fn involves_loopback(&self) -> bool {
        self.src_ip.is_loopback() || self.dst_ip.is_loopback()
    }
}

/// Разбирает заголовок IPv4 (включая опции при `IHL > 5`).
pub fn parse_ipv4(packet: &[u8]) -> Result<Ipv4Header, ParseError> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Truncated {
            expected: IPV4_MIN_HEADER_LEN,
            actual: packet.len(),
        });
    }

    let ver_ihl = packet[0];
    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(ParseError::UnsupportedIpVersion(version));
    }

    let ihl = ver_ihl & 0x0F;
    if ihl < 5 {
        return Err(ParseError::InvalidIpv4Ihl(ihl));
    }
    let header_len = usize::from(ihl) * 4;
    if packet.len() < header_len {
        return Err(ParseError::Truncated {
            expected: header_len,
            actual: packet.len(),
        });
    }

    let tos = packet[1];
    let total_len = u16::from_be_bytes([packet[2], packet[3]]);
    let total_len_usize = usize::from(total_len);
    if total_len_usize < header_len || total_len_usize > packet.len() {
        return Err(ParseError::InvalidIpv4TotalLength {
            total_len,
            header_len,
            available: packet.len(),
        });
    }

    let identification = u16::from_be_bytes([packet[4], packet[5]]);
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    let dont_fragment = (flags_frag & 0x4000) != 0;
    let more_fragments = (flags_frag & 0x2000) != 0;
    let frag_offset_bytes = (flags_frag & 0x1FFF) * 8;

    Ok(Ipv4Header {
        version,
        header_len,
        dscp: tos >> 2,
        ecn: tos & 0x03,
        total_len,
        identification,
        dont_fragment,
        more_fragments,
        frag_offset_bytes,
        ttl: packet[8],
        protocol: packet[9],
        checksum: u16::from_be_bytes([packet[10], packet[11]]),
        src_ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst_ip: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    })
}

/// Разбирает заголовок IPv4 для NFQUEUE / усечённого захвата (`copy_range`):
/// - отрезает L2 Ethernet padding (`packet.len() > total_len`);
/// - допускает усечённый полезный хвост GSO/GRO/jumbo-пакета (`total_len > packet.len()`),
///   если сам заголовок IPv4 (`header_len`) целиком присутствует в буфере.
pub fn parse_ipv4_nfq_slice(packet: &[u8]) -> Result<(Ipv4Header, &[u8]), ParseError> {
    if packet.len() < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Truncated {
            expected: IPV4_MIN_HEADER_LEN,
            actual: packet.len(),
        });
    }
    let ver_ihl = packet[0];
    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(ParseError::UnsupportedIpVersion(version));
    }
    let ihl = ver_ihl & 0x0F;
    if ihl < 5 {
        return Err(ParseError::InvalidIpv4Ihl(ihl));
    }
    let header_len = usize::from(ihl) * 4;
    if packet.len() < header_len {
        return Err(ParseError::Truncated {
            expected: header_len,
            actual: packet.len(),
        });
    }
    let tos = packet[1];
    let total_len = u16::from_be_bytes([packet[2], packet[3]]);
    let total_len_usize = usize::from(total_len);
    // При GSO/TSO ядро может выставлять total_len=0 (offload), иначе требуем total_len >= header_len
    if total_len_usize != 0 && total_len_usize < header_len {
        return Err(ParseError::InvalidIpv4TotalLength {
            total_len,
            header_len,
            available: packet.len(),
        });
    }
    let effective_end = if total_len_usize == 0 {
        packet.len()
    } else {
        total_len_usize.min(packet.len())
    };
    let identification = u16::from_be_bytes([packet[4], packet[5]]);
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    let hdr = Ipv4Header {
        version,
        header_len,
        dscp: tos >> 2,
        ecn: tos & 0x03,
        total_len,
        identification,
        dont_fragment: (flags_frag & 0x4000) != 0,
        more_fragments: (flags_frag & 0x2000) != 0,
        frag_offset_bytes: (flags_frag & 0x1FFF) * 8,
        ttl: packet[8],
        protocol: packet[9],
        checksum: u16::from_be_bytes([packet[10], packet[11]]),
        src_ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst_ip: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
    };
    Ok((hdr, &packet[header_len..effective_end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_fragment_and_land() {
        let pkt = [
            0x45, 0x00, 0x00, 0x1c, // ver=4, ihl=5, len=28
            0x12, 0x34, 0x20, 0x01, // MF=1, offset=8 bytes
            64, 6, 0x00, 0x00, // ttl=64, proto=TCP
            198, 51, 100, 10, // src
            198, 51, 100, 10, // dst == src (LAND)
            0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let hdr = match parse_ipv4(&pkt) {
            Ok(h) => h,
            Err(e) => panic!("ожидался корректный IPv4: {e}"),
        };
        assert_eq!(hdr.header_len, 20);
        assert!(hdr.is_fragment());
        assert_eq!(hdr.frag_offset_bytes, 8);
        assert!(hdr.is_land());
    }
}
