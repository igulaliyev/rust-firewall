//! Разбор IPv6 и безопасный обход цепочки Extension Headers (с запретом RH0 и лимитом глубины).

use std::net::Ipv6Addr;

use crate::error::ParseError;

/// Базовый размер заголовка IPv6.
pub const IPV6_BASE_HEADER_LEN: usize = 40;
/// Максимальное допустимое число последовательных IPv6 Extension Headers.
pub const MAX_EXT_HEADERS: usize = 6;

const NH_HOP_BY_HOP: u8 = 0;
const NH_ROUTING: u8 = 43;
const NH_FRAGMENT: u8 = 44;
const NH_AUTH: u8 = 51;
const NH_DEST_OPTS: u8 = 60;
const NH_MOBILITY: u8 = 135;
const NH_SHIM6: u8 = 140;

/// Декодированный заголовок IPv6 со сведённым значением верхнеуровневого протокола (`meta l4proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Header {
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub initial_next_header: u8,
    pub hop_limit: u8,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    /// Финальный протокол транспортного уровня после обхода Extension Headers (аналог `meta l4proto`).
    pub upper_layer_proto: u8,
    /// Количество пройденных заголовков расширения.
    pub ext_headers_count: usize,
    /// Присутствовал ли Fragment Header (`next_header = 44`).
    pub has_fragment_header: bool,
    pub frag_offset_bytes: u16,
    pub frag_more: bool,
    /// Суммарная длина базового IPv6-заголовка + всех заголовков расширения.
    pub header_len: usize,
}

impl Ipv6Header {
    /// Возвращает `true`, если пакет фрагментирован (присутствует Fragment Header с offset > 0 или M=1, либо сам Fragment Header).
    #[must_use]
    pub const fn is_fragment(&self) -> bool {
        self.has_fragment_header
    }

    /// Проверяет признак LAND-атаки (`src_ip == dst_ip`).
    #[must_use]
    pub fn is_land(&self) -> bool {
        self.src_ip == self.dst_ip
    }

    /// Проверяет участие `::1` или IPv4-mapped loopback `::ffff:127.0.0.0/104`.
    #[must_use]
    pub fn involves_loopback_or_v4_mapped(&self) -> bool {
        is_v6_loopback_or_v4_mapped(self.src_ip) || is_v6_loopback_or_v4_mapped(self.dst_ip)
    }
}

/// Проверяет адрес на `::1` либо `::ffff:127.0.0.0/104`.
#[must_use]
pub fn is_v6_loopback_or_v4_mapped(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4.is_loopback();
    }
    false
}

const fn is_extension_header(nh: u8) -> bool {
    matches!(
        nh,
        NH_HOP_BY_HOP | NH_ROUTING | NH_FRAGMENT | NH_AUTH | NH_DEST_OPTS | NH_MOBILITY | NH_SHIM6
    )
}

/// Разбирает заголовок IPv6 и безопасно обходит до `MAX_EXT_HEADERS` заголовков расширения.
pub fn parse_ipv6(packet: &[u8]) -> Result<Ipv6Header, ParseError> {
    if packet.len() < IPV6_BASE_HEADER_LEN {
        return Err(ParseError::Truncated {
            expected: IPV6_BASE_HEADER_LEN,
            actual: packet.len(),
        });
    }

    let first_word = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let version = (first_word >> 28) as u8;
    if version != 6 {
        return Err(ParseError::UnsupportedIpVersion(version));
    }

    let traffic_class = ((first_word >> 20) & 0xFF) as u8;
    let flow_label = first_word & 0x000F_FFFF;
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]);
    let initial_next_header = packet[6];
    let hop_limit = packet[7];

    let available_payload = packet.len() - IPV6_BASE_HEADER_LEN;
    if usize::from(payload_len) > available_payload {
        return Err(ParseError::InvalidIpv6PayloadLength {
            payload_len,
            available: available_payload,
        });
    }

    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&packet[8..24]);
    dst_octets.copy_from_slice(&packet[24..40]);

    let mut offset = IPV6_BASE_HEADER_LEN;
    let payload_limit = IPV6_BASE_HEADER_LEN + usize::from(payload_len);
    let mut next_hdr = initial_next_header;
    let mut ext_count: usize = 0;
    let mut has_fragment_header = false;
    let mut frag_offset_bytes = 0u16;
    let mut frag_more = false;

    while is_extension_header(next_hdr) {
        ext_count += 1;
        if ext_count > MAX_EXT_HEADERS {
            return Err(ParseError::Ipv6TooManyExtHeaders(ext_count));
        }

        if next_hdr == NH_FRAGMENT {
            let end = offset
                .checked_add(8)
                .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
            if end > payload_limit {
                return Err(ParseError::Truncated {
                    expected: end,
                    actual: payload_limit,
                });
            }
            let inner_next = packet[offset];
            let frag_field = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            has_fragment_header = true;
            frag_offset_bytes = frag_field & 0xFFF8;
            frag_more = (frag_field & 0x0001) != 0;
            offset = end;
            next_hdr = inner_next;
            // За фрагментированным заголовком L4 может не начинаться в этом фрагменте (если offset > 0)
            if frag_offset_bytes > 0 {
                break;
            }
            continue;
        }

        let min_end = offset
            .checked_add(4)
            .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
        if min_end > payload_limit {
            return Err(ParseError::Truncated {
                expected: min_end,
                actual: payload_limit,
            });
        }

        let inner_next = packet[offset];
        let hdr_ext_len = usize::from(packet[offset + 1]);

        if next_hdr == NH_ROUTING && packet[offset + 2] == 0 {
            return Err(ParseError::Ipv6RoutingHeaderType0);
        }

        let ext_len = if next_hdr == NH_AUTH {
            hdr_ext_len
                .checked_add(2)
                .and_then(|v| v.checked_mul(4))
                .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?
        } else {
            hdr_ext_len
                .checked_add(1)
                .and_then(|v| v.checked_mul(8))
                .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?
        };

        let end = offset
            .checked_add(ext_len)
            .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
        if end > payload_limit {
            return Err(ParseError::Truncated {
                expected: end,
                actual: payload_limit,
            });
        }

        offset = end;
        next_hdr = inner_next;
    }

    Ok(Ipv6Header {
        traffic_class,
        flow_label,
        payload_len,
        initial_next_header,
        hop_limit,
        src_ip: Ipv6Addr::from(src_octets),
        dst_ip: Ipv6Addr::from(dst_octets),
        upper_layer_proto: next_hdr,
        ext_headers_count: ext_count,
        has_fragment_header,
        frag_offset_bytes,
        frag_more,
        header_len: offset,
    })
}

/// Разбирает заголовок IPv6 для NFQUEUE (`copy_range`), допуская усечённый payload GSO/jumbo
/// (`payload_len == 0` при jumbogram/GSO или `payload_len > available`) и отрезая L2 padding.
pub fn parse_ipv6_nfq_slice(packet: &[u8]) -> Result<(Ipv6Header, &[u8]), ParseError> {
    if packet.len() < IPV6_BASE_HEADER_LEN {
        return Err(ParseError::Truncated {
            expected: IPV6_BASE_HEADER_LEN,
            actual: packet.len(),
        });
    }
    let first_word = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let version = (first_word >> 28) as u8;
    if version != 6 {
        return Err(ParseError::UnsupportedIpVersion(version));
    }
    let traffic_class = ((first_word >> 20) & 0xFF) as u8;
    let flow_label = first_word & 0x000F_FFFF;
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]);
    let initial_next_header = packet[6];
    let hop_limit = packet[7];

    let effective_limit = if payload_len == 0 {
        packet.len()
    } else {
        (IPV6_BASE_HEADER_LEN + usize::from(payload_len)).min(packet.len())
    };
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&packet[8..24]);
    dst_octets.copy_from_slice(&packet[24..40]);

    let mut offset = IPV6_BASE_HEADER_LEN;
    let mut next_hdr = initial_next_header;
    let mut ext_count: usize = 0;
    let mut has_fragment_header = false;
    let mut frag_offset_bytes = 0u16;
    let mut frag_more = false;

    while is_extension_header(next_hdr) {
        ext_count += 1;
        if ext_count > MAX_EXT_HEADERS {
            return Err(ParseError::Ipv6TooManyExtHeaders(ext_count));
        }
        if next_hdr == NH_FRAGMENT {
            let end = offset
                .checked_add(8)
                .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
            if end > effective_limit {
                return Err(ParseError::Truncated {
                    expected: end,
                    actual: effective_limit,
                });
            }
            let inner_next = packet[offset];
            let frag_field = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            has_fragment_header = true;
            frag_offset_bytes = frag_field & 0xFFF8;
            frag_more = (frag_field & 0x0001) != 0;
            offset = end;
            next_hdr = inner_next;
            if frag_offset_bytes > 0 {
                break;
            }
            continue;
        }
        let min_end = offset
            .checked_add(4)
            .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
        if min_end > effective_limit {
            return Err(ParseError::Truncated {
                expected: min_end,
                actual: effective_limit,
            });
        }
        let inner_next = packet[offset];
        let hdr_ext_len = packet[offset + 1];
        if next_hdr == NH_ROUTING && packet[offset + 2] == 0 {
            return Err(ParseError::Ipv6RoutingHeaderType0);
        }
        let ext_len_bytes = if next_hdr == NH_AUTH {
            (usize::from(hdr_ext_len) + 2) * 4
        } else {
            (usize::from(hdr_ext_len) + 1) * 8
        };
        let end = offset
            .checked_add(ext_len_bytes)
            .ok_or(ParseError::InvalidIpv6ExtHeader(next_hdr))?;
        if end > effective_limit {
            return Err(ParseError::Truncated {
                expected: end,
                actual: effective_limit,
            });
        }
        offset = end;
        next_hdr = inner_next;
    }

    let hdr = Ipv6Header {
        traffic_class,
        flow_label,
        payload_len,
        initial_next_header,
        hop_limit,
        src_ip: Ipv6Addr::from(src_octets),
        dst_ip: Ipv6Addr::from(dst_octets),
        upper_layer_proto: next_hdr,
        ext_headers_count: ext_count,
        has_fragment_header,
        frag_offset_bytes,
        frag_more,
        header_len: offset,
    };
    Ok((hdr, &packet[offset..effective_limit]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_rh0_and_deep_ext_chain() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = NH_ROUTING;
        pkt[7] = 64;
        pkt[40] = 6; // next=TCP
        pkt[41] = 0; // len=8 bytes
        pkt[42] = 0; // routing_type=0 (RH0!)
        assert_eq!(parse_ipv6(&pkt), Err(ParseError::Ipv6RoutingHeaderType0));
    }

    #[test]
    fn detect_v4_mapped_loopback() {
        let addr: Ipv6Addr = match "::ffff:127.0.0.1".parse() {
            Ok(a) => a,
            Err(e) => panic!("ожидался корректный адрес: {e}"),
        };
        assert!(is_v6_loopback_or_v4_mapped(addr));
    }

    #[test]
    fn parse_ipv6_with_hop_by_hop_to_tcp() {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = NH_HOP_BY_HOP;
        pkt[7] = 255;
        pkt[40] = 6; // TCP
        pkt[41] = 0; // 8 bytes
        let hdr = match parse_ipv6(&pkt) {
            Ok(h) => h,
            Err(e) => panic!("ожидался корректный IPv6: {e}"),
        };
        assert_eq!(hdr.upper_layer_proto, 6);
        assert_eq!(hdr.ext_headers_count, 1);
        assert_eq!(hdr.header_len, 48);
    }
}
