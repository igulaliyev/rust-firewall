//! Разбор Ethernet II и стека 802.1Q / 802.1ad (QinQ) VLAN-тегов.

use core::fmt;

use crate::error::ParseError;

/// EtherType для 802.1Q VLAN.
pub const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
/// EtherType для 802.1ad QinQ (Service Tag).
pub const ETHERTYPE_VLAN_8021AD: u16 = 0x88A8;
/// EtherType для IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType для ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType для IPv6.
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
/// EtherType для LLDP.
pub const ETHERTYPE_LLDP: u16 = 0x88CC;
/// EtherType для LACP / Slow Protocols.
pub const ETHERTYPE_SLOW_PROTOCOLS: u16 = 0x8809;
/// EtherType для EAPOL (802.1X).
pub const ETHERTYPE_EAPOL: u16 = 0x888E;

/// 48-битный MAC-адрес.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Возвращает `true` для широковещательного адреса `ff:ff:ff:ff:ff:ff`.
    #[must_use]
    pub const fn is_broadcast(self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }

    /// Возвращает `true` для мультикаст-MAC (младший бит первого октета равен 1).
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Декодированный тег 802.1Q или 802.1ad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VlanTag {
    /// TPID тега (`0x8100` или `0x88A8`).
    pub tpid: u16,
    /// Priority Code Point (3 бита).
    pub pcp: u8,
    /// Drop Eligible Indicator (1 бит).
    pub dei: bool,
    /// Идентификатор VLAN (12 бит, 0..=4095).
    pub vid: u16,
}

/// Заголовок Ethernet II с поддержкой до двух вложенных тегов VLAN/QinQ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub outer_vlan: Option<VlanTag>,
    pub inner_vlan: Option<VlanTag>,
    /// Финальный EtherType L3-протокола.
    pub ether_type: u16,
    /// Полная длина L2-заголовка в байтах (14, 18 или 22).
    pub header_len: usize,
}

/// Разбирает Ethernet II заголовок и до 2 тегов VLAN (`802.1Q` / `802.1ad`).
pub fn parse_ethernet(frame: &[u8]) -> Result<EthernetHeader, ParseError> {
    if frame.len() < 14 {
        return Err(ParseError::Truncated {
            expected: 14,
            actual: frame.len(),
        });
    }

    let dst_mac = MacAddr([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
    let src_mac = MacAddr([frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]]);
    let mut ether_type = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset: usize = 14;
    let mut outer_vlan = None;
    let mut inner_vlan = None;

    for tag_idx in 0..2 {
        if ether_type != ETHERTYPE_VLAN_8021Q && ether_type != ETHERTYPE_VLAN_8021AD {
            break;
        }
        let next_end = offset.checked_add(4).ok_or(ParseError::Truncated {
            expected: usize::MAX,
            actual: frame.len(),
        })?;
        if frame.len() < next_end {
            return Err(ParseError::Truncated {
                expected: next_end,
                actual: frame.len(),
            });
        }

        let tci = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        let tag = VlanTag {
            tpid: ether_type,
            pcp: ((tci >> 13) & 0x07) as u8,
            dei: ((tci >> 12) & 0x01) != 0,
            vid: tci & 0x0FFF,
        };
        ether_type = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset = next_end;

        if tag_idx == 0 {
            outer_vlan = Some(tag);
        } else {
            inner_vlan = Some(tag);
        }
    }

    if ether_type == ETHERTYPE_VLAN_8021Q || ether_type == ETHERTYPE_VLAN_8021AD {
        return Err(ParseError::TooManyVlanTags);
    }

    Ok(EthernetHeader {
        dst_mac,
        src_mac,
        outer_vlan,
        inner_vlan,
        ether_type,
        header_len: offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain_ethernet_ipv4() {
        let frame = [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src
            0x08, 0x00, // IPv4
        ];
        let hdr = match parse_ethernet(&frame) {
            Ok(h) => h,
            Err(e) => panic!("ожидался корректный кадр: {e}"),
        };
        assert_eq!(hdr.header_len, 14);
        assert_eq!(hdr.ether_type, ETHERTYPE_IPV4);
        assert!(hdr.outer_vlan.is_none());
        assert!(hdr.inner_vlan.is_none());
    }

    #[test]
    fn parse_qinq_8021ad() {
        let frame = [
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src
            0x88, 0xa8, 0x01, 0xf4, // S-TAG VLAN 500
            0x81, 0x00, 0x00, 0x14, // C-TAG VLAN 20
            0x86, 0xdd, // IPv6
        ];
        let hdr = match parse_ethernet(&frame) {
            Ok(h) => h,
            Err(e) => panic!("ожидался корректный QinQ кадр: {e}"),
        };
        assert_eq!(hdr.header_len, 22);
        assert_eq!(hdr.ether_type, ETHERTYPE_IPV6);
        assert_eq!(hdr.outer_vlan.map(|v| v.vid), Some(500));
        assert_eq!(hdr.inner_vlan.map(|v| v.vid), Some(20));
    }

    #[test]
    fn reject_triple_vlan_stack() {
        let frame = [0; 6]
            .into_iter()
            .chain([0; 6])
            .chain([
                0x88, 0xa8, 0x00, 0x01, 0x81, 0x00, 0x00, 0x02, 0x81, 0x00, 0x00, 0x03,
            ])
            .collect::<Vec<u8>>();
        assert_eq!(parse_ethernet(&frame), Err(ParseError::TooManyVlanTags));
    }
}
