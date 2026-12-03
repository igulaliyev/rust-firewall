//! Разбор ARP-пакетов (IPv4 over Ethernet) и детекция L2-спуфинга / Unsolicited GARP.

use std::net::Ipv4Addr;

use crate::error::ParseError;
use crate::ethernet::MacAddr;

/// Фиксированный размер стандартного ARP-пакета IPv4/Ethernet.
pub const ARP_IPV4_ETH_LEN: usize = 28;

/// Код операции ARP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpOperation {
    Request,
    Reply,
    Other(u16),
}

impl From<u16> for ArpOperation {
    fn from(code: u16) -> Self {
        match code {
            1 => Self::Request,
            2 => Self::Reply,
            other => Self::Other(other),
        }
    }
}

/// Декодированный заголовок ARP (Ethernet + IPv4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpHeader {
    pub operation: ArpOperation,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
    pub header_len: usize,
}

impl ArpHeader {
    /// Проверяет несоответствие `arp saddr ether != ether saddr` (индикатор ARP Spoofing для L2-01).
    #[must_use]
    pub fn is_mac_spoof(&self, ethernet_src: MacAddr) -> bool {
        self.sender_mac != ethernet_src
    }

    /// Проверяет признак Gratuitous ARP (`SPA == TPA`).
    #[must_use]
    pub fn is_gratuitous(&self) -> bool {
        self.sender_ip == self.target_ip
    }
}

/// Разбирает стандартный ARP-пакет для IPv4 over Ethernet (28 байт).
pub fn parse_arp(payload: &[u8]) -> Result<ArpHeader, ParseError> {
    if payload.len() < ARP_IPV4_ETH_LEN {
        return Err(ParseError::Truncated {
            expected: ARP_IPV4_ETH_LEN,
            actual: payload.len(),
        });
    }

    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    let hlen = payload[4];
    let plen = payload[5];

    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return Err(ParseError::InvalidArpFormat);
    }

    let oper = ArpOperation::from(u16::from_be_bytes([payload[6], payload[7]]));
    let sender_mac = MacAddr([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
    ]);
    let sender_ip = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
    let target_mac = MacAddr([
        payload[18],
        payload[19],
        payload[20],
        payload[21],
        payload[22],
        payload[23],
    ]);
    let target_ip = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);

    Ok(ArpHeader {
        operation: oper,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
        header_len: ARP_IPV4_ETH_LEN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_arp_spoof_and_garp() {
        let pkt = [
            0x00, 0x01, // Ethernet
            0x08, 0x00, // IPv4
            0x06, 0x04, // hlen=6, plen=4
            0x00, 0x02, // Reply
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // sender MAC
            10, 0, 0, 1, // sender IP
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // target MAC
            10, 0, 0, 1, // target IP (GARP)
        ];
        let arp = match parse_arp(&pkt) {
            Ok(a) => a,
            Err(e) => panic!("ожидался корректный ARP: {e}"),
        };
        assert_eq!(arp.operation, ArpOperation::Reply);
        assert!(arp.is_gratuitous());
        assert!(arp.is_mac_spoof(MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x99])));
        assert!(!arp.is_mac_spoof(MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])));
    }
}
