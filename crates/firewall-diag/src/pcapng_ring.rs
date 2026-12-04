//! Безопасный кольцевой буфер `PCAPNG` (SHB + IDB + EPB) в памяти/`tmpfs`:
//! жёсткая квота `<= 32 МБ` (включая накладные расходы структур), `<= 50_000` пакетов,
//! автоудаление по `TTL <= 15 мин`, срез строго по `L2+L3+L4` (`0` байт L7, `DIAG-01`),
//! и опциональная анонимизация IP через `Crypto-PAn` с обнулением контрольных сумм.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};

use firewall_crypto::CryptoPan;
use packet_core::{
    ETHERTYPE_IPV4, ETHERTYPE_IPV6, HEADERS_ONLY_MAX_CAP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
    ParseError, compute_l2_l3_l4_slice, parse_ethernet, parse_ipv4, parse_ipv6,
};

/// Жёсткий потолок памяти кольцевого PCAPNG буфера (32 МБ).
pub const MAX_PCAP_RING_BYTES: usize = 32 * 1024 * 1024;
/// Жёсткий потолок числа хранимых пакетов (защита от OOM метаданными на коротких кадрах).
pub const MAX_PCAP_PACKETS: usize = 50_000;
/// Максимальное время удержания захваченных заголовков в буфере (15 минут).
pub const MAX_PCAP_TTL_SECS: u64 = 900;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedHeaderPacket {
    pub timestamp_sec: u64,
    pub original_wire_len: u32,
    pub headers_only: Vec<u8>,
}

impl CapturedHeaderPacket {
    fn accounted_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(self.headers_only.capacity())
    }
}

/// Кольцевой буфер заголовков пакетов с гарантированным вытеснением по памяти, числу пакетов и TTL.
pub struct HeadersOnlyPcapRing {
    max_bytes: usize,
    max_packets: usize,
    ttl_secs: u64,
    total_bytes: usize,
    crypto_pan: Option<CryptoPan>,
    packets: VecDeque<CapturedHeaderPacket>,
}

impl HeadersOnlyPcapRing {
    #[must_use]
    pub fn new(max_bytes: usize, ttl_secs: u64) -> Self {
        Self {
            max_bytes: max_bytes.clamp(1024, MAX_PCAP_RING_BYTES),
            max_packets: MAX_PCAP_PACKETS,
            ttl_secs: ttl_secs.clamp(10, MAX_PCAP_TTL_SECS),
            total_bytes: 0,
            crypto_pan: None,
            packets: VecDeque::new(),
        }
    }

    /// Создаёт буфер с обязательной in-place анонимизацией IPv4/IPv6 адресов через `Crypto-PAn`.
    #[must_use]
    pub fn new_anonymized(max_bytes: usize, ttl_secs: u64, crypto_pan: CryptoPan) -> Self {
        let mut ring = Self::new(max_bytes, ttl_secs);
        ring.crypto_pan = Some(crypto_pan);
        ring
    }

    /// Обрезает кадр строго до `L2 + L3 + L4` (`0` байт L7), при необходимости анонимизирует IP
    /// и помещает запись в кольцо с полным учётом памяти (`size_of::<CapturedHeaderPacket>() + capacity`).
    pub fn push_frame(&mut self, frame: &[u8], now_sec: u64) -> Result<usize, ParseError> {
        self.evict_expired(now_sec);
        let slice = compute_l2_l3_l4_slice(frame, HEADERS_ONLY_MAX_CAP)?;
        let mut clipped = frame[..slice.clamped_len].to_vec();
        clipped.shrink_to_fit();

        if let Some(cpan) = &self.crypto_pan {
            anonymize_packet_headers_in_place(&mut clipped, cpan);
        }

        let wire_kept = clipped.len();
        let pkt = CapturedHeaderPacket {
            timestamp_sec: now_sec,
            original_wire_len: u32::try_from(frame.len()).unwrap_or(u32::MAX),
            headers_only: clipped,
        };
        let entry_mem = pkt.accounted_bytes();

        while self.packets.len() >= self.max_packets
            || self.total_bytes.saturating_add(entry_mem) > self.max_bytes
        {
            if let Some(old) = self.packets.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
            } else {
                break;
            }
        }

        self.total_bytes = self.total_bytes.saturating_add(entry_mem);
        self.packets.push_back(pkt);
        Ok(wire_kept)
    }

    pub fn evict_expired(&mut self, now_sec: u64) {
        while let Some(front) = self.packets.front() {
            if now_sec.saturating_sub(front.timestamp_sec) > self.ttl_secs {
                if let Some(old) = self.packets.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
                }
            } else {
                break;
            }
        }
    }

    #[must_use]
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    #[must_use]
    pub fn current_bytes(&self) -> usize {
        self.total_bytes
    }

    #[must_use]
    pub fn packets(&self) -> &VecDeque<CapturedHeaderPacket> {
        &self.packets
    }

    /// Экспортирует текущее содержимое кольца в валидный бинарный формат `.pcapng`.
    #[must_use]
    pub fn export_pcapng_bytes(&mut self, now_sec: u64) -> Vec<u8> {
        self.evict_expired(now_sec);
        let mut out = Vec::new();

        // 1. Section Header Block (0x0A0D0D0A), little-endian magic 0x1A2B3C4D
        let mut shb_body = Vec::new();
        shb_body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        shb_body.extend_from_slice(&1u16.to_le_bytes());
        shb_body.extend_from_slice(&0u16.to_le_bytes());
        shb_body.extend_from_slice(&(-1i64).to_le_bytes());
        push_pcapng_block(&mut out, 0x0A0D_0D0A, &shb_body);

        // 2. Interface Description Block (0x00000001): LinkType Ethernet (1), SnapLen=128
        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&1u16.to_le_bytes());
        idb_body.extend_from_slice(&0u16.to_le_bytes());
        idb_body
            .extend_from_slice(&(u32::try_from(HEADERS_ONLY_MAX_CAP).unwrap_or(128)).to_le_bytes());
        push_pcapng_block(&mut out, 0x0000_0001, &idb_body);

        // 3. Enhanced Packet Block (0x00000006)
        for pkt in &self.packets {
            let mut epb = Vec::new();
            epb.extend_from_slice(&0u32.to_le_bytes());
            let ts_us = pkt.timestamp_sec.saturating_mul(1_000_000);
            epb.extend_from_slice(&u32::try_from(ts_us >> 32).unwrap_or(0).to_le_bytes());
            epb.extend_from_slice(
                &u32::try_from(ts_us & 0xFFFF_FFFF)
                    .unwrap_or(0)
                    .to_le_bytes(),
            );
            let cap_len = u32::try_from(pkt.headers_only.len()).unwrap_or(0);
            epb.extend_from_slice(&cap_len.to_le_bytes());
            epb.extend_from_slice(&pkt.original_wire_len.to_le_bytes());
            epb.extend_from_slice(&pkt.headers_only);
            let pad = (4 - (pkt.headers_only.len() % 4)) % 4;
            epb.resize(epb.len() + pad, 0);
            push_pcapng_block(&mut out, 0x0000_0006, &epb);
        }

        out
    }
}

fn anonymize_packet_headers_in_place(buf: &mut [u8], cpan: &CryptoPan) {
    let Ok(eth) = parse_ethernet(buf) else {
        return;
    };
    let l3_off = eth.header_len;
    if l3_off >= buf.len() {
        return;
    }

    match eth.ether_type {
        ETHERTYPE_IPV4 => {
            if let Ok(v4) = parse_ipv4(&buf[l3_off..]) {
                if let (Ok(asrc), Ok(adst)) =
                    (cpan.anonymize_v4(v4.src_ip), cpan.anonymize_v4(v4.dst_ip))
                {
                    if l3_off + 20 <= buf.len() {
                        buf[l3_off + 12..l3_off + 16].copy_from_slice(&asrc.octets());
                        buf[l3_off + 16..l3_off + 20].copy_from_slice(&adst.octets());
                        // Обнуляем L3 checksum, чтобы исключить утечку исходного IP через контрольную сумму
                        buf[l3_off + 10] = 0;
                        buf[l3_off + 11] = 0;
                    }
                    let l4_off = l3_off + v4.header_len;
                    zero_l4_checksum(buf, l4_off, v4.protocol);
                }
            } else if l3_off + 20 <= buf.len() {
                let s = Ipv4Addr::new(
                    buf[l3_off + 12],
                    buf[l3_off + 13],
                    buf[l3_off + 14],
                    buf[l3_off + 15],
                );
                let d = Ipv4Addr::new(
                    buf[l3_off + 16],
                    buf[l3_off + 17],
                    buf[l3_off + 18],
                    buf[l3_off + 19],
                );
                if let (Ok(asrc), Ok(adst)) = (cpan.anonymize_v4(s), cpan.anonymize_v4(d)) {
                    buf[l3_off + 12..l3_off + 16].copy_from_slice(&asrc.octets());
                    buf[l3_off + 16..l3_off + 20].copy_from_slice(&adst.octets());
                    buf[l3_off + 10] = 0;
                    buf[l3_off + 11] = 0;
                    let ihl = usize::from(buf[l3_off] & 0x0F) * 4;
                    let proto = buf[l3_off + 9];
                    if ihl >= 20 {
                        zero_l4_checksum(buf, l3_off + ihl, proto);
                    }
                }
            }
        }
        ETHERTYPE_IPV6 => {
            if let Ok(v6) = parse_ipv6(&buf[l3_off..]) {
                if let (Ok(asrc), Ok(adst)) =
                    (cpan.anonymize_v6(v6.src_ip), cpan.anonymize_v6(v6.dst_ip))
                {
                    if l3_off + 40 <= buf.len() {
                        buf[l3_off + 8..l3_off + 24].copy_from_slice(&asrc.octets());
                        buf[l3_off + 24..l3_off + 40].copy_from_slice(&adst.octets());
                    }
                    let l4_off = l3_off + v6.header_len;
                    zero_l4_checksum(buf, l4_off, v6.upper_layer_proto);
                }
            } else if l3_off + 40 <= buf.len() {
                let mut sb = [0u8; 16];
                let mut db = [0u8; 16];
                sb.copy_from_slice(&buf[l3_off + 8..l3_off + 24]);
                db.copy_from_slice(&buf[l3_off + 24..l3_off + 40]);
                if let (Ok(asrc), Ok(adst)) = (
                    cpan.anonymize_v6(Ipv6Addr::from(sb)),
                    cpan.anonymize_v6(Ipv6Addr::from(db)),
                ) {
                    buf[l3_off + 8..l3_off + 24].copy_from_slice(&asrc.octets());
                    buf[l3_off + 24..l3_off + 40].copy_from_slice(&adst.octets());
                    let next_hdr = buf[l3_off + 6];
                    zero_l4_checksum(buf, l3_off + 40, next_hdr);
                }
            }
        }
        _ => {}
    }
}

fn zero_l4_checksum(buf: &mut [u8], l4_off: usize, proto: u8) {
    match proto {
        PROTO_TCP if l4_off + 18 <= buf.len() => {
            buf[l4_off + 16] = 0;
            buf[l4_off + 17] = 0;
        }
        PROTO_UDP if l4_off + 8 <= buf.len() => {
            buf[l4_off + 6] = 0;
            buf[l4_off + 7] = 0;
        }
        PROTO_ICMPV6 if l4_off + 4 <= buf.len() => {
            buf[l4_off + 2] = 0;
            buf[l4_off + 3] = 0;
        }
        _ => {}
    }
}

fn push_pcapng_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let total_len = 12 + body.len();
    let len_u32 = u32::try_from(total_len).unwrap_or(12);
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&len_u32.to_le_bytes());
}
