//! Безопасный кольцевой буфер `PCAPNG` (SHB + IDB + EPB) в памяти/`tmpfs`:
//! жёсткая квота `<= 32 МБ`, автоудаление по `TTL <= 15 мин`, срез строго по `L2+L3+L4` (`0` байт L7, `DIAG-01`).

use std::collections::VecDeque;

use packet_core::{HEADERS_ONLY_MAX_CAP, ParseError, compute_l2_l3_l4_slice};

/// Жёсткий потолок памяти кольцевого PCAPNG буфера (32 МБ).
pub const MAX_PCAP_RING_BYTES: usize = 32 * 1024 * 1024;
/// Максимальное время удержания захваченных заголовков в буфере (15 минут).
pub const MAX_PCAP_TTL_SECS: u64 = 900;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedHeaderPacket {
    pub timestamp_sec: u64,
    pub original_wire_len: u32,
    pub headers_only: Vec<u8>,
}

/// Кольцевой буфер заголовков пакетов с гарантированным вытеснением по памяти и TTL.
pub struct HeadersOnlyPcapRing {
    max_bytes: usize,
    ttl_secs: u64,
    total_bytes: usize,
    packets: VecDeque<CapturedHeaderPacket>,
}

impl HeadersOnlyPcapRing {
    #[must_use]
    pub fn new(max_bytes: usize, ttl_secs: u64) -> Self {
        Self {
            max_bytes: max_bytes.clamp(1024, MAX_PCAP_RING_BYTES),
            ttl_secs: ttl_secs.clamp(10, MAX_PCAP_TTL_SECS),
            total_bytes: 0,
            packets: VecDeque::new(),
        }
    }

    /// Обрезает кадр строго до `L2 + L3 + L4` (`0` байт L7) и помещает в кольцо.
    pub fn push_frame(&mut self, frame: &[u8], now_sec: u64) -> Result<usize, ParseError> {
        self.evict_expired(now_sec);
        let slice = compute_l2_l3_l4_slice(frame, HEADERS_ONLY_MAX_CAP)?;
        let clipped = frame[..slice.clamped_len].to_vec();
        let entry_len = clipped.len();

        while self.total_bytes.saturating_add(entry_len) > self.max_bytes {
            if let Some(old) = self.packets.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.headers_only.len());
            } else {
                break;
            }
        }

        self.total_bytes += entry_len;
        self.packets.push_back(CapturedHeaderPacket {
            timestamp_sec: now_sec,
            original_wire_len: u32::try_from(frame.len()).unwrap_or(u32::MAX),
            headers_only: clipped,
        });
        Ok(entry_len)
    }

    pub fn evict_expired(&mut self, now_sec: u64) {
        while let Some(front) = self.packets.front() {
            if now_sec.saturating_sub(front.timestamp_sec) > self.ttl_secs {
                if let Some(old) = self.packets.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.headers_only.len());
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
        shb_body.extend_from_slice(&1u16.to_le_bytes()); // major=1
        shb_body.extend_from_slice(&0u16.to_le_bytes()); // minor=0
        shb_body.extend_from_slice(&(-1i64).to_le_bytes()); // section len = unspecified
        push_pcapng_block(&mut out, 0x0A0D_0D0A, &shb_body);

        // 2. Interface Description Block (0x00000001): LinkType Ethernet (1), SnapLen=128
        let mut idb_body = Vec::new();
        idb_body.extend_from_slice(&1u16.to_le_bytes()); // LINKTYPE_ETHERNET
        idb_body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        idb_body
            .extend_from_slice(&(u32::try_from(HEADERS_ONLY_MAX_CAP).unwrap_or(128)).to_le_bytes());
        push_pcapng_block(&mut out, 0x0000_0001, &idb_body);

        // 3. Enhanced Packet Block (0x00000006)
        for pkt in &self.packets {
            let mut epb = Vec::new();
            epb.extend_from_slice(&0u32.to_le_bytes()); // interface_id = 0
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

fn push_pcapng_block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
    let total_len = 12 + body.len();
    let len_u32 = u32::try_from(total_len).unwrap_or(12);
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&len_u32.to_le_bytes());
}
