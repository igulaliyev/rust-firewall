//! Ограниченная (`<= 64 МиБ`) LRU-таблица ресборки handshake по `ct_id` / 5-tuple (`IPS-01`):
//! - максимум `12288 Б` и `12` пакетов на поток (защита от OOM);
//! - защита от TTL-evasion (`IP TTL / IPv6 HopLimit < min_transit_ttl` -> немедленный `DROP`);
//! - защита от TCP overlap evasion (перекрывающийся сегмент с несовпадающими байтами -> немедленный `DROP`);
//! - per-source rate-limiter для дешифрования `QUIC Initial` (защита от UDP CPU DoS).

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

/// Жёсткий потолок RAM таблицы ресборки handshake (`64 МиБ`).
pub const MAX_REASSEMBLY_RAM_BYTES: usize = 64 * 1024 * 1024;
/// Максимум байт handshake на направление (`12288 Б`).
pub const MAX_HANDSHAKE_BYTES: usize = 12_288;
/// Максимум пакетов handshake на направление (`12`).
pub const MAX_HANDSHAKE_PACKETS: u8 = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowTrackKey {
    pub ct_id: u32,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvasionViolation {
    LowTransitTtl { ttl: u8, min_required: u8 },
    TcpOverlapMismatch { offset: usize },
    HandshakeSizeOverflow,
}

#[derive(Clone, Debug, Default)]
pub struct DirectionStream {
    base_seq: Option<u32>,
    buf: Vec<u8>,
    written_mask: Vec<bool>,
    packets_seen: u8,
}

impl DirectionStream {
    pub fn push_tcp_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
    ) -> Result<&[u8], EvasionViolation> {
        self.packets_seen = self.packets_seen.saturating_add(1);
        if payload.is_empty() {
            return Ok(&self.buf);
        }
        let base = *self.base_seq.get_or_insert(seq);
        let rel = seq.wrapping_sub(base) as usize;
        if rel > MAX_HANDSHAKE_BYTES || rel.saturating_add(payload.len()) > MAX_HANDSHAKE_BYTES {
            return Err(EvasionViolation::HandshakeSizeOverflow);
        }
        let end = rel + payload.len();
        if end > self.buf.len() {
            self.buf.resize(end, 0);
            self.written_mask.resize(end, false);
        }
        for (i, &b) in payload.iter().enumerate() {
            let idx = rel + i;
            if self.written_mask[idx] && self.buf[idx] != b {
                return Err(EvasionViolation::TcpOverlapMismatch { offset: idx });
            }
            self.buf[idx] = b;
            self.written_mask[idx] = true;
        }
        Ok(&self.buf)
    }

    #[must_use]
    pub fn contiguous_prefix(&self) -> &[u8] {
        let len = self
            .written_mask
            .iter()
            .take_while(|&&written| written)
            .count();
        &self.buf[..len]
    }

    #[must_use]
    pub const fn packets_seen(&self) -> u8 {
        self.packets_seen
    }

    pub fn clear_buffers(&mut self) {
        self.buf.clear();
        self.buf.shrink_to_fit();
        self.written_mask.clear();
        self.written_mask.shrink_to_fit();
    }

    #[must_use]
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.buf.capacity() + self.written_mask.capacity() + std::mem::size_of::<Self>()
    }
}

#[derive(Clone, Debug, Default)]
pub struct FlowHandshakeState {
    pub c2s: DirectionStream,
    pub s2c: DirectionStream,
    pub client_hello_validated: bool,
    pub server_hello_validated: bool,
    /// Поток завершил рукопожатие в режиме `allow_no_bypass` (после-handshake данные пропускаются без ресборки).
    pub inspection_completed: bool,
    /// Поток нарушил инвариант ресборки/evasion и навсегда заблокирован до закрытия conntrack.
    pub dropped_permanently: bool,
    pub client_offered_alpns: Vec<String>,
    pub quic_client_buf: Vec<u8>,
    pub negotiated_alpn: Option<String>,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub ja4s: Option<String>,
    pub ja4x: Option<String>,
    pub last_seen_unix: u64,
}

impl FlowHandshakeState {
    #[must_use]
    pub(crate) fn accounted_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.c2s.accounted_bytes()
            + self.s2c.accounted_bytes()
            + self.quic_client_buf.capacity()
            + self
                .client_offered_alpns
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + self.negotiated_alpn.as_ref().map_or(0, String::capacity)
            + self.sni.as_ref().map_or(0, String::capacity)
    }
}

/// Ограниченная по памяти LRU-таблица состояний рукопожатий.
pub struct HandshakeReassemblyTable {
    max_ram_bytes: usize,
    min_transit_ttl: u8,
    total_bytes: usize,
    entries: BTreeMap<FlowTrackKey, FlowHandshakeState>,
    lru_order: VecDeque<FlowTrackKey>,
}

impl HandshakeReassemblyTable {
    #[must_use]
    pub fn new(max_ram_bytes: usize, min_transit_ttl: u8) -> Self {
        Self {
            max_ram_bytes: max_ram_bytes.clamp(64 * 1024, MAX_REASSEMBLY_RAM_BYTES),
            min_transit_ttl: min_transit_ttl.max(1),
            total_bytes: 0,
            entries: BTreeMap::new(),
            lru_order: VecDeque::new(),
        }
    }

    /// Проверяет минимальный `TTL / HopLimit` транзитного пакета во время handshake.
    pub fn check_transit_ttl(&self, ttl: u8) -> Result<(), EvasionViolation> {
        if ttl < self.min_transit_ttl {
            return Err(EvasionViolation::LowTransitTtl {
                ttl,
                min_required: self.min_transit_ttl,
            });
        }
        Ok(())
    }

    /// Возвращает изменяемую ссылку на состояние потока (создаёт новую запись с LRU-вытеснением).
    pub fn get_or_insert(&mut self, key: FlowTrackKey, now_unix: u64) -> &mut FlowHandshakeState {
        if !self.entries.contains_key(&key) {
            self.evict_if_needed(std::mem::size_of::<FlowHandshakeState>() + 2048);
            let st = FlowHandshakeState {
                last_seen_unix: now_unix,
                ..Default::default()
            };
            self.total_bytes = self.total_bytes.saturating_add(st.accounted_bytes());
            self.entries.insert(key, st);
            self.lru_order.push_back(key);
        }
        if let Some(st) = self.entries.get_mut(&key) {
            st.last_seen_unix = now_unix;
        }
        // Гарантированно присутствует после вставки выше
        self.entries.entry(key).or_default()
    }

    /// Пересчитывает точный бюджет памяти `total_bytes` после мутации буферов потока и при превышении
    /// потолка `max_ram_bytes` вытесняет старейшие потоки LRU (кроме `protect_key`).
    pub fn account_delta_and_evict(
        &mut self,
        protect_key: &FlowTrackKey,
        old_bytes: usize,
        new_bytes: usize,
    ) {
        if new_bytes >= old_bytes {
            self.total_bytes = self.total_bytes.saturating_add(new_bytes - old_bytes);
        } else {
            self.total_bytes = self.total_bytes.saturating_sub(old_bytes - new_bytes);
        }
        while self.total_bytes > self.max_ram_bytes {
            let Some(oldest) = self.lru_order.pop_front() else {
                break;
            };
            if &oldest == protect_key {
                self.lru_order.push_back(oldest);
                if self.entries.len() <= 1 {
                    break;
                }
                continue;
            }
            if let Some(old) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
            }
        }
    }

    pub fn remove(&mut self, key: &FlowTrackKey) {
        if let Some(old) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
            self.lru_order.retain(|k| k != key);
        }
    }

    #[must_use]
    pub fn active_flows(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        self.total_bytes
    }

    fn evict_if_needed(&mut self, incoming_bytes: usize) {
        while self.total_bytes.saturating_add(incoming_bytes) > self.max_ram_bytes {
            let Some(oldest) = self.lru_order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
            }
        }
    }
}

/// Защита от UDP CPU DoS при дешифровании `QUIC Initial` (ограниченная таблица бакетов по `src_ip`).
pub struct QuicInitialRateLimiter {
    max_per_sec: u32,
    max_tracked_ips: usize,
    buckets: BTreeMap<IpAddr, (u64, u32)>,
}

impl QuicInitialRateLimiter {
    #[must_use]
    pub fn new(max_per_sec: u32, max_tracked_ips: usize) -> Self {
        Self {
            max_per_sec: max_per_sec.max(1),
            max_tracked_ips: max_tracked_ips.max(64),
            buckets: BTreeMap::new(),
        }
    }

    /// Возвращает `true`, если пакет допущен к дешифрованию QUIC Initial, и `false` при превышении квоты.
    pub fn allow(&mut self, src_ip: IpAddr, now_unix: u64) -> bool {
        if self.buckets.len() >= self.max_tracked_ips && !self.buckets.contains_key(&src_ip) {
            self.buckets.retain(|_, (sec, _)| *sec == now_unix);
            if self.buckets.len() >= self.max_tracked_ips
                && let Some(&first_ip) = self.buckets.keys().next()
            {
                self.buckets.remove(&first_ip);
            }
        }
        let entry = self.buckets.entry(src_ip).or_insert((now_unix, 0));
        if entry.0 != now_unix {
            *entry = (now_unix, 1);
            true
        } else if entry.1 < self.max_per_sec {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}
