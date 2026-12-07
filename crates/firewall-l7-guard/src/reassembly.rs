//! Ограниченная (`<= 64 МиБ`) LRU-таблица ресборки handshake по `ct_id` / 5-tuple (`IPS-01`):
//! - максимум `12288 Б` и `12` пакетов на поток (защита от OOM);
//! - защита от TTL-evasion (`IP TTL / IPv6 HopLimit < min_transit_ttl` -> немедленный `DROP`);
//! - защита от TCP overlap evasion (перекрывающийся сегмент с несовпадающими байтами -> немедленный `DROP`);
//! - per-source rate-limiter для дешифрования `QUIC Initial` (защита от UDP CPU DoS).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// Жёсткий потолок RAM таблицы ресборки handshake (`64 МиБ`).
pub const MAX_REASSEMBLY_RAM_BYTES: usize = 64 * 1024 * 1024;
/// Максимум байт handshake на направление (`12288 Б`).
pub const MAX_HANDSHAKE_BYTES: usize = 12_288;
/// Максимум пакетов handshake на направление (`12`).
pub const MAX_HANDSHAKE_PACKETS: u8 = 12;
/// TTL незавершённого рукопожатия Tier 1 (секунды), после которого зависшая запись вытесняется.
pub const STALE_HANDSHAKE_TTL_SECS: u64 = 30;
/// TTL терминальных записей Tier 0 (`bypass_granted`) и Tier 2 (`dropped_permanently`) в секундах.
pub const TERMINAL_FLOW_TTL_SECS: u64 = 60;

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
    /// Компактная битовая маска записанных байт (1 бит на байт -> <= 1536 Б вместо 12–24 КиБ).
    written_bits: Vec<u64>,
    /// Инкрементально поддерживаемая длина непрерывного префикса от смещения 0 (`O(1)` чтение).
    contiguous_len: usize,
    packets_seen: u8,
}

impl DirectionStream {
    pub fn push_tcp_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
    ) -> Result<&[u8], EvasionViolation> {
        if payload.is_empty() {
            return Ok(&self.buf);
        }
        self.packets_seen = self.packets_seen.saturating_add(1);
        if self.packets_seen > MAX_HANDSHAKE_PACKETS {
            return Err(EvasionViolation::HandshakeSizeOverflow);
        }
        let base = *self.base_seq.get_or_insert(seq);
        let rel = seq.wrapping_sub(base) as usize;
        self.write_at(rel, payload)
    }

    /// Вставляет расшифрованный `QUIC CRYPTO` фрейм по абсолютному смещению `offset`
    /// (поддерживает внеочередные многопакетные PQC `X25519MLKEM768` Initial с общим лимитом `12288 Б` / `12` пакетов).
    pub fn push_crypto_frame(
        &mut self,
        offset: usize,
        data: &[u8],
    ) -> Result<&[u8], EvasionViolation> {
        self.packets_seen = self.packets_seen.saturating_add(1);
        if self.packets_seen > MAX_HANDSHAKE_PACKETS {
            return Err(EvasionViolation::HandshakeSizeOverflow);
        }
        if self.base_seq.is_none() {
            self.base_seq = Some(0);
        }
        if data.is_empty() {
            return Ok(self.contiguous_prefix());
        }
        self.write_at(offset, data)?;
        Ok(self.contiguous_prefix())
    }

    fn write_at(&mut self, rel: usize, payload: &[u8]) -> Result<&[u8], EvasionViolation> {
        if rel > MAX_HANDSHAKE_BYTES || rel.saturating_add(payload.len()) > MAX_HANDSHAKE_BYTES {
            return Err(EvasionViolation::HandshakeSizeOverflow);
        }
        if payload.is_empty() {
            return Ok(&self.buf);
        }
        let end = rel + payload.len();
        let old_len = self.buf.len();
        if end > old_len {
            self.buf.resize(end, 0);
            let words_needed = end.div_ceil(64);
            if words_needed > self.written_bits.len() {
                self.written_bits.resize(words_needed, 0);
            }
        }
        if rel >= old_len {
            // Быстрый путь без перекрытий: копирование среза и пословная установка битов.
            self.buf[rel..end].copy_from_slice(payload);
            Self::set_bits_range(&mut self.written_bits, rel, end);
            if rel == self.contiguous_len {
                self.contiguous_len = end;
            }
        } else {
            for (i, &b) in payload.iter().enumerate() {
                let idx = rel + i;
                let word_idx = idx / 64;
                let bit_mask = 1u64 << (idx % 64);
                if (self.written_bits[word_idx] & bit_mask) != 0 && self.buf[idx] != b {
                    return Err(EvasionViolation::TcpOverlapMismatch { offset: idx });
                }
                self.buf[idx] = b;
                self.written_bits[word_idx] |= bit_mask;
            }
            if rel <= self.contiguous_len && end > self.contiguous_len {
                self.advance_contiguous_len();
            }
        }
        Ok(&self.buf)
    }

    #[inline]
    fn set_bits_range(words: &mut [u64], start: usize, end: usize) {
        if start >= end {
            return;
        }
        let first_word = start / 64;
        let last_word = (end - 1) / 64;
        let start_bit = start % 64;
        let end_bit = ((end - 1) % 64) + 1;
        if first_word == last_word {
            let mask = if end_bit == 64 {
                u64::MAX << start_bit
            } else {
                ((1u64 << end_bit) - 1) & (u64::MAX << start_bit)
            };
            words[first_word] |= mask;
            return;
        }
        words[first_word] |= u64::MAX << start_bit;
        for w in &mut words[(first_word + 1)..last_word] {
            *w = u64::MAX;
        }
        let tail_mask = if end_bit == 64 {
            u64::MAX
        } else {
            (1u64 << end_bit) - 1
        };
        words[last_word] |= tail_mask;
    }

    #[inline]
    fn advance_contiguous_len(&mut self) {
        let mut word_idx = self.contiguous_len / 64;
        while word_idx < self.written_bits.len() {
            let word = self.written_bits[word_idx];
            if word == u64::MAX {
                word_idx += 1;
                self.contiguous_len = (word_idx * 64).min(self.buf.len());
            } else {
                self.contiguous_len =
                    (word_idx * 64 + word.trailing_ones() as usize).min(self.buf.len());
                return;
            }
        }
        self.contiguous_len = self.contiguous_len.min(self.buf.len());
    }

    #[must_use]
    pub fn contiguous_prefix(&self) -> &[u8] {
        &self.buf[..self.contiguous_len.min(self.buf.len())]
    }

    #[must_use]
    pub const fn packets_seen(&self) -> u8 {
        self.packets_seen
    }

    pub fn clear_buffers(&mut self) {
        self.buf.clear();
        self.buf.shrink_to_fit();
        self.written_bits.clear();
        self.written_bits.shrink_to_fit();
        self.contiguous_len = 0;
    }

    #[must_use]
    pub(crate) fn accounted_bytes(&self) -> usize {
        self.buf.capacity()
            + self.written_bits.capacity() * std::mem::size_of::<u64>()
            + std::mem::size_of::<Self>()
    }
}

#[derive(Clone, Debug, Default)]
pub struct FlowHandshakeState {
    pub c2s: DirectionStream,
    pub s2c: DirectionStream,
    pub client_hello_validated: bool,
    pub server_hello_validated: bool,
    /// Поток завершил рукопожатие (после-handshake данные пропускаются без ресборки).
    pub inspection_completed: bool,
    /// `true`, если для завершённого потока ядру выдан `MARK_IPS_BYPASS` (Tier 0 — вытесняется первым).
    pub bypass_granted: bool,
    /// Поток нарушил инвариант ресборки/evasion и навсегда заблокирован до закрытия conntrack (Tier 2).
    pub dropped_permanently: bool,
    pub client_offered_alpns: Vec<String>,
    pub quic_initial_dcid: Option<Vec<u8>>,
    /// `true`, если поток уже прошёл один серверный пакет `QUIC Retry` (RFC 9000 §17.2.5.2 допускает не более одного).
    pub quic_retry_processed: bool,
    /// Число C2S UDP-пакетов после валидации `ClientHello` до прихода `ServerHello` (защита от односторонней эксфильтрации).
    pub post_ch_c2s_packets: u16,
    /// Число C2S UDP-байт после валидации `ClientHello` до прихода `ServerHello`.
    pub post_ch_c2s_bytes: u32,
    pub negotiated_alpn: Option<String>,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub ja4s: Option<String>,
    pub ja4x: Option<String>,
    pub last_seen_unix: u64,
    pub(crate) last_access_tick: u64,
    pub(crate) last_accounted_dropped_bytes: usize,
}

impl FlowHandshakeState {
    /// Сжимает запись после перехода в терминальное состояние (`dropped_permanently` или `inspection_completed`),
    /// освобождая буферы ресборки и строковые метаданные (снижает след в RAM до ~200 Б/поток).
    pub fn compact_for_terminal(&mut self) {
        self.c2s.clear_buffers();
        self.s2c.clear_buffers();
        self.quic_initial_dcid = None;
        self.client_offered_alpns.clear();
        self.client_offered_alpns.shrink_to_fit();
        self.negotiated_alpn = None;
        self.sni = None;
        self.ja4 = None;
        self.ja4s = None;
        self.ja4x = None;
    }

    #[must_use]
    pub(crate) fn eviction_tier(&self) -> u8 {
        if self.inspection_completed && self.bypass_granted {
            // Tier 0: поток уже переведён на kernel MARK_IPS_BYPASS и больше не придёт в NFQUEUE
            0
        } else if !self.inspection_completed && !self.dropped_permanently {
            // Tier 1: незавершённое рукопожатие — вытесняется по истинному LRU при давлении RAM
            1
        } else if self.dropped_permanently {
            // Tier 2: `dropped_permanently` — защищён от флуда Tier 0/1, но не может вытеснять активные Tier 3!
            2
        } else {
            // Tier 3 (высший приоритет): активные `allow_no_bypass` (например LDAPS:636 / `force_no_fastpath`),
            // не вытесняются флудом однопакетных `dropped_permanently` потоков Tier 2!
            3
        }
    }

    #[must_use]
    pub(crate) fn accounted_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.c2s.accounted_bytes()
            + self.s2c.accounted_bytes()
            + self.quic_initial_dcid.as_ref().map_or(0, Vec::capacity)
            + self
                .client_offered_alpns
                .iter()
                .map(String::capacity)
                .sum::<usize>()
            + self.negotiated_alpn.as_ref().map_or(0, String::capacity)
            + self.sni.as_ref().map_or(0, String::capacity)
            + self.ja4.as_ref().map_or(0, String::capacity)
            + self.ja4s.as_ref().map_or(0, String::capacity)
            + self.ja4x.as_ref().map_or(0, String::capacity)
    }
}

/// Ограниченная по памяти 4-уровневая LRU-таблица состояний рукопожатий:
/// - Tier 0 (`bypass_granted`) вытесняется первым;
/// - Tier 1 (незавершённые handshake) вытесняются по истинному LRU;
/// - Tier 2 (`dropped_permanently`) защищён от флуда Tier 0/1;
/// - Tier 3 (`allow_no_bypass`) защищён от флуда Tier 0/1/2!
pub struct HandshakeReassemblyTable {
    max_ram_bytes: usize,
    min_transit_ttl: u8,
    total_bytes: usize,
    dropped_bytes: usize,
    access_clock: u64,
    entries: BTreeMap<FlowTrackKey, FlowHandshakeState>,
    /// Индекс вытеснения `(tier, last_access_tick, key)` — O(log N) истинный LRU с приоритетом уровней!
    evict_index: BTreeSet<(u8, u64, FlowTrackKey)>,
}

impl HandshakeReassemblyTable {
    #[must_use]
    pub fn new(max_ram_bytes: usize, min_transit_ttl: u8) -> Self {
        Self {
            max_ram_bytes: max_ram_bytes.clamp(64 * 1024, MAX_REASSEMBLY_RAM_BYTES),
            min_transit_ttl: min_transit_ttl.max(1),
            total_bytes: 0,
            dropped_bytes: 0,
            access_clock: 0,
            entries: BTreeMap::new(),
            evict_index: BTreeSet::new(),
        }
    }

    #[inline]
    fn min_flow_key() -> FlowTrackKey {
        FlowTrackKey {
            ct_id: 0,
            src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 0,
            proto: 0,
        }
    }

    #[inline]
    const fn max_dropped_bytes(&self) -> usize {
        let q = self.max_ram_bytes / 4;
        if q < 4096 { 4096 } else { q }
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

    /// Лениво (за O(log N)) удаляет просроченные по `last_seen_unix` записи в голове Tier 0/1/2.
    fn evict_expired_sample(&mut self, now_unix: u64, protect_key: Option<&FlowTrackKey>) {
        let min_k = Self::min_flow_key();
        let mut expired: Vec<(u8, u64, FlowTrackKey)> = Vec::new();
        for (tier, ttl) in [
            (0u8, TERMINAL_FLOW_TTL_SECS),
            (1u8, STALE_HANDSHAKE_TTL_SECS),
            (2u8, TERMINAL_FLOW_TTL_SECS),
        ] {
            for &item in self
                .evict_index
                .range((tier, 0, min_k)..(tier + 1, 0, min_k))
                .take(2)
            {
                if protect_key.is_some_and(|pk| *pk == item.2) {
                    continue;
                }
                if let Some(st) = self.entries.get(&item.2)
                    && now_unix > st.last_seen_unix
                    && now_unix.saturating_sub(st.last_seen_unix) > ttl
                {
                    expired.push(item);
                }
            }
        }
        for item in expired {
            self.evict_index.remove(&item);
            if let Some(old) = self.entries.remove(&item.2) {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
                self.dropped_bytes = self
                    .dropped_bytes
                    .saturating_sub(old.last_accounted_dropped_bytes);
            }
        }
    }

    /// Возвращает изменяемую ссылку на состояние потока (обновляя истинный LRU-счётчик).
    pub fn get_or_insert(&mut self, key: FlowTrackKey, now_unix: u64) -> &mut FlowHandshakeState {
        self.evict_expired_sample(now_unix, Some(&key));
        self.access_clock = self.access_clock.wrapping_add(1).max(1);
        let tick = self.access_clock;
        if !self.entries.contains_key(&key) {
            self.evict_tier2_if_over_quota(None);
            self.evict_if_needed(std::mem::size_of::<FlowHandshakeState>() + 2048, None);
            let st = FlowHandshakeState {
                last_seen_unix: now_unix,
                last_access_tick: tick,
                ..Default::default()
            };
            let tier = st.eviction_tier();
            self.total_bytes = self.total_bytes.saturating_add(st.accounted_bytes());
            self.entries.insert(key, st);
            self.evict_index.insert((tier, tick, key));
        } else if let Some(st) = self.entries.get_mut(&key) {
            let old_tier = st.eviction_tier();
            let old_tick = st.last_access_tick;
            self.evict_index.remove(&(old_tier, old_tick, key));
            if !st.dropped_permanently {
                st.last_seen_unix = now_unix;
            }
            st.last_access_tick = tick;
            self.evict_index.insert((old_tier, tick, key));
        }
        // Гарантированно присутствует после вставки/обновления выше
        self.entries.entry(key).or_default()
    }

    /// Пересчитывает точный бюджет памяти `total_bytes`, квоту Tier 2 (`<= 25%` RAM) и tier-индекс
    /// после мутации состояния потока, гарантируя, что флуд `dropped_permanently` не вытесняет живые рукопожатия!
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
        if let Some(st) = self.entries.get_mut(protect_key) {
            let new_dropped = if st.dropped_permanently { new_bytes } else { 0 };
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_sub(st.last_accounted_dropped_bytes)
                .saturating_add(new_dropped);
            st.last_accounted_dropped_bytes = new_dropped;

            let tick = st.last_access_tick;
            for t in 0..=3u8 {
                self.evict_index.remove(&(t, tick, *protect_key));
            }
            self.evict_index
                .insert((st.eviction_tier(), tick, *protect_key));
        }
        self.evict_tier2_if_over_quota(Some(protect_key));
        self.evict_if_needed(0, Some(protect_key));
    }

    pub fn remove(&mut self, key: &FlowTrackKey) {
        if let Some(old) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_sub(old.last_accounted_dropped_bytes);
            for t in 0..=3u8 {
                self.evict_index.remove(&(t, old.last_access_tick, *key));
            }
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

    #[must_use]
    pub fn dropped_tier_bytes(&self) -> usize {
        self.dropped_bytes
    }

    fn evict_tier2_if_over_quota(&mut self, protect_key: Option<&FlowTrackKey>) {
        let cap = self.max_dropped_bytes();
        let min_k = Self::min_flow_key();
        while self.dropped_bytes > cap {
            let victim = self
                .evict_index
                .range((2, 0, min_k)..(3, 0, min_k))
                .find(|&&(_, _, k)| protect_key.is_none_or(|pk| k != *pk))
                .copied();
            let Some(item) = victim else {
                break;
            };
            self.evict_index.remove(&item);
            if let Some(old) = self.entries.remove(&item.2) {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
                self.dropped_bytes = self
                    .dropped_bytes
                    .saturating_sub(old.last_accounted_dropped_bytes);
            }
        }
    }

    fn evict_if_needed(&mut self, incoming_bytes: usize, protect_key: Option<&FlowTrackKey>) {
        while self.total_bytes.saturating_add(incoming_bytes) > self.max_ram_bytes {
            let victim = self
                .evict_index
                .iter()
                .find(|&(_, _, k)| protect_key.is_none_or(|pk| k != pk))
                .copied();
            let Some(item) = victim else {
                break;
            };
            self.evict_index.remove(&item);
            if let Some(old) = self.entries.remove(&item.2) {
                self.total_bytes = self.total_bytes.saturating_sub(old.accounted_bytes());
                self.dropped_bytes = self
                    .dropped_bytes
                    .saturating_sub(old.last_accounted_dropped_bytes);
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
