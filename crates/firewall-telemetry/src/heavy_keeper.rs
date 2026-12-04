//! `HeavyKeeper Top-K` в RAM (`<= 48 МиБ`, `Zero-Disk-Write`) для мгновенного мониторинга
//! топовых источников/назначений/SNI/правил без SQLite и без записи на SSD/eMMC.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crc32c::crc32c;

/// Жёсткий потолок оперативной памяти для всех структур `HeavyKeeper` (`48 МиБ`).
pub const MAX_HEAVY_KEEPER_RAM_BYTES: usize = 48 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
struct HkBucket {
    fingerprint: u32,
    count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopKItem {
    pub key: String,
    pub count: u64,
}

/// Детерминированный `HeavyKeeper` скетч (фиксированная матрица `depth x width` + ограниченный Top-K).
pub struct HeavyKeeperTopK {
    depth: usize,
    width: usize,
    k: usize,
    table: Vec<HkBucket>,
    top_k: BTreeMap<String, u64>,
    rng_state: u64,
}

impl HeavyKeeperTopK {
    /// Создаёт `HeavyKeeper` с проверкой жёсткого лимита памяти `<= 48 МиБ`.
    #[must_use]
    pub fn new(depth: usize, width: usize, k: usize) -> Self {
        let d = depth.clamp(2, 6);
        let max_buckets = (MAX_HEAVY_KEEPER_RAM_BYTES / 2) / std::mem::size_of::<HkBucket>();
        let w = width.clamp(64, (max_buckets / d).max(64));
        let k_clamped = k.clamp(1, 512);
        Self {
            depth: d,
            width: w,
            k: k_clamped,
            table: vec![HkBucket::default(); d * w],
            top_k: BTreeMap::new(),
            rng_state: 0x9E37_79B9_7F4A_7C15,
        }
    }

    #[must_use]
    pub fn estimated_ram_bytes(&self) -> usize {
        let table_bytes = self.table.capacity() * std::mem::size_of::<HkBucket>();
        let top_bytes: usize = self
            .top_k
            .keys()
            .map(|s| s.capacity() + std::mem::size_of::<String>() + 16)
            .sum();
        table_bytes + top_bytes
    }

    /// Регистрирует `weight` единиц (пакетов или байт) для ключа `key` строго в RAM.
    pub fn observe(&mut self, key: &str, weight: u64) {
        if key.is_empty() || weight == 0 {
            return;
        }
        let kb = key.as_bytes();
        let fp = crc32c(kb);
        let mut max_est = 0u64;

        for row in 0..self.depth {
            let h = row_hash(row as u32, kb);
            let col = (h as usize) % self.width;
            let idx = row * self.width + col;

            if self.table[idx].count == 0 {
                self.table[idx].fingerprint = fp;
                self.table[idx].count = weight;
                max_est = max_est.max(weight);
            } else if self.table[idx].fingerprint == fp {
                self.table[idx].count = self.table[idx].count.saturating_add(weight);
                max_est = max_est.max(self.table[idx].count);
            } else {
                // Экспоненциальное затухание коллизии (`b = 1.08`): чем меньше count, тем вероятнее вытеснение
                let c = self.table[idx].count;
                let decay_denom = 1u64.saturating_add(c / 4);
                let rnd = self.next_u64() % decay_denom;
                if rnd == 0 {
                    let dec = weight.min(c);
                    self.table[idx].count = c.saturating_sub(dec);
                    if self.table[idx].count == 0 {
                        self.table[idx].fingerprint = fp;
                        self.table[idx].count = weight;
                        max_est = max_est.max(weight);
                    }
                }
            }
        }

        if let Some(existing) = self.top_k.get_mut(key) {
            if max_est > 0 {
                *existing = max_est;
            }
            return;
        }
        if self.top_k.len() < self.k {
            self.top_k.insert(key.to_owned(), max_est);
            return;
        }
        if let Some((min_key, min_val)) = self
            .top_k
            .iter()
            .min_by_key(|&(_, &v)| v)
            .map(|(k, &v)| (k.clone(), v))
            && max_est > min_val
        {
            self.top_k.remove(&min_key);
            self.top_k.insert(key.to_owned(), max_est);
        }
    }

    /// Возвращает отсортированный по убыванию Top-K срез.
    #[must_use]
    pub fn top_items(&self) -> Vec<TopKItem> {
        let mut items: Vec<TopKItem> = self
            .top_k
            .iter()
            .map(|(k, &v)| TopKItem {
                key: k.clone(),
                count: v,
            })
            .collect();
        items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        items
    }

    fn next_u64(&mut self) -> u64 {
        // Xorshift64* (детерминированный быстрый PRNG без внешних зависимостей)
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn row_hash(row: u32, key: &[u8]) -> u32 {
    // Без кучных аллокаций: независимый per-row хеш FNV-1a + Murmur3 avalanche
    let mut h: u32 = 0x811C_9DC5u32 ^ row.wrapping_mul(0x9E37_79B9);
    for &b in key {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h ^ (h >> 16)
}
