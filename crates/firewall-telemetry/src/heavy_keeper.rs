//! `HeavyKeeper Top-K` в RAM (`<= 48 МиБ`, `Zero-Disk-Write`) для мгновенного мониторинга
//! топовых источников/назначений/SNI/правил без SQLite и без записи на SSD/eMMC.
//!
//! Защищён от алгоритмических DoS-коллизий с помощью ключевого `SipHash-1-3` (CSPRNG-ключ `aws-lc-rs`)
//! и поддерживает `O(1)` быстрое отсечение + `O(log K)` обновление через индексированную бинарную min-heap.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use serde::{Deserialize, Serialize};

/// Жёсткий потолок оперативной памяти для всех структур `HeavyKeeper` (`48 МиБ`).
pub const MAX_HEAVY_KEEPER_RAM_BYTES: usize = 48 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
struct HkBucket {
    /// 64-битный ключевой SipHash-1-3 отпечаток (тот же размер структуры 16 Б, что и `u32 + pad + u64`).
    fingerprint: u64,
    count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopKItem {
    pub key: String,
    pub count: u64,
}

#[derive(Clone, Copy, Debug)]
struct Sip13BuildHasher {
    k0: u64,
    k1: u64,
}

struct Sip13StreamHasher {
    k0: u64,
    k1: u64,
    buf: Vec<u8>,
}

impl Hasher for Sip13StreamHasher {
    fn finish(&self) -> u64 {
        siphash13(self.k0, self.k1, &self.buf)
    }

    fn write(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }
}

impl BuildHasher for Sip13BuildHasher {
    type Hasher = Sip13StreamHasher;

    fn build_hasher(&self) -> Self::Hasher {
        Sip13StreamHasher {
            k0: self.k0,
            k1: self.k1,
            buf: Vec::with_capacity(64),
        }
    }
}

/// Защищённый от коллизий `HeavyKeeper` скетч (`SipHash-1-3` + индексированная min-heap).
pub struct HeavyKeeperTopK {
    depth: usize,
    width: usize,
    k: usize,
    table: Vec<HkBucket>,
    /// Индексированная бинарная min-heap (корень `heap[0]` — минимальный элемент Top-K).
    heap: Vec<TopKItem>,
    index_by_key: HashMap<String, usize, Sip13BuildHasher>,
    row_k0: u64,
    row_k1: u64,
    fp_k0: u64,
    fp_k1: u64,
    rng_state: u64,
}

impl HeavyKeeperTopK {
    /// Создаёт `HeavyKeeper` со случайными CSPRNG-ключами `SipHash-1-3` и проверкой лимита `<= 48 МиБ`.
    #[must_use]
    pub fn new(depth: usize, width: usize, k: usize) -> Self {
        let d = depth.clamp(2, 6);
        let max_buckets = (MAX_HEAVY_KEEPER_RAM_BYTES / 2) / std::mem::size_of::<HkBucket>();
        let w = width.clamp(64, (max_buckets / d).max(64));
        let k_clamped = k.clamp(1, 512);

        let mut seed = [0u8; 40];
        if aws_lc_rs::rand::fill(&mut seed).is_err() {
            seed[0..8].copy_from_slice(&0x243F_6A88_85A3_08D3u64.to_le_bytes());
            seed[8..16].copy_from_slice(&0x1319_8A2E_0370_7344u64.to_le_bytes());
            seed[16..24].copy_from_slice(&0xA409_3822_299F_31D0u64.to_le_bytes());
            seed[24..32].copy_from_slice(&0x082E_FA98_EC4E_6C89u64.to_le_bytes());
            seed[32..40].copy_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());
        }
        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                seed[off],
                seed[off + 1],
                seed[off + 2],
                seed[off + 3],
                seed[off + 4],
                seed[off + 5],
                seed[off + 6],
                seed[off + 7],
            ])
        };
        let row_k0 = read_u64(0);
        let row_k1 = read_u64(8);
        let fp_k0 = read_u64(16);
        let fp_k1 = read_u64(24);
        let mut rng_state = read_u64(32);
        if rng_state == 0 {
            rng_state = 0x9E37_79B9_7F4A_7C15;
        }
        let map_hasher = Sip13BuildHasher {
            k0: row_k0 ^ 0x517C_C1B7_2722_0A95,
            k1: row_k1 ^ 0x9E37_79B9_7F4A_7C15,
        };

        Self {
            depth: d,
            width: w,
            k: k_clamped,
            table: vec![HkBucket::default(); d * w],
            heap: Vec::with_capacity(k_clamped),
            index_by_key: HashMap::with_capacity_and_hasher(k_clamped, map_hasher),
            row_k0,
            row_k1,
            fp_k0,
            fp_k1,
            rng_state,
        }
    }

    #[must_use]
    pub fn estimated_ram_bytes(&self) -> usize {
        let table_bytes = self.table.capacity() * std::mem::size_of::<HkBucket>();
        let heap_bytes: usize = self.heap.capacity() * std::mem::size_of::<TopKItem>()
            + self
                .heap
                .iter()
                .map(|item| item.key.capacity().saturating_mul(2) + 24)
                .sum::<usize>();
        table_bytes + heap_bytes
    }

    /// Регистрирует `weight` единиц (пакетов или байт) для ключа `key` строго в RAM (`O(depth + log K)`).
    pub fn observe(&mut self, key: &str, weight: u64) {
        if key.is_empty() || weight == 0 {
            return;
        }
        let kb = key.as_bytes();
        let fp = siphash13(self.fp_k0, self.fp_k1, kb);
        let mut max_est = 0u64;

        for row in 0..self.depth {
            let rk0 = self
                .row_k0
                .wrapping_add((row as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let rk1 = self
                .row_k1
                .wrapping_add((row as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let h = siphash13(rk0, rk1, kb);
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
                // Экспоненциальное затухание коллизии: чем меньше count, тем вероятнее вытеснение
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

        if let Some(&pos) = self.index_by_key.get(key) {
            if max_est > 0 {
                let old = self.heap[pos].count;
                self.heap[pos].count = max_est;
                if max_est < old {
                    self.sift_up(pos);
                } else if max_est > old {
                    self.sift_down(pos);
                }
            }
            return;
        }
        if self.heap.len() < self.k {
            let pos = self.heap.len();
            let owned = key.to_owned();
            self.heap.push(TopKItem {
                key: owned.clone(),
                count: max_est,
            });
            self.index_by_key.insert(owned, pos);
            self.sift_up(pos);
            return;
        }
        if let Some(root) = self.heap.first()
            && max_est > root.count
        {
            let evicted_key = self.heap[0].key.clone();
            self.index_by_key.remove(&evicted_key);
            let owned = key.to_owned();
            self.heap[0] = TopKItem {
                key: owned.clone(),
                count: max_est,
            };
            self.index_by_key.insert(owned, 0);
            self.sift_down(0);
        }
    }

    /// Возвращает отсортированный по убыванию Top-K срез.
    #[must_use]
    pub fn top_items(&self) -> Vec<TopKItem> {
        let mut items = self.heap.clone();
        items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        items
    }

    #[inline]
    fn heap_less(a: &TopKItem, b: &TopKItem) -> bool {
        // Корень min-heap — минимальный count; при равном count вытесняем лексикографически больший ключ
        a.count < b.count || (a.count == b.count && a.key > b.key)
    }

    fn swap_heap_nodes(&mut self, i: usize, j: usize) {
        self.heap.swap(i, j);
        self.index_by_key.insert(self.heap[i].key.clone(), i);
        self.index_by_key.insert(self.heap[j].key.clone(), j);
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            if Self::heap_less(&self.heap[idx], &self.heap[parent]) {
                self.swap_heap_nodes(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.heap.len();
        loop {
            let left = idx * 2 + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let smallest = if right < len && Self::heap_less(&self.heap[right], &self.heap[left]) {
                right
            } else {
                left
            };
            if Self::heap_less(&self.heap[smallest], &self.heap[idx]) {
                self.swap_heap_nodes(idx, smallest);
                idx = smallest;
            } else {
                break;
            }
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Чистая реализация RFC `SipHash-1-3` (100% safe Rust, без внешних крейтов).
#[inline]
fn siphash13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for c in chunks {
        let m = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = ((data.len() & 0xff) as u64) << 56;
    for (idx, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (idx * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash13_matches_reference_test_vector_and_min_heap_tracks_heavy_hitters() {
        // Официальный тестовый вектор SipHash-1-3 для пустого сообщения и ключа 00..0f
        let k0 = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
        let k1 = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(siphash13(k0, k1, &[]), 0xabac_0158_050f_c4dc);

        let mut hk = HeavyKeeperTopK::new(4, 256, 3);
        for i in 0..500u32 {
            hk.observe(&format!("198.51.100.{i}"), 1);
        }
        hk.observe("203.0.113.1", 500);
        hk.observe("203.0.113.2", 300);
        hk.observe("203.0.113.3", 200);
        hk.observe("203.0.113.4", 400);
        let top = hk.top_items();
        assert_eq!(top.len(), 3);
        assert_eq!(top[0].key, "203.0.113.1");
        assert_eq!(top[1].key, "203.0.113.4");
        assert_eq!(top[2].key, "203.0.113.2");
    }
}
