//! Изолированный Raw L1 DNS-кэш + `Singleflight` (`TI-04`):
//! - хранит СТРОГО сырые немутированные ответы loopback `Unbound` (без привязки к профилю VLAN/ZTNA);
//! - предотвращает утечку мутаций (`ECH strip` / `NXDOMAIN`) между разными VLAN/профилями;
//! - объединяет параллельные cache-miss запросы одного `(qname, qtype, qclass)` в единый upstream-запрос.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

pub const MAX_L1_CACHE_ENTRIES: usize = 16_384;
pub const MIN_L1_TTL_SECS: u32 = 5;
pub const MAX_L1_TTL_SECS: u32 = 3600;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsCacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_do: bool,
    pub checking_disabled: bool,
}

impl DnsCacheKey {
    fn normalized(&self) -> Self {
        Self {
            qname: self.qname.to_ascii_lowercase(),
            qtype: self.qtype,
            qclass: self.qclass,
            dnssec_do: self.dnssec_do,
            checking_disabled: self.checking_disabled,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedRawResponse {
    raw_wire: Vec<u8>,
    expires_at: Instant,
}

/// Потокобезопасный ограниченный кэш сырых DNS-ответов (быстрый `std::sync::Mutex<HashMap>`,
/// нормализация регистра QNAME для сохранения `0x20` и отсутствие async-ожиданий на горячем пути).
pub struct RawDnsL1Cache {
    max_entries: usize,
    entries: StdMutex<HashMap<DnsCacheKey, CachedRawResponse>>,
}

impl Default for RawDnsL1Cache {
    fn default() -> Self {
        Self::new(MAX_L1_CACHE_ENTRIES)
    }
}

impl RawDnsL1Cache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(64, MAX_L1_CACHE_ENTRIES),
            entries: StdMutex::new(HashMap::with_capacity(256)),
        }
    }

    pub async fn get(&self, key: &DnsCacheKey) -> Option<Vec<u8>> {
        let norm_key = key.normalized();
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if let Some(entry) = map.get(&norm_key) {
            if entry.expires_at > now {
                return Some(entry.raw_wire.clone());
            }
            map.remove(&norm_key);
        }
        None
    }

    pub async fn insert(&self, key: DnsCacheKey, raw_wire: Vec<u8>, ttl_secs: u32) {
        let norm_key = key.normalized();
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if map.len() >= self.max_entries {
            map.retain(|_, v| v.expires_at > now);
            if map.len() >= self.max_entries
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        let clamped_ttl = ttl_secs.clamp(MIN_L1_TTL_SECS, MAX_L1_TTL_SECS);
        map.insert(
            norm_key,
            CachedRawResponse {
                raw_wire,
                expires_at: now + Duration::from_secs(u64::from(clamped_ttl)),
            },
        );
    }

    pub async fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub async fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}

type InflightSender = Arc<broadcast::Sender<Result<Vec<u8>, String>>>;

struct InflightLeaderGuard<'a> {
    inflight: &'a StdMutex<HashMap<DnsCacheKey, InflightSender>>,
    key: Option<DnsCacheKey>,
}

impl Drop for InflightLeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sender) = guard.remove(&key) {
                let _ = sender.send(Err("singleflight leader cancelled".to_owned()));
            }
        }
    }
}

/// Коалесцирование параллельных upstream-запросов (`Singleflight`) на время cache-miss
/// с RAII Drop-гардой против вечного дедлока при отмене/таймауте задачи-лидера.
#[derive(Default)]
pub struct SingleflightDns {
    inflight: StdMutex<HashMap<DnsCacheKey, InflightSender>>,
}

impl SingleflightDns {
    pub async fn do_or_join<F, Fut>(&self, key: DnsCacheKey, work: F) -> Result<Vec<u8>, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
    {
        let norm_key = key.normalized();
        let maybe_rx = {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.get(&norm_key) {
                Some(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(8);
                guard.insert(norm_key.clone(), Arc::new(tx));
                None
            }
        };

        if let Some(mut rx) = maybe_rx {
            return match rx.recv().await {
                Ok(res) => res,
                Err(e) => Err(format!("singleflight recv error: {e}")),
            };
        }

        let mut leader_guard = InflightLeaderGuard {
            inflight: &self.inflight,
            key: Some(norm_key.clone()),
        };

        let res = work().await;
        // Нормальное завершение: забираем ключ до Drop и рассылаем результат всем ожидающим
        leader_guard.key = None;
        let tx = {
            let mut guard = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&norm_key)
        };
        if let Some(sender) = tx {
            let _ = sender.send(res.clone());
        }
        res
    }
}
