//! Изолированный Raw L1 DNS-кэш + `Singleflight` (`TI-04`):
//! - хранит СТРОГО сырые немутированные ответы loopback `Unbound` (без привязки к профилю VLAN/ZTNA);
//! - предотвращает утечку мутаций (`ECH strip` / `NXDOMAIN`) между разными VLAN/профилями;
//! - объединяет параллельные cache-miss запросы одного `(qname, qtype, qclass)` в единый upstream-запрос.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, broadcast};

pub const MAX_L1_CACHE_ENTRIES: usize = 16_384;
pub const MIN_L1_TTL_SECS: u32 = 5;
pub const MAX_L1_TTL_SECS: u32 = 3600;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DnsCacheKey {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
struct CachedRawResponse {
    raw_wire: Vec<u8>,
    expires_at: Instant,
}

/// Потокобезопасный ограниченный кэш сырых DNS-ответов.
pub struct RawDnsL1Cache {
    max_entries: usize,
    entries: Mutex<BTreeMap<DnsCacheKey, CachedRawResponse>>,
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
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn get(&self, key: &DnsCacheKey) -> Option<Vec<u8>> {
        let mut map = self.entries.lock().await;
        let now = Instant::now();
        if let Some(entry) = map.get(key) {
            if entry.expires_at > now {
                return Some(entry.raw_wire.clone());
            }
            map.remove(key);
        }
        None
    }

    pub async fn insert(&self, key: DnsCacheKey, raw_wire: Vec<u8>, ttl_secs: u32) {
        let mut map = self.entries.lock().await;
        let now = Instant::now();
        if map.len() >= self.max_entries {
            map.retain(|_, v| v.expires_at > now);
            if map.len() >= self.max_entries
                && let Some(first_key) = map.keys().next().cloned()
            {
                map.remove(&first_key);
            }
        }
        let clamped_ttl = ttl_secs.clamp(MIN_L1_TTL_SECS, MAX_L1_TTL_SECS);
        map.insert(
            key,
            CachedRawResponse {
                raw_wire,
                expires_at: now + Duration::from_secs(u64::from(clamped_ttl)),
            },
        );
    }

    pub async fn len(&self) -> usize {
        self.entries.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.entries.lock().await.is_empty()
    }
}

type InflightSender = Arc<broadcast::Sender<Result<Vec<u8>, String>>>;

/// Коалесцирование параллельных upstream-запросов (`Singleflight`) на время cache-miss.
#[derive(Default)]
pub struct SingleflightDns {
    inflight: Mutex<BTreeMap<DnsCacheKey, InflightSender>>,
}

impl SingleflightDns {
    pub async fn do_or_join<F, Fut>(&self, key: DnsCacheKey, work: F) -> Result<Vec<u8>, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
    {
        let maybe_rx = {
            let mut guard = self.inflight.lock().await;
            if let Some(tx) = guard.get(&key) {
                Some(tx.subscribe())
            } else {
                let (tx, _) = broadcast::channel(4);
                guard.insert(key.clone(), Arc::new(tx));
                None
            }
        };

        if let Some(mut rx) = maybe_rx {
            return match rx.recv().await {
                Ok(res) => res,
                Err(e) => Err(format!("singleflight recv error: {e}")),
            };
        }

        let res = work().await;
        let tx = {
            let mut guard = self.inflight.lock().await;
            guard.remove(&key)
        };
        if let Some(sender) = tx {
            let _ = sender.send(res.clone());
        }
        res
    }
}
