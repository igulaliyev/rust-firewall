//! Двойной CSRF-барьер (`AUTH-03`) и Rate-Limit по `/32` IPv4 и `/64` IPv6 (`AUTH-04`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use ipnet::IpNet;

/// Проверяет двойную CSRF-защиту для мутирующих запросов (`POST`, `PUT`, `DELETE`, `PATCH`):
/// 1) `Sec-Fetch-Site` (если передан браузером) обязан быть `"same-origin"`;
/// 2) `X-CSRF-Token` обязан совпадать с токеном активной сессии в constant-time.
#[must_use]
pub fn validate_double_csrf(
    method: &str,
    sec_fetch_site: Option<&str>,
    x_csrf_token: Option<&str>,
    expected_csrf: &str,
) -> bool {
    let m = method.to_ascii_uppercase();
    if matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return true;
    }
    if let Some(sfs) = sec_fetch_site
        && !sfs.eq_ignore_ascii_case("same-origin")
    {
        return false;
    }
    let Some(tok) = x_csrf_token else {
        return false;
    };
    verify_slices_are_equal(tok.as_bytes(), expected_csrf.as_bytes()).is_ok()
}

/// Нормализует IP клиента в ключ rate-limiter'а: `/32` для IPv4 и `/64` для IPv6 (`AUTH-04`).
#[must_use]
pub fn rate_limit_bucket_prefix(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => {
            ipnet::Ipv4Net::new(v4, 32).map_or_else(|_| IpNet::from(IpAddr::V4(v4)), IpNet::V4)
        }
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000;
            let addr64 = Ipv6Addr::from(masked);
            ipnet::Ipv6Net::new(addr64, 64)
                .map_or_else(|_| IpNet::from(IpAddr::V6(addr64)), IpNet::V6)
        }
    }
}

#[derive(Clone, Debug, Default)]
struct BucketEntry {
    window_start_sec: u64,
    failures: u32,
}

/// Изолированный Rate-Limiter: при превышении порога блокирует только атакующий префикс `/32` / `/64`,
/// никогда не блокируя саму учётную запись администратора (`AUTH-04`).
pub struct SubnetRateLimiter {
    window_secs: u64,
    max_failures: u32,
    buckets: BTreeMap<IpNet, BucketEntry>,
}

impl SubnetRateLimiter {
    #[must_use]
    pub fn new(window_secs: u64, max_failures: u32) -> Self {
        Self {
            window_secs: window_secs.max(10),
            max_failures: max_failures.max(1),
            buckets: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn is_blocked(&self, client_ip: IpAddr, now_sec: u64) -> bool {
        let key = rate_limit_bucket_prefix(client_ip);
        let Some(entry) = self.buckets.get(&key) else {
            return false;
        };
        if now_sec.saturating_sub(entry.window_start_sec) > self.window_secs {
            return false;
        }
        entry.failures >= self.max_failures
    }

    pub fn record_failure(&mut self, client_ip: IpAddr, now_sec: u64) {
        let key = rate_limit_bucket_prefix(client_ip);
        let entry = self.buckets.entry(key).or_insert(BucketEntry {
            window_start_sec: now_sec,
            failures: 0,
        });
        if now_sec.saturating_sub(entry.window_start_sec) > self.window_secs {
            entry.window_start_sec = now_sec;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
    }

    pub fn clear_bucket(&mut self, client_ip: IpAddr) {
        let key = rate_limit_bucket_prefix(client_ip);
        self.buckets.remove(&key);
    }
}
