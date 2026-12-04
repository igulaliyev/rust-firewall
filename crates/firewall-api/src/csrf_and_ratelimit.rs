//! Двойной CSRF-барьер (`AUTH-03`: `Sec-Fetch-Site` + `Origin` + `X-Firewall-CSRF`)
//! и ограниченный по памяти Rate-Limit по `/32` IPv4 и `/64` IPv6 (`AUTH-04`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use ipnet::IpNet;

/// Максимальное число хранимых бакетов rate-limiter'а (защита от исчерпания памяти).
pub const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;

/// Проверяет `Sec-Fetch-Site` на GET/HEAD/SSE запросах к API (отклоняет cross-site/same-site утечки).
#[must_use]
pub fn validate_read_sec_fetch(sec_fetch_site: Option<&str>) -> bool {
    match sec_fetch_site {
        None => true,
        Some(sfs) => sfs.eq_ignore_ascii_case("same-origin") || sfs.eq_ignore_ascii_case("none"),
    }
}

/// Проверяет same-origin для pre-auth POST-эндпоинтов (`/auth/bootstrap`, `/auth/login`, `/auth/webauthn/*`)
/// ДО обращения к rate-limiter, чтобы cross-site CSRF-страница не могла устроить DoS-блокировку подсети админа.
#[must_use]
pub fn validate_preauth_same_origin(
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
) -> bool {
    if let Some(sfs) = sec_fetch_site
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return false;
    }
    if let Some(orig) = origin
        && !origin_matches_host(orig, host)
    {
        return false;
    }
    true
}

/// Проверяет двойную CSRF-защиту для всех запросов API:
/// - На `GET`/`HEAD`/`OPTIONS`: проверяет `Sec-Fetch-Site` (`same-origin` или `none`);
/// - На мутирующих (`POST`/`PUT`/`DELETE`/`PATCH`):
///   1) `Sec-Fetch-Site` (если передан браузером) обязан быть `"same-origin"`;
///   2) `Origin` (если передан) обязан совпадать с заголовком `Host`;
///   3) `X-Firewall-CSRF` обязан совпадать с токеном активной сессии в constant-time.
#[must_use]
pub fn validate_double_csrf(
    method: &str,
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
    x_firewall_csrf: Option<&str>,
    expected_csrf: &str,
) -> bool {
    let m = method.to_ascii_uppercase();
    if matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return validate_read_sec_fetch(sec_fetch_site);
    }
    if let Some(sfs) = sec_fetch_site
        && !sfs.eq_ignore_ascii_case("same-origin")
    {
        return false;
    }
    if let Some(orig) = origin {
        if !origin_matches_host(orig, host) {
            return false;
        }
    }
    let Some(tok) = x_firewall_csrf else {
        return false;
    };
    if tok.is_empty() || expected_csrf.is_empty() {
        return false;
    }
    verify_slices_are_equal(tok.as_bytes(), expected_csrf.as_bytes()).is_ok()
}

fn origin_matches_host(origin: &str, host: Option<&str>) -> bool {
    let trimmed = origin.trim();
    if trimmed.eq_ignore_ascii_case("null") || trimmed.is_empty() {
        return false;
    }
    let Some(expected_host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        // Если Host отсутствует (например, в локальных unit-тестах), допускаем только https://
        return trimmed.starts_with("https://");
    };
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    let Some(origin_authority) = rest else {
        return false;
    };
    let origin_authority = origin_authority.split('/').next().unwrap_or("");
    origin_authority.eq_ignore_ascii_case(expected_host)
}

/// Нормализует IP клиента в ключ rate-limiter'а: `/32` для IPv4 (включая IPv4-mapped `::ffff:a.b.c.d`)
/// и `/64` для IPv6 (`AUTH-04`).
#[must_use]
pub fn rate_limit_bucket_prefix(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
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

/// Изолированный ограниченный по памяти Rate-Limiter: блокирует только атакующий `/32` или `/64`,
/// никогда не блокируя учётную запись администратора (`AUTH-04`).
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
        if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            self.buckets
                .retain(|_, v| now_sec.saturating_sub(v.window_start_sec) <= self.window_secs);
            while self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Вытесняем самый старый бакет по `window_start_sec`, а не лексикографически первый IP!
                if let Some(oldest_key) = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, v)| v.window_start_sec)
                    .map(|(k, _)| *k)
                {
                    self.buckets.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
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
