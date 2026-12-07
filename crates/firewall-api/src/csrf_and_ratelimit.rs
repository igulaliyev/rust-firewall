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
    validate_preauth_same_origin_with_origins(sec_fetch_site, origin, host, &[])
}

/// Проверяет same-origin для pre-auth POST-эндпоинтов с белым списком доверенных `expected_origins`.
#[must_use]
pub fn validate_preauth_same_origin_with_origins(
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
    allowed_origins: &[String],
) -> bool {
    if let Some(sfs) = sec_fetch_site
        && !sfs.eq_ignore_ascii_case("same-origin")
        && !sfs.eq_ignore_ascii_case("none")
    {
        return false;
    }
    if let Some(orig) = origin
        && !origin_matches_allowed(orig, host, allowed_origins)
    {
        return false;
    }
    true
}

/// Проверяет двойную CSRF-защиту для всех запросов API:
/// - На `GET`/`HEAD`/`OPTIONS`: проверяет `Sec-Fetch-Site` (`same-origin` или `none`);
/// - На мутирующих (`POST`/`PUT`/`DELETE`/`PATCH`):
///   1) `Sec-Fetch-Site` (если передан браузером) обязан быть `"same-origin"`;
///   2) `Origin` (если передан) обязан совпадать с доверенным `expected_origins` / `Host`;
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
    validate_double_csrf_with_origins(
        method,
        sec_fetch_site,
        origin,
        host,
        x_firewall_csrf,
        expected_csrf,
        &[],
    )
}

#[must_use]
pub fn validate_double_csrf_with_origins(
    method: &str,
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
    x_firewall_csrf: Option<&str>,
    expected_csrf: &str,
    allowed_origins: &[String],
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
    if let Some(orig) = origin
        && !origin_matches_allowed(orig, host, allowed_origins)
    {
        return false;
    }
    let Some(tok) = x_firewall_csrf else {
        return false;
    };
    if tok.is_empty() || expected_csrf.is_empty() {
        return false;
    }
    verify_slices_are_equal(tok.as_bytes(), expected_csrf.as_bytes()).is_ok()
}

fn origin_matches_allowed(origin: &str, host: Option<&str>, allowed_origins: &[String]) -> bool {
    let trimmed = origin.trim().trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case("null") || trimmed.is_empty() {
        return false;
    }
    if !allowed_origins.is_empty() {
        let in_allowlist = allowed_origins.iter().any(|ao| {
            ao.trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(trimmed)
        });
        if !in_allowlist {
            return false;
        }
    }
    let Some(expected_host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        // Если Host отсутствует, НЕ принимаем произвольный https:// origin — только явно разрешённые
        // (или дефолтные локальные origins в unit-тестах).
        if !allowed_origins.is_empty() {
            return true;
        }
        return matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "https://firewall.local" | "https://localhost" | "https://127.0.0.1"
        );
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

/// Возвращает агрегатный префикс `/48` для IPv6 (защита от ротации 16 385 подсетей `/64` внутри одной `/48`).
#[must_use]
pub fn rate_limit_v6_site_prefix(ip: IpAddr) -> Option<IpNet> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & 0xFFFF_FFFF_FFFF_0000_0000_0000_0000_0000;
            let addr48 = Ipv6Addr::from(masked);
            Some(
                ipnet::Ipv6Net::new(addr48, 48)
                    .map_or_else(|_| IpNet::from(IpAddr::V6(addr48)), IpNet::V6),
            )
        }
    }
}

/// Возвращает крупный агрегатный префикс (`/24` для IPv4, `/32` для IPv6) для защиты от распределённого перебора.
#[must_use]
pub fn rate_limit_coarse_prefix(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let masked = u32::from(v4) & 0xFFFF_FF00;
            let addr24 = std::net::Ipv4Addr::from(masked);
            ipnet::Ipv4Net::new(addr24, 24)
                .map_or_else(|_| IpNet::from(IpAddr::V4(addr24)), IpNet::V4)
        }
        IpAddr::V6(v6) => {
            let masked = u128::from(v6) & 0xFFFF_FFFF_0000_0000_0000_0000_0000_0000;
            let addr32 = Ipv6Addr::from(masked);
            ipnet::Ipv6Net::new(addr32, 32)
                .map_or_else(|_| IpNet::from(IpAddr::V6(addr32)), IpNet::V6)
        }
    }
}

#[derive(Clone, Debug, Default)]
struct BucketEntry {
    window_start_sec: u64,
    failures: u32,
}

/// Изолированный ограниченный по памяти Rate-Limiter: блокирует атакующий `/32`, `/64`, IPv6-сайт `/48`
/// и крупный агрегат (`/24` v4 / `/32` v6), никогда не включает глобальный lockout для чистых подсетей
/// и никогда не блокирует саму учётную запись (`AUTH-04`).
pub struct SubnetRateLimiter {
    window_secs: u64,
    max_failures: u32,
    buckets: BTreeMap<IpNet, BucketEntry>,
    v6_site_buckets: BTreeMap<IpNet, BucketEntry>,
    coarse_buckets: BTreeMap<IpNet, BucketEntry>,
}

impl SubnetRateLimiter {
    #[must_use]
    pub fn new(window_secs: u64, max_failures: u32) -> Self {
        Self {
            window_secs: window_secs.max(10),
            max_failures: max_failures.max(1),
            buckets: BTreeMap::new(),
            v6_site_buckets: BTreeMap::new(),
            coarse_buckets: BTreeMap::new(),
        }
    }

    fn site_max_failures(&self) -> u32 {
        self.max_failures.saturating_mul(4).max(self.max_failures)
    }

    fn coarse_max_failures(&self) -> u32 {
        self.max_failures.saturating_mul(8).max(self.max_failures)
    }

    fn is_entry_blocked(&self, entry: &BucketEntry, threshold: u32, now_sec: u64) -> bool {
        now_sec.saturating_sub(entry.window_start_sec) <= self.window_secs
            && entry.failures >= threshold
    }

    #[must_use]
    pub fn is_blocked(&self, client_ip: IpAddr, now_sec: u64) -> bool {
        let key = rate_limit_bucket_prefix(client_ip);
        if let Some(entry) = self.buckets.get(&key)
            && self.is_entry_blocked(entry, self.max_failures, now_sec)
        {
            return true;
        }
        if let Some(site_key) = rate_limit_v6_site_prefix(client_ip)
            && let Some(site_entry) = self.v6_site_buckets.get(&site_key)
            && self.is_entry_blocked(site_entry, self.site_max_failures(), now_sec)
        {
            return true;
        }
        let coarse_key = rate_limit_coarse_prefix(client_ip);
        if let Some(coarse_entry) = self.coarse_buckets.get(&coarse_key)
            && self.is_entry_blocked(coarse_entry, self.coarse_max_failures(), now_sec)
        {
            return true;
        }
        false
    }

    fn record_into_map(
        map: &mut BTreeMap<IpNet, BucketEntry>,
        key: IpNet,
        window_secs: u64,
        threshold: u32,
        now_sec: u64,
    ) {
        if !map.contains_key(&key) && map.len() >= MAX_RATE_LIMIT_BUCKETS {
            map.retain(|_, v| now_sec.saturating_sub(v.window_start_sec) <= window_secs);
            while map.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Сначала вытесняем самый старый НЕзаблокированный бакет (`failures < threshold`),
                // а если все 16 384 бакетов активно заблокированы — вытесняем наиболее близкий к истечению,
                // НИКОГДА не включая глобальный lockout для несвязанных чистых подсетей администратора!
                if let Some(oldest_unblocked) = map
                    .iter()
                    .filter(|(_, v)| v.failures < threshold)
                    .min_by_key(|(_, v)| v.window_start_sec)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_unblocked);
                } else if let Some(closest_to_expiry) = map
                    .iter()
                    .min_by_key(|(_, v)| v.window_start_sec)
                    .map(|(k, _)| *k)
                {
                    map.remove(&closest_to_expiry);
                } else {
                    break;
                }
            }
        }
        let entry = map.entry(key).or_insert(BucketEntry {
            window_start_sec: now_sec,
            failures: 0,
        });
        if now_sec.saturating_sub(entry.window_start_sec) > window_secs {
            entry.window_start_sec = now_sec;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
    }

    pub fn record_failure(&mut self, client_ip: IpAddr, now_sec: u64) {
        let key = rate_limit_bucket_prefix(client_ip);
        Self::record_into_map(
            &mut self.buckets,
            key,
            self.window_secs,
            self.max_failures,
            now_sec,
        );
        if let Some(site_key) = rate_limit_v6_site_prefix(client_ip) {
            let site_thresh = self.site_max_failures();
            Self::record_into_map(
                &mut self.v6_site_buckets,
                site_key,
                self.window_secs,
                site_thresh,
                now_sec,
            );
        }
        let coarse_key = rate_limit_coarse_prefix(client_ip);
        let coarse_thresh = self.coarse_max_failures();
        Self::record_into_map(
            &mut self.coarse_buckets,
            coarse_key,
            self.window_secs,
            coarse_thresh,
            now_sec,
        );
    }

    pub fn clear_bucket(&mut self, client_ip: IpAddr) {
        let key = rate_limit_bucket_prefix(client_ip);
        self.buckets.remove(&key);
    }
}
