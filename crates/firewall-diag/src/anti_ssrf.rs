//! Защита диагностических проб (`ping`/`tcping`) от SSRF, DNS Rebinding и обхода изоляции `vrf-mgmt`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};

use ipnet::IpNet;

/// Политика фильтрации целей диагностических проб.
#[derive(Clone, Debug, Default)]
pub struct SsrfPolicy {
    /// Собственные IP-адреса шлюза (никогда не допускаются как цели внешних проб).
    pub gateway_ips: Vec<IpAddr>,
    /// Подсети `vrf-mgmt` (управленческий контур полностью изолирован от диагностических проб).
    pub vrf_mgmt_cidrs: Vec<IpNet>,
    /// Разрешать ли RFC 1918 частные адреса (по умолчанию `false` — строгий fail-closed anti-SSRF).
    pub allow_rfc1918: bool,
}

/// Проверяет, допустим ли IP-адрес как цель диагностической пробы (защита от всех форм IPv4/IPv6 обхода SSRF).
pub fn validate_probe_ip(ip: IpAddr, policy: &SsrfPolicy) -> Result<(), String> {
    if policy.gateway_ips.contains(&ip) {
        return Err(format!("SSRF blocked: {ip} является собственным IP шлюза"));
    }
    if policy.vrf_mgmt_cidrs.iter().any(|c| c.contains(&ip)) {
        return Err(format!("SSRF blocked: {ip} принадлежит vrf-mgmt"));
    }

    match ip {
        IpAddr::V4(v4) => validate_v4(v4, policy),
        IpAddr::V6(v6) => validate_v6(v6, policy),
    }
}

fn validate_v4(v4: Ipv4Addr, policy: &SsrfPolicy) -> Result<(), String> {
    let o = v4.octets();
    if v4.is_unspecified() || o[0] == 0 {
        return Err(format!("SSRF blocked: unspecified IPv4 {v4}"));
    }
    if v4.is_loopback() {
        return Err(format!("SSRF blocked: loopback IPv4 {v4}"));
    }
    if v4.is_link_local() {
        // Покрывает 169.254.0.0/16 включая cloud metadata 169.254.169.254
        return Err(format!("SSRF blocked: link-local/metadata IPv4 {v4}"));
    }
    if v4.is_multicast() || v4.is_broadcast() || o[0] >= 240 {
        return Err(format!(
            "SSRF blocked: multicast/broadcast/reserved IPv4 {v4}"
        ));
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Err(format!("SSRF blocked: CGNAT 100.64.0.0/10 IPv4 {v4}"));
    }
    // IETF Protocol Assignments 192.0.0.0/24 & Benchmarking 198.18.0.0/15
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) {
        return Err(format!("SSRF blocked: reserved special-use IPv4 {v4}"));
    }
    if !policy.allow_rfc1918 && v4.is_private() {
        return Err(format!("SSRF blocked: RFC 1918 private IPv4 {v4}"));
    }
    Ok(())
}

fn validate_v6(v6: Ipv6Addr, policy: &SsrfPolicy) -> Result<(), String> {
    let segs = v6.segments();
    let octs = v6.octets();
    if v6.is_unspecified() {
        return Err(format!("SSRF blocked: unspecified IPv6 {v6}"));
    }
    if v6.is_loopback() {
        return Err(format!("SSRF blocked: loopback IPv6 {v6}"));
    }
    if v6.is_multicast() {
        return Err(format!("SSRF blocked: multicast IPv6 {v6}"));
    }
    // Link-local fe80::/10 и deprecated site-local fec0::/10
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return Err(format!("SSRF blocked: link-local/site-local IPv6 {v6}"));
    }
    // ULA fc00::/7
    if (octs[0] & 0xfe) == 0xfc {
        return Err(format!("SSRF blocked: ULA fc00::/7 IPv6 {v6}"));
    }
    // IPv4-mapped ::ffff:0:0/96
    if let Some(embedded) = v6.to_ipv4_mapped() {
        let _ = validate_v4(embedded, policy);
        return Err(format!("SSRF blocked: IPv4-mapped IPv6 {v6} ({embedded})"));
    }
    // SIIT IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Err(format!("SSRF blocked: SIIT ::ffff:0:0:0/96 IPv6 {v6}"));
    }
    // Deprecated IPv4-compatible ::/96
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return Err(format!("SSRF blocked: IPv4-compatible ::/96 IPv6 {v6}"));
    }
    // NAT64 well-known 64:ff9b::/96 и local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        let embedded = Ipv4Addr::new(octs[12], octs[13], octs[14], octs[15]);
        let _ = validate_v4(embedded, policy);
        return Err(format!("SSRF blocked: NAT64 IPv6 {v6}"));
    }
    // 6to4 2002::/16 (embeds IPv4 in bits 16..48)
    if segs[0] == 0x2002 {
        return Err(format!("SSRF blocked: 6to4 2002::/16 IPv6 {v6}"));
    }
    // Teredo 2001::/32 (embeds obfuscated IPv4 in last 32 bits)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return Err(format!("SSRF blocked: Teredo 2001::/32 IPv6 {v6}"));
    }
    // Discard 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return Err(format!("SSRF blocked: discard prefix 100::/64 IPv6 {v6}"));
    }
    // ISATAP (RFC 5214): `*:0000:5efe:w.x.y.z` и `*:0200:5efe:w.x.y.z` (внедряют произвольный IPv4 в любой /64)
    if (segs[4] & 0xfdff) == 0x0000 && segs[5] == 0x5efe {
        let embedded = Ipv4Addr::new(octs[12], octs[13], octs[14], octs[15]);
        let _ = validate_v4(embedded, policy);
        return Err(format!(
            "SSRF blocked: ISATAP IPv6 {v6} (embedded IPv4 {embedded})"
        ));
    }
    Ok(())
}

fn validate_and_fastpath_host<'a>(
    host: &'a str,
    port: u16,
    policy: &SsrfPolicy,
) -> Result<Result<SocketAddr, &'a str>, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("некорректное имя хоста цели пробы".to_owned());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '%' | '[' | ']'))
    {
        return Err(
            "недопустимые символы (вкл. IPv6 %zone_id / скобки) в имени хоста цели пробы"
                .to_owned(),
        );
    }
    if port == 0 {
        return Err("порт цели пробы не может быть 0".to_owned());
    }

    // Если передан литеральный IP — проверяем напрямую без DNS
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        validate_probe_ip(ip, policy)?;
        return Ok(Ok(SocketAddr::new(ip, port)));
    }

    // Отказываем localhost / *.local / *.internal (вкл. с завершающей точкой FQDN) до DNS
    let lower = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "internal"
        || lower.ends_with(".internal")
    {
        return Err(format!(
            "SSRF blocked: локальное/внутреннее имя хоста '{trimmed}'"
        ));
    }
    Ok(Err(trimmed))
}

/// Разрешает цель (IP или hostname), валидирует ВСЕ возвращённые адреса по `SsrfPolicy`
/// и возвращает жёстко закреплённый `SocketAddr` (защита от DNS Rebinding TOCTOU).
pub fn resolve_and_pin_target(
    host: &str,
    port: u16,
    policy: &SsrfPolicy,
) -> Result<SocketAddr, String> {
    let trimmed = match validate_and_fastpath_host(host, port, policy)? {
        Ok(pinned) => return Ok(pinned),
        Err(h) => h,
    };

    let addrs: Vec<SocketAddr> = (trimmed, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{trimmed}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS не вернул адресов для '{trimmed}'"));
    }
    // Валидируем ВСЕ адреса ответа (если хоть один запрещён — отклоняем целиком!)
    for sa in &addrs {
        validate_probe_ip(sa.ip(), policy)?;
    }
    Ok(addrs[0])
}

/// Неблокирующая async-версия `resolve_and_pin_target` через `tokio::net::lookup_host`
/// (не блокирует рабочие потоки Tokio на системном `getaddrinfo`).
pub async fn resolve_and_pin_target_async(
    host: &str,
    port: u16,
    policy: &SsrfPolicy,
) -> Result<SocketAddr, String> {
    let trimmed = match validate_and_fastpath_host(host, port, policy)? {
        Ok(pinned) => return Ok(pinned),
        Err(h) => h,
    };

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((trimmed, port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{trimmed}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS не вернул адресов для '{trimmed}'"));
    }
    for sa in &addrs {
        validate_probe_ip(sa.ip(), policy)?;
    }
    Ok(addrs[0])
}
