//! Парсеры Threat Intelligence фидов (EDL NetSet/CIDR/CSV/JSON, STIX 2.1, MISP JSON,
//! RPZ/ABP/Hosts/NRD) и 100% safe-Rust бинарный читатель баз `GeoIP MMDB` (IPinfo Lite / MaxMind).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde_json::Value;

use crate::TiError;
use crate::domain_fst::{DomainEntry, normalize_domain};

const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const MMDB_DATA_SECTION_SEPARATOR: usize = 16;
const MAX_MMDB_DECODE_DEPTH: usize = 32;

/// Парсит EDL в форматах NetSet / CIDR / plain IP / CSV (комментарии `#` и `;` игнорируются).
#[must_use]
pub fn parse_edl_netset_cidr(text: &str, max_entries: usize) -> Vec<IpNet> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        if out.len() >= max_entries {
            break;
        }
        let line = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        // Для CSV берём первый столбец (или ищем токен с валидным IP/CIDR)
        for token in line.split([',', '\t', ' ']) {
            let tok = token.trim().trim_matches('"');
            if tok.is_empty() {
                continue;
            }
            if let Ok(net) = tok.parse::<IpNet>() {
                out.push(net.trunc());
                break;
            }
            if let Ok(ip) = tok.parse::<IpAddr>() {
                out.push(IpNet::from(ip));
                break;
            }
        }
    }
    out
}

/// Парсит JSON EDL (массив строк CIDR либо `{"cidrs":[...]}` / `{"indicators":[...]}`).
pub fn parse_edl_json(bytes: &[u8], max_entries: usize) -> Result<Vec<IpNet>, TiError> {
    let val: Value =
        serde_json::from_slice(bytes).map_err(|e| TiError::Parse(format!("EDL JSON: {e}")))?;
    let mut out = Vec::new();
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("cidrs").and_then(Value::as_array) {
        a
    } else if let Some(a) = val.get("indicators").and_then(Value::as_array) {
        a
    } else {
        return Err(TiError::Parse(
            "ожидался JSON-массив либо поле cidrs/indicators".to_owned(),
        ));
    };
    for item in arr.iter().take(max_entries) {
        let s = item
            .as_str()
            .or_else(|| item.get("cidr").and_then(Value::as_str))
            .or_else(|| item.get("ip").and_then(Value::as_str))
            .or_else(|| item.get("value").and_then(Value::as_str));
        if let Some(tok) = s {
            if let Ok(net) = tok.trim().parse::<IpNet>() {
                out.push(net.trunc());
            } else if let Ok(ip) = tok.trim().parse::<IpAddr>() {
                out.push(IpNet::from(ip));
            }
        }
    }
    Ok(out)
}

/// Парсит индикаторы из STIX 2.1 (`bundle.objects[].pattern`) и MISP (`Event.Attribute[]`).
pub fn parse_stix_or_misp_json(
    bytes: &[u8],
    feed_id: &str,
    category: &str,
    max_entries: usize,
) -> Result<(Vec<IpNet>, Vec<DomainEntry>), TiError> {
    let val: Value = serde_json::from_slice(bytes)
        .map_err(|e| TiError::Parse(format!("STIX/MISP JSON: {e}")))?;
    let mut cidrs = Vec::new();
    let mut domains = Vec::new();

    // 1. STIX 2.1 bundle
    if let Some(objects) = val.get("objects").and_then(Value::as_array) {
        for obj in objects {
            if cidrs.len() + domains.len() >= max_entries {
                break;
            }
            if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
                extract_stix_pattern(
                    pat,
                    feed_id,
                    category,
                    &mut cidrs,
                    &mut domains,
                    max_entries,
                );
            }
        }
    }

    // 2. MISP Event / response array
    let misp_attrs = val
        .get("Event")
        .and_then(|e| e.get("Attribute"))
        .and_then(Value::as_array)
        .or_else(|| val.get("Attribute").and_then(Value::as_array));
    if let Some(attrs) = misp_attrs {
        for attr in attrs {
            if cidrs.len() + domains.len() >= max_entries {
                break;
            }
            let kind = attr.get("type").and_then(Value::as_str).unwrap_or("");
            let Some(raw_val) = attr.get("value").and_then(Value::as_str) else {
                continue;
            };
            match kind {
                "ip-src" | "ip-dst" | "ip-src|port" | "ip-dst|port" => {
                    let ip_part = raw_val.split('|').next().unwrap_or("").trim();
                    if let Ok(net) = ip_part.parse::<IpNet>() {
                        cidrs.push(net.trunc());
                    } else if let Ok(ip) = ip_part.parse::<IpAddr>() {
                        cidrs.push(IpNet::from(ip));
                    }
                }
                "domain" | "hostname" | "domain|ip" => {
                    let dom_part = raw_val.split('|').next().unwrap_or("").trim();
                    if let Some(norm) = normalize_domain(dom_part) {
                        domains.push(DomainEntry {
                            domain: norm,
                            feed_id: feed_id.to_owned(),
                            category: category.to_owned(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok((cidrs, domains))
}

fn extract_stix_pattern(
    pattern: &str,
    feed_id: &str,
    category: &str,
    cidrs: &mut Vec<IpNet>,
    domains: &mut Vec<DomainEntry>,
    max_entries: usize,
) {
    // Разбираем STIX-выражения вида `[ipv4-addr:value = '203.0.113.10'] OR [domain-name:value = 'CORP.BAD.COM']`
    // Разделяем строго по ` OR ` / ` AND ` с пробелами (или `]`), чтобы НЕ разрывать домены с подстрокой "OR"!
    let normalized = pattern
        .replace("] ", "]\n")
        .replace(" OR ", "\n")
        .replace(" or ", "\n")
        .replace(" AND ", "\n")
        .replace(" and ", "\n");
    for segment in normalized.lines() {
        if cidrs.len() + domains.len() >= max_entries {
            break;
        }
        let seg = segment.trim().trim_matches(['[', ']', '(', ')']);
        let Some((lhs, rhs)) = seg.split_once('=') else {
            continue;
        };
        let lhs = lhs.trim();
        let val = rhs.trim().trim_matches(['\'', '"', ' ', ']']);
        if lhs.starts_with("ipv4-addr:value") || lhs.starts_with("ipv6-addr:value") {
            if let Ok(net) = val.parse::<IpNet>() {
                cidrs.push(net.trunc());
            } else if let Ok(ip) = val.parse::<IpAddr>() {
                cidrs.push(IpNet::from(ip));
            }
        } else if lhs.starts_with("domain-name:value")
            && let Some(norm) = normalize_domain(val)
        {
            domains.push(DomainEntry {
                domain: norm,
                feed_id: feed_id.to_owned(),
                category: category.to_owned(),
            });
        }
    }
}

/// Парсит доменные фиды в форматах RPZ, AdBlock/ABP (`||evil.com^`), Hosts (`0.0.0.0 evil.com`) и plain/NRD.
#[must_use]
pub fn parse_domain_feed(
    text: &str,
    feed_id: &str,
    category: &str,
    max_entries: usize,
) -> Vec<DomainEntry> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        if out.len() >= max_entries {
            break;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with('!')
            || trimmed.starts_with('$')
            || trimmed.starts_with('@')
        {
            continue;
        }

        // AdBlock / ABP: `||example.com^`
        if let Some(abp) = trimmed.strip_prefix("||") {
            let dom = abp.split(['^', '/', '$']).next().unwrap_or("");
            if let Some(norm) = normalize_domain(dom) {
                out.push(DomainEntry {
                    domain: norm,
                    feed_id: feed_id.to_owned(),
                    category: category.to_owned(),
                });
            }
            continue;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        // Hosts: `0.0.0.0 evil.com` или `127.0.0.1 evil.com`
        if parts.len() >= 2
            && matches!(parts[0], "0.0.0.0" | "127.0.0.1" | "::" | "::1")
            && let Some(norm) = normalize_domain(parts[1])
            && norm != "localhost"
        {
            out.push(DomainEntry {
                domain: norm,
                feed_id: feed_id.to_owned(),
                category: category.to_owned(),
            });
            continue;
        }

        // RPZ: `evil.com CNAME .` или `*.evil.com IN CNAME .` (строго пропускаем `rpz-passthru.`!)
        if parts.len() >= 3
            && (parts[1].eq_ignore_ascii_case("CNAME")
                || (parts.len() >= 4 && parts[2].eq_ignore_ascii_case("CNAME")))
        {
            let target_idx = if parts[1].eq_ignore_ascii_case("CNAME") {
                2
            } else {
                3
            };
            let target = parts.get(target_idx).copied().unwrap_or("");
            if target.eq_ignore_ascii_case("rpz-passthru.")
                || target.eq_ignore_ascii_case("rpz-passthru")
                || target.to_ascii_lowercase().ends_with(".rpz-passthru.")
            {
                continue;
            }
            // Пропускаем rpz-ip триггеры (они обрабатываются как IP-правила отдельно)
            if parts[0].contains(".rpz-ip") {
                continue;
            }
            if let Some(norm) = normalize_domain(parts[0]) {
                out.push(DomainEntry {
                    domain: norm,
                    feed_id: feed_id.to_owned(),
                    category: category.to_owned(),
                });
            }
            continue;
        }

        // Plain / NRD
        if parts.len() == 1
            && parts[0].contains('.')
            && let Some(norm) = normalize_domain(parts[0])
        {
            out.push(DomainEntry {
                domain: norm,
                feed_id: feed_id.to_owned(),
                category: category.to_owned(),
            });
        }
    }
    out
}

/// Извлекает IP/CIDR-триггеры формата RPZ `rpz-ip` (например `24.0.100.51.198.rpz-ip CNAME .` -> `198.51.100.0/24`).
#[must_use]
pub fn parse_rpz_ip_cidrs(text: &str, max_entries: usize) -> Vec<IpNet> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        if out.len() >= max_entries {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let lhs = parts[0].trim_end_matches('.');
        let Some(prefix_body) = lhs
            .strip_suffix(".rpz-ip")
            .or_else(|| lhs.strip_suffix(".RPZ-IP"))
        else {
            continue;
        };
        let target_idx = if parts[1].eq_ignore_ascii_case("CNAME") {
            2
        } else if parts.len() >= 4 && parts[2].eq_ignore_ascii_case("CNAME") {
            3
        } else {
            continue;
        };
        let target = parts.get(target_idx).copied().unwrap_or("");
        if target.to_ascii_lowercase().contains("rpz-passthru") {
            continue;
        }
        let labels: Vec<&str> = prefix_body.split('.').collect();
        if labels.len() == 5
            && let Ok(plen) = labels[0].parse::<u8>()
            && plen <= 32
            && let (Ok(d), Ok(c), Ok(b), Ok(a)) = (
                labels[1].parse::<u8>(),
                labels[2].parse::<u8>(),
                labels[3].parse::<u8>(),
                labels[4].parse::<u8>(),
            )
            && let Ok(net) = ipnet::Ipv4Net::new(Ipv4Addr::new(a, b, c, d), plen)
        {
            out.push(IpNet::V4(net.trunc()));
        }
    }
    out
}

/// Разбирает фид `JA4` / `SSLBL` (plain-text, CSV или JSON) в каноничный список отпечатков JA4
/// (`[tq][0-9a-z]{8,12}_[0-9a-f]{12}_[0-9a-f]{12}`) с жёстким лимитом `max_entries`.
#[must_use]
pub fn parse_ja4_sslbl_feed(text: &str, max_entries: usize) -> Vec<String> {
    let mut set = BTreeSet::new();
    let mut consider = |raw_tok: &str| {
        if set.len() >= max_entries {
            return;
        }
        let tok = raw_tok
            .trim()
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '[' | ']' | '{' | '}'));
        if is_valid_ja4_fingerprint(tok) {
            set.insert(tok.to_ascii_lowercase());
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        for part in trimmed.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':')) {
            consider(part);
        }
    }
    set.into_iter().collect()
}

fn is_valid_ja4_fingerprint(s: &str) -> bool {
    if s.len() < 32 || s.len() > 64 {
        return false;
    }
    let mut parts = s.split('_');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let a_ok = a.len() >= 8
        && a.len() <= 14
        && matches!(a.as_bytes().first(), Some(b't' | b'q' | b'T' | b'Q'))
        && a.bytes().all(|ch| ch.is_ascii_alphanumeric());
    let b_ok = b.len() == 12 && b.bytes().all(|ch| ch.is_ascii_hexdigit());
    let c_ok = c.len() == 12 && c.bytes().all(|ch| ch.is_ascii_hexdigit());
    a_ok && b_ok && c_ok
}

// ============================================================================
// 100% Safe-Rust бинарный читатель GeoIP MMDB (MaxMind DB spec v2 / IPinfo Lite)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MmdbValue {
    Utf8(String),
    Uint(u64),
    Bool(bool),
    Map(BTreeMap<String, MmdbValue>),
    Array(Vec<MmdbValue>),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmdbMetadata {
    pub node_count: u32,
    pub record_size: u16,
    pub ip_version: u16,
    pub database_type: String,
}

/// Fuzz-безопасный 100% safe-Rust парсер бинарного формата `MMDB`.
#[derive(Clone, Debug)]
pub struct MmdbReader {
    buf: Vec<u8>,
    metadata: MmdbMetadata,
    tree_size: usize,
    data_section_start: usize,
}

impl MmdbReader {
    pub fn parse(bytes: &[u8]) -> Result<Self, TiError> {
        let scan_start = bytes.len().saturating_sub(128 * 1024);
        let tail = &bytes[scan_start..];
        let marker_rel = tail
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|w| w == MMDB_METADATA_MARKER)
            .ok_or_else(|| TiError::Parse("MMDB metadata marker не найден".to_owned()))?;
        let meta_start = scan_start + marker_rel + MMDB_METADATA_MARKER.len();
        let mut meta_budget = MAX_MMDB_DECODE_STEPS;
        let mut meta_bytes = MAX_MMDB_DECODED_BYTES;
        let (meta_val, _) = decode_data_value(
            bytes,
            meta_start,
            meta_start,
            0,
            &mut meta_budget,
            &mut meta_bytes,
        )?;
        let MmdbValue::Map(map) = meta_val else {
            return Err(TiError::Parse("MMDB metadata обязана быть Map".to_owned()));
        };

        let node_count = match map.get("node_count") {
            Some(MmdbValue::Uint(v)) => u32::try_from(*v)
                .map_err(|_| TiError::Parse("MMDB node_count overflow".to_owned()))?,
            _ => return Err(TiError::Parse("MMDB отсутствует node_count".to_owned())),
        };
        let record_size = match map.get("record_size") {
            Some(MmdbValue::Uint(v)) if matches!(*v, 24 | 28 | 32) => *v as u16,
            _ => {
                return Err(TiError::Parse(
                    "MMDB record_size обязан быть 24, 28 или 32".to_owned(),
                ));
            }
        };
        let ip_version = match map.get("ip_version") {
            Some(MmdbValue::Uint(v)) if matches!(*v, 4 | 6) => *v as u16,
            _ => {
                return Err(TiError::Parse(
                    "MMDB ip_version обязан быть 4 или 6".to_owned(),
                ));
            }
        };
        let database_type = match map.get("database_type") {
            Some(MmdbValue::Utf8(s)) => s.clone(),
            _ => String::new(),
        };

        let node_byte_size = usize::from(record_size) / 4; // (record_size * 2) / 8
        let tree_size = usize::try_from(node_count)
            .ok()
            .and_then(|n| n.checked_mul(node_byte_size))
            .ok_or_else(|| TiError::Parse("MMDB tree_size overflow".to_owned()))?;
        let data_section_start = tree_size
            .checked_add(MMDB_DATA_SECTION_SEPARATOR)
            .ok_or_else(|| TiError::Parse("MMDB data_section overflow".to_owned()))?;
        if data_section_start > bytes.len() {
            return Err(TiError::Parse(
                "MMDB усечён: tree_size + separator превышает размер файла".to_owned(),
            ));
        }

        Ok(Self {
            buf: bytes.to_vec(),
            metadata: MmdbMetadata {
                node_count,
                record_size,
                ip_version,
                database_type,
            },
            tree_size,
            data_section_start,
        })
    }

    #[must_use]
    pub fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    /// Выполняет поиск записи по `IpAddr` и возвращает декодированное значение `MmdbValue`.
    pub fn lookup(&self, ip: IpAddr) -> Result<Option<MmdbValue>, TiError> {
        let bits: Vec<u8> = match (self.metadata.ip_version, ip) {
            (4, IpAddr::V4(v4)) => v4.octets().to_vec(),
            (6, IpAddr::V6(v6)) => v6.octets().to_vec(),
            (6, IpAddr::V4(v4)) => {
                // В IPv6 MMDB IPv4 адреса находятся в ::/96 (96 нулевых бит + 32 бита IPv4)
                let mut b = vec![0u8; 16];
                b[12..16].copy_from_slice(&v4.octets());
                b
            }
            (4, IpAddr::V6(_)) => return Ok(None),
            _ => return Ok(None),
        };

        let mut node = 0u32;
        let node_count = self.metadata.node_count;
        for byte in &bits {
            for bit_idx in (0..8).rev() {
                let bit = (byte >> bit_idx) & 1;
                node = self.read_node_record(node, bit == 1)?;
                if node == node_count {
                    return Ok(None);
                }
                if node > node_count {
                    let offset = self.resolve_data_offset(node)?;
                    let mut budget = MAX_MMDB_DECODE_STEPS;
                    let mut bytes_budget = MAX_MMDB_DECODED_BYTES;
                    let (val, _) = decode_data_value(
                        &self.buf,
                        self.data_section_start,
                        offset,
                        0,
                        &mut budget,
                        &mut bytes_budget,
                    )?;
                    return Ok(Some(val));
                }
            }
        }
        Ok(None)
    }

    /// Извлекает ISO-код страны (поддерживает и MaxMind `country.iso_code`, и IPinfo Lite `country_code`/`country`).
    pub fn lookup_country_iso(&self, ip: IpAddr) -> Result<Option<String>, TiError> {
        let Some(val) = self.lookup(ip)? else {
            return Ok(None);
        };
        Ok(extract_iso_from_value(&val))
    }

    /// Итеративно обходит дерево поиска MMDB и собирает все префиксы `IpNet` для заданных ISO-кодов стран.
    pub fn extract_country_cidrs(
        &self,
        target_isos: &BTreeSet<String>,
        max_cidrs: usize,
    ) -> Result<Vec<IpNet>, TiError> {
        let mut out = Vec::new();
        if self.metadata.node_count == 0 || target_isos.is_empty() {
            return Ok(out);
        }
        let max_bits: u8 = if self.metadata.ip_version == 6 {
            128
        } else {
            32
        };
        let mut stack: Vec<(u32, u128, u8)> = vec![(0, 0, 0)];
        let mut leaf_iso_memo: std::collections::HashMap<usize, Option<String>> =
            std::collections::HashMap::with_capacity(256);
        let mut visited_guard = 0usize;
        let mut total_bytes_remaining = MAX_MMDB_EXTRACT_TOTAL_BYTES;
        let max_visits = usize::try_from(self.metadata.node_count)
            .unwrap_or(100_000)
            .saturating_mul(4)
            .min(4_000_000);

        while let Some((node, prefix_val, depth)) = stack.pop() {
            visited_guard += 1;
            if visited_guard > max_visits || out.len() >= max_cidrs {
                break;
            }
            if node == self.metadata.node_count {
                continue;
            }
            if node > self.metadata.node_count {
                let offset = self.resolve_data_offset(node)?;
                let iso_opt = if let Some(cached) = leaf_iso_memo.get(&offset) {
                    cached.clone()
                } else {
                    if total_bytes_remaining == 0 {
                        return Err(TiError::Parse(
                            "превышен суммарный бюджет памяти extract_country_cidrs MMDB"
                                .to_owned(),
                        ));
                    }
                    let mut budget = MAX_MMDB_DECODE_STEPS;
                    let root_cap = total_bytes_remaining.min(MAX_MMDB_DECODED_BYTES);
                    let mut root_bytes = root_cap;
                    let decoded_res = decode_data_value(
                        &self.buf,
                        self.data_section_start,
                        offset,
                        0,
                        &mut budget,
                        &mut root_bytes,
                    );
                    let spent = root_cap.saturating_sub(root_bytes);
                    total_bytes_remaining = total_bytes_remaining.saturating_sub(spent);
                    let decoded_iso = decoded_res
                        .ok()
                        .and_then(|(val, _)| extract_iso_from_value(&val))
                        .map(|s| s.to_ascii_uppercase());
                    if leaf_iso_memo.len() < 65_536 {
                        leaf_iso_memo.insert(offset, decoded_iso.clone());
                    }
                    decoded_iso
                };
                if let Some(iso) = iso_opt
                    && target_isos.contains(&iso)
                    && let Some(net) = prefix_to_ipnet(self.metadata.ip_version, prefix_val, depth)
                {
                    out.push(net);
                }
                continue;
            }
            if depth >= max_bits {
                continue;
            }
            let right = self.read_node_record(node, true)?;
            let left = self.read_node_record(node, false)?;
            let next_depth = depth + 1;
            let shift = u32::from(max_bits - next_depth);
            let right_prefix = prefix_val | (1u128 << shift);
            stack.push((right, right_prefix, next_depth));
            stack.push((left, prefix_val, next_depth));
        }

        Ok(out)
    }

    fn read_node_record(&self, node: u32, right: bool) -> Result<u32, TiError> {
        if node >= self.metadata.node_count {
            return Err(TiError::Parse(
                "MMDB выход за пределы node_count".to_owned(),
            ));
        }
        let node_bytes = usize::from(self.metadata.record_size) / 4;
        let base = usize::try_from(node)
            .ok()
            .and_then(|n| n.checked_mul(node_bytes))
            .ok_or_else(|| TiError::Parse("MMDB node offset overflow".to_owned()))?;
        if base + node_bytes > self.tree_size {
            return Err(TiError::Parse("MMDB узел за пределами дерева".to_owned()));
        }
        let s = &self.buf[base..base + node_bytes];
        let val = match self.metadata.record_size {
            24 => {
                if right {
                    u32::from_be_bytes([0, s[3], s[4], s[5]])
                } else {
                    u32::from_be_bytes([0, s[0], s[1], s[2]])
                }
            }
            28 => {
                if right {
                    u32::from_be_bytes([s[3] & 0x0F, s[4], s[5], s[6]])
                } else {
                    u32::from_be_bytes([s[3] >> 4, s[0], s[1], s[2]])
                }
            }
            32 => {
                if right {
                    u32::from_be_bytes([s[4], s[5], s[6], s[7]])
                } else {
                    u32::from_be_bytes([s[0], s[1], s[2], s[3]])
                }
            }
            _ => return Err(TiError::Parse("неподдерживаемый record_size".to_owned())),
        };
        Ok(val)
    }

    fn resolve_data_offset(&self, record: u32) -> Result<usize, TiError> {
        let rel = record
            .checked_sub(self.metadata.node_count)
            .and_then(|r| r.checked_sub(MMDB_DATA_SECTION_SEPARATOR as u32))
            .ok_or_else(|| TiError::Parse("некорректное смещение записи MMDB".to_owned()))?;
        let offset = self
            .data_section_start
            .checked_add(usize::try_from(rel).unwrap_or(usize::MAX))
            .ok_or_else(|| TiError::Parse("MMDB data offset overflow".to_owned()))?;
        if offset >= self.buf.len() {
            return Err(TiError::Parse(
                "MMDB указатель данных выходит за конец буфера".to_owned(),
            ));
        }
        Ok(offset)
    }
}

fn extract_iso_from_value(val: &MmdbValue) -> Option<String> {
    let MmdbValue::Map(m) = val else {
        return None;
    };
    if let Some(MmdbValue::Map(c)) = m.get("country")
        && let Some(MmdbValue::Utf8(iso)) = c.get("iso_code")
    {
        return Some(iso.to_ascii_uppercase());
    }
    if let Some(MmdbValue::Utf8(iso)) = m.get("country_code") {
        return Some(iso.to_ascii_uppercase());
    }
    if let Some(MmdbValue::Utf8(iso)) = m.get("country")
        && iso.len() == 2
    {
        return Some(iso.to_ascii_uppercase());
    }
    None
}

fn prefix_to_ipnet(ip_version: u16, prefix_val: u128, depth: u8) -> Option<IpNet> {
    if ip_version == 4 {
        let ip = Ipv4Addr::from(u32::try_from(prefix_val).ok()?);
        Ipv4Net::new(ip, depth).ok().map(IpNet::V4)
    } else if depth >= 96 && (prefix_val >> 32) == 0 {
        // IPv4 в ::/96 дереве IPv6
        let ip = Ipv4Addr::from((prefix_val & 0xFFFF_FFFF) as u32);
        Ipv4Net::new(ip, depth - 96).ok().map(IpNet::V4)
    } else {
        let ip = Ipv6Addr::from(prefix_val);
        Ipv6Net::new(ip, depth).ok().map(IpNet::V6)
    }
}

/// Жёсткий бюджет шагов декодирования одного MMDB-значения (защита от экспоненциальных DAG-бомб по указателям).
const MAX_MMDB_DECODE_STEPS: usize = 16_384;
/// Жёсткий бюджет аллоцируемых байт на одно корневое декодирование MMDB (512 КиБ, защита от pointer-DAG OOM).
const MAX_MMDB_DECODED_BYTES: usize = 512 * 1024;
/// Суммарный бюджет аллоцируемых байт на полный обход `extract_country_cidrs` (32 МиБ).
const MAX_MMDB_EXTRACT_TOTAL_BYTES: usize = 32 * 1024 * 1024;

#[inline]
fn charge_mmdb_bytes(bytes_remaining: &mut usize, cost: usize) -> Result<(), TiError> {
    if cost > *bytes_remaining {
        return Err(TiError::Parse(
            "превышен бюджет памяти декодера MMDB (защита от pointer-DAG OOM)".to_owned(),
        ));
    }
    *bytes_remaining -= cost;
    Ok(())
}

fn decode_data_value(
    buf: &[u8],
    data_start: usize,
    offset: usize,
    depth: usize,
    steps_remaining: &mut usize,
    bytes_remaining: &mut usize,
) -> Result<(MmdbValue, usize), TiError> {
    if *steps_remaining == 0 {
        return Err(TiError::Parse(
            "превышен бюджет шагов декодирования MMDB (защита от DAG-бомбы)".to_owned(),
        ));
    }
    *steps_remaining -= 1;
    if depth > MAX_MMDB_DECODE_DEPTH || offset >= buf.len() {
        return Err(TiError::Parse(
            "превышена глубина или границы декодера MMDB".to_owned(),
        ));
    }
    let ctrl = buf[offset];
    let mut pos = offset + 1;
    let raw_type = ctrl >> 5;
    let size_bits = ctrl & 0x1F;

    if raw_type == 1 {
        // Pointer
        let ptr_size = (size_bits >> 3) & 0x03;
        let ptr_val = size_bits & 0x07;
        let rel_ptr: usize = match ptr_size {
            0 => {
                if pos >= buf.len() {
                    return Err(TiError::Parse("усечённый MMDB ptr0".to_owned()));
                }
                let v = (usize::from(ptr_val) << 8) | usize::from(buf[pos]);
                pos += 1;
                v
            }
            1 => {
                if pos + 2 > buf.len() {
                    return Err(TiError::Parse("усечённый MMDB ptr1".to_owned()));
                }
                let v = ((usize::from(ptr_val) << 16)
                    | (usize::from(buf[pos]) << 8)
                    | usize::from(buf[pos + 1]))
                    + 2048;
                pos += 2;
                v
            }
            2 => {
                if pos + 3 > buf.len() {
                    return Err(TiError::Parse("усечённый MMDB ptr2".to_owned()));
                }
                let v = ((usize::from(ptr_val) << 24)
                    | (usize::from(buf[pos]) << 16)
                    | (usize::from(buf[pos + 1]) << 8)
                    | usize::from(buf[pos + 2]))
                    + 526_336;
                pos += 3;
                v
            }
            _ => {
                if pos + 4 > buf.len() {
                    return Err(TiError::Parse("усечённый MMDB ptr3".to_owned()));
                }
                let v = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
                    as usize;
                pos += 4;
                v
            }
        };
        let target = data_start
            .checked_add(rel_ptr)
            .ok_or_else(|| TiError::Parse("MMDB ptr overflow".to_owned()))?;
        let (v, _) = decode_data_value(
            buf,
            data_start,
            target,
            depth + 1,
            steps_remaining,
            bytes_remaining,
        )?;
        return Ok((v, pos));
    }

    let data_type: u16 = if raw_type == 0 {
        if pos >= buf.len() {
            return Err(TiError::Parse("усечённый extended type MMDB".to_owned()));
        }
        let ext = u16::from(buf[pos]) + 7;
        pos += 1;
        ext
    } else {
        u16::from(raw_type)
    };

    let size: usize = match size_bits {
        0..=28 => usize::from(size_bits),
        29 => {
            if pos >= buf.len() {
                return Err(TiError::Parse("усечённый size29 MMDB".to_owned()));
            }
            let v = 29 + usize::from(buf[pos]);
            pos += 1;
            v
        }
        30 => {
            if pos + 2 > buf.len() {
                return Err(TiError::Parse("усечённый size30 MMDB".to_owned()));
            }
            let v = 285 + usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            pos += 2;
            v
        }
        _ => {
            if pos + 3 > buf.len() {
                return Err(TiError::Parse("усечённый size31 MMDB".to_owned()));
            }
            let v = 65_821
                + ((usize::from(buf[pos]) << 16)
                    | (usize::from(buf[pos + 1]) << 8)
                    | usize::from(buf[pos + 2]));
            pos += 3;
            v
        }
    };

    match data_type {
        2 => {
            // UTF-8 String
            if pos.checked_add(size).is_none_or(|e| e > buf.len()) {
                return Err(TiError::Parse("усечённая UTF-8 строка MMDB".to_owned()));
            }
            charge_mmdb_bytes(bytes_remaining, size)?;
            let s = std::str::from_utf8(&buf[pos..pos + size])
                .map_err(|_| TiError::Parse("некорректный UTF-8 в MMDB".to_owned()))?
                .to_owned();
            Ok((MmdbValue::Utf8(s), pos + size))
        }
        4 => {
            // Bytes
            if pos.checked_add(size).is_none_or(|e| e > buf.len()) {
                return Err(TiError::Parse("усечённые bytes MMDB".to_owned()));
            }
            charge_mmdb_bytes(bytes_remaining, size)?;
            Ok((MmdbValue::Bytes(buf[pos..pos + size].to_vec()), pos + size))
        }
        5 | 6 | 9 | 10 => {
            // Uint16 / Uint32 / Uint64 / Uint128 (clamp to u64 for metadata & IDs)
            if size > 16 || pos.checked_add(size).is_none_or(|e| e > buf.len()) {
                return Err(TiError::Parse("усечённый uint MMDB".to_owned()));
            }
            let mut acc = 0u64;
            for &b in &buf[pos..pos + size] {
                acc = acc.wrapping_shl(8) | u64::from(b);
            }
            Ok((MmdbValue::Uint(acc), pos + size))
        }
        7 => {
            // Map
            if size > 4096 {
                return Err(TiError::Parse("слишком большая Map в MMDB".to_owned()));
            }
            charge_mmdb_bytes(bytes_remaining, size.saturating_mul(16))?;
            let mut map = BTreeMap::new();
            for _ in 0..size {
                let (k, next_p) = decode_data_value(
                    buf,
                    data_start,
                    pos,
                    depth + 1,
                    steps_remaining,
                    bytes_remaining,
                )?;
                let MmdbValue::Utf8(ks) = k else {
                    return Err(TiError::Parse(
                        "ключ MMDB Map обязан быть строкой".to_owned(),
                    ));
                };
                let (v, next_p2) = decode_data_value(
                    buf,
                    data_start,
                    next_p,
                    depth + 1,
                    steps_remaining,
                    bytes_remaining,
                )?;
                map.insert(ks, v);
                pos = next_p2;
            }
            Ok((MmdbValue::Map(map), pos))
        }
        11 => {
            // Array
            if size > 4096 {
                return Err(TiError::Parse("слишком большой Array в MMDB".to_owned()));
            }
            charge_mmdb_bytes(bytes_remaining, size.saturating_mul(16))?;
            let mut arr = Vec::with_capacity(size.min(256));
            for _ in 0..size {
                let (v, next_p) = decode_data_value(
                    buf,
                    data_start,
                    pos,
                    depth + 1,
                    steps_remaining,
                    bytes_remaining,
                )?;
                arr.push(v);
                pos = next_p;
            }
            Ok((MmdbValue::Array(arr), pos))
        }
        14 => Ok((MmdbValue::Bool(size != 0), pos)),
        // Double(3), Int32(8), Float(15) — пропускаем как bytes для совместимости с реальными базами
        3 | 8 | 15 => {
            if pos.checked_add(size).is_none_or(|e| e > buf.len()) {
                return Err(TiError::Parse("усечённый скаляр MMDB".to_owned()));
            }
            charge_mmdb_bytes(bytes_remaining, size)?;
            Ok((MmdbValue::Bytes(buf[pos..pos + size].to_vec()), pos + size))
        }
        other => Err(TiError::Parse(format!(
            "неизвестный тип данных MMDB: {other}"
        ))),
    }
}

/// Собирает минимальный валидный IPv4 MMDB-файл (24-битные записи, формат MaxMind `country.iso_code`)
/// для интеграционных тестов и fuzz-корпуса.
#[must_use]
pub fn build_minimal_ipv4_mmdb(entries: &[(Ipv4Net, &str)]) -> Vec<u8> {
    // Строим бинарное дерево узлов (левый/правый дочерний либо индекс данных)
    #[derive(Clone, Copy)]
    enum Child {
        Empty,
        Node(usize),
        Data(usize),
    }
    let mut nodes: Vec<[Child; 2]> = vec![[Child::Empty, Child::Empty]];
    let mut data_section: Vec<u8> = Vec::new();
    let mut iso_offsets: BTreeMap<String, usize> = BTreeMap::new();

    for &(net, iso) in entries {
        let data_off = *iso_offsets
            .entry(iso.to_ascii_uppercase())
            .or_insert_with(|| {
                let off = data_section.len();
                // Map(1): "country" -> Map(1): "iso_code" -> Utf8(iso)
                data_section.push((7 << 5) | 1);
                encode_mmdb_utf8(&mut data_section, "country");
                data_section.push((7 << 5) | 1);
                encode_mmdb_utf8(&mut data_section, "iso_code");
                encode_mmdb_utf8(&mut data_section, &iso.to_ascii_uppercase());
                off
            });

        let ip_u32 = u32::from(net.network());
        let mut cur = 0usize;
        let plen = net.prefix_len();
        if plen == 0 {
            continue;
        }
        for bit_idx in 0..plen {
            let bit = usize::from(((ip_u32 >> (31 - bit_idx)) & 1) as u8);
            if bit_idx + 1 == plen {
                nodes[cur][bit] = Child::Data(data_off);
            } else {
                let next = match nodes[cur][bit] {
                    Child::Node(n) => n,
                    Child::Empty | Child::Data(_) => {
                        let n = nodes.len();
                        nodes.push([Child::Empty, Child::Empty]);
                        nodes[cur][bit] = Child::Node(n);
                        n
                    }
                };
                cur = next;
            }
        }
    }

    let node_count = nodes.len() as u32;
    let mut out = Vec::new();
    for pair in &nodes {
        for ch in pair {
            let rec: u32 = match *ch {
                Child::Empty => node_count,
                Child::Node(n) => n as u32,
                Child::Data(off) => {
                    node_count + (MMDB_DATA_SECTION_SEPARATOR as u32) + (off as u32)
                }
            };
            let b = rec.to_be_bytes();
            out.extend_from_slice(&b[1..4]);
        }
    }
    out.resize(out.len() + MMDB_DATA_SECTION_SEPARATOR, 0);
    out.extend_from_slice(&data_section);
    out.extend_from_slice(MMDB_METADATA_MARKER);

    // Metadata Map(4): node_count, record_size, ip_version, database_type
    out.push((7 << 5) | 4);
    encode_mmdb_utf8(&mut out, "node_count");
    encode_mmdb_u32(&mut out, node_count);
    encode_mmdb_utf8(&mut out, "record_size");
    encode_mmdb_u16(&mut out, 24);
    encode_mmdb_utf8(&mut out, "ip_version");
    encode_mmdb_u16(&mut out, 4);
    encode_mmdb_utf8(&mut out, "database_type");
    encode_mmdb_utf8(&mut out, "RustFirewall-Test-MMDB");
    out
}

fn encode_mmdb_utf8(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.push((2 << 5) | (b.len().min(28) as u8));
    out.extend_from_slice(&b[..b.len().min(28)]);
}

fn encode_mmdb_u16(out: &mut Vec<u8>, v: u16) {
    out.push((5 << 5) | 2);
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode_mmdb_u32(out: &mut Vec<u8>, v: u32) {
    out.push((6 << 5) | 4);
    out.extend_from_slice(&v.to_be_bytes());
}
