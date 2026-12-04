//! 100% Safe-Rust встроенный итеративный DNSSEC-рекурсор (`TI-03` / `TI-05`, ZERO `ring`):
//! - итеративное разрешение от `root_hints` (`UDP` + автоматический `TCP` fallback при `TC=1`);
//! - `QNAME minimisation` (RFC 9156), рандомизация `0x20` с проверкой точного эхо регистра;
//! - строгий bailiwick `harden-glue` и `harden-below-nxdomain` (RFC 8020);
//! - жёсткие квоты против `NXNSAttack` (`max_delegation_depth <= 16`, `<= 4` NS/уровень, общий бюджет `<= 32`);
//! - встроенные фильтры `rpz-nsdname` и `rpz-nsip` (`<= 5000` записей -> `NXDOMAIN + EDE 15`);
//! - полная криптографическая цепочка `DNSSEC` (`DS -> DNSKEY -> RRSIG`) на `aws-lc-rs`
//!   (`RSASHA256 (8)`, `ECDSAP256SHA256 (13)`, `ECDSAP384SHA384 (14)`, `ED25519 (15)`):
//!   выставляет `AD=1` строго при валидной цепочке и возвращает `SERVFAIL + RFC 8914 EDE 6 (DNSSEC Bogus)`
//!   при любой ошибке подписи или цепочки доверия.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    UnparsedPublicKey,
};
use firewall_config::{DnssecTrustAnchorConfig, RustRecursorConfig};
use ipnet::IpNet;
use tokio::net::UdpSocket;

use crate::dns_wire::{
    DNS_FLAG_AA, DNS_FLAG_QR, DNS_FLAG_TC, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_DNSKEY, DNS_TYPE_DS, DNS_TYPE_MX, DNS_TYPE_NS,
    DNS_TYPE_PTR, DNS_TYPE_RRSIG, DNS_TYPE_SOA, DNS_TYPE_SRV, DnskeyRecord, DsRecord, EDE_BLOCKED,
    EDE_DNSSEC_BOGUS, ParsedDnsPacket, ParsedDnsRr, RrsigRecord, build_iterative_edns0_query,
    build_nxdomain_with_ede, build_servfail_with_ede, compute_dnskey_key_tag, decode_dns_name,
    encode_dns_name, parse_dns_query, parse_dnskey_rdata, parse_ds_rdata, parse_full_dns_packet,
    parse_rrsig_rdata, rewrite_dns_txid_and_qname_case, set_dns_ad_flag,
};
use crate::proxy_engine::query_tcp_dns;

/// Абсолютный потолок итеративных запросов на один клиентский DNS-запрос (защита от NXNSAttack).
pub const MAX_TOTAL_ITERATIVE_QUERIES: usize = 32;
/// Потолок негативного кэша `harden-below-nxdomain`.
pub const MAX_NXDOMAIN_CACHE_ENTRIES: usize = 4096;

/// Алгоритмы DNSSEC, поддерживаемые встроенным валидатором на `aws-lc-rs`.
pub const DNSSEC_ALG_RSASHA256: u8 = 8;
pub const DNSSEC_ALG_ECDSAP256SHA256: u8 = 13;
pub const DNSSEC_ALG_ECDSAP384SHA384: u8 = 14;
pub const DNSSEC_ALG_ED25519: u8 = 15;

/// Типы дайджестов DS (RFC 4034 / RFC 6605).
pub const DS_DIGEST_SHA256: u8 = 2;
pub const DS_DIGEST_SHA384: u8 = 4;

/// Снимок одного итеративного ответа (используется и для аудита тестов QNAME minimisation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursorStats {
    pub total_queries_sent: usize,
    pub dnssec_validated: bool,
    pub blocked_by_rpz_ns: bool,
    pub rejected_out_of_bailiwick_glue: usize,
}

/// Встроенный 100% safe-Rust итеративный DNSSEC-рекурсор.
#[derive(Clone)]
pub struct SafeRustRecursor {
    pub cfg: RustRecursorConfig,
    /// Таблица портов по IP для лабораторных/моковых иерархий (в проде пуста -> порт 53).
    pub port_overrides: BTreeMap<IpAddr, u16>,
    /// Ограниченный кэш `harden-below-nxdomain` (RFC 8020).
    nxdomain_zones: Arc<Mutex<BTreeSet<String>>>,
}

impl SafeRustRecursor {
    #[must_use]
    pub fn new(cfg: RustRecursorConfig) -> Self {
        Self {
            cfg,
            port_overrides: BTreeMap::new(),
            nxdomain_zones: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    #[must_use]
    pub fn with_port_overrides(mut self, overrides: BTreeMap<IpAddr, u16>) -> Self {
        self.port_overrides = overrides;
        self
    }

    fn resolve_ns_socket(&self, ip: IpAddr) -> SocketAddr {
        let port = self.port_overrides.get(&ip).copied().unwrap_or(53);
        SocketAddr::new(ip, port)
    }

    /// Проверяет, попадает ли имя NS в `rpz-nsdname` (точное совпадение или суффикс).
    #[must_use]
    pub fn match_rpz_nsdname(&self, ns_name: &str) -> Option<String> {
        let norm = normalize_zone_name(ns_name);
        for entry in &self.cfg.rpz_ns_blocklist {
            if entry.parse::<IpNet>().is_ok() || entry.parse::<IpAddr>().is_ok() {
                continue;
            }
            let b = normalize_zone_name(entry);
            if !b.is_empty() && is_subdomain_or_equal(&norm, &b) {
                return Some(b);
            }
        }
        None
    }

    /// Проверяет, попадает ли IP NS в `rpz-nsip`.
    #[must_use]
    pub fn match_rpz_nsip(&self, ip: IpAddr) -> Option<IpNet> {
        for entry in &self.cfg.rpz_ns_blocklist {
            if let Ok(cidr) = entry.parse::<IpNet>() {
                if cidr.contains(&ip) {
                    return Some(cidr);
                }
            } else if let Ok(single_ip) = entry.parse::<IpAddr>()
                && single_ip == ip
            {
                return Some(IpNet::from(single_ip));
            }
        }
        None
    }

    fn is_below_cached_nxdomain(&self, qname: &str) -> bool {
        let norm = normalize_zone_name(qname);
        let Ok(guard) = self.nxdomain_zones.lock() else {
            return false;
        };
        guard
            .iter()
            .any(|nx| !nx.is_empty() && is_subdomain_or_equal(&norm, nx))
    }

    fn record_nxdomain_zone(&self, qname: &str) {
        let norm = normalize_zone_name(qname);
        if norm.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.nxdomain_zones.lock() {
            if guard.len() >= MAX_NXDOMAIN_CACHE_ENTRIES
                && let Some(first) = guard.iter().next().cloned()
            {
                guard.remove(&first);
            }
            guard.insert(norm);
        }
    }

    /// Выполняет полное итеративное разрешение + криптографическую валидацию DNSSEC.
    pub async fn resolve_iterative(
        &self,
        client_query: &[u8],
        now_unix_override: Option<u64>,
    ) -> Result<(Vec<u8>, RecursorStats), String> {
        let (client_hdr, client_q) = parse_dns_query(client_query)
            .ok_or_else(|| "recursor: некорректный клиентский DNS-запрос".to_owned())?;
        let target_qname = normalize_zone_name(&client_q.qname);
        let now_unix = now_unix_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });

        let mut stats = RecursorStats {
            total_queries_sent: 0,
            dnssec_validated: false,
            blocked_by_rpz_ns: false,
            rejected_out_of_bailiwick_glue: 0,
        };

        // 1. RFC 8020 `harden-below-nxdomain`: немедленный NXDOMAIN для потомков известного NXDOMAIN
        if self.is_below_cached_nxdomain(&target_qname) {
            let resp = build_nxdomain_with_ede(client_query, EDE_BLOCKED, "harden-below-nxdomain")
                .ok_or_else(|| "build nxdomain failed".to_owned())?;
            return Ok((resp, stats));
        }

        if self.cfg.root_hints.is_empty() {
            return Err("recursor: пустой список root_hints".to_owned());
        }

        let max_depth = usize::from(self.cfg.max_delegation_depth.clamp(1, 16));
        let max_ns_per_level = usize::from(self.cfg.max_ns_queries_per_level.clamp(1, 4));
        let want_dnssec = self.cfg.dnssec_validate;

        let mut current_zone = String::new(); // "." (корень)
        let mut current_servers: Vec<SocketAddr> = self.cfg.root_hints.clone();

        // Активная цепочка доверия DNSSEC для текущей зоны (`DS` из родителя или Trust Anchor)
        let mut active_ds_set: Vec<DsRecord> = self
            .cfg
            .trust_anchors_ds
            .iter()
            .filter(|ta| normalize_zone_name(&ta.zone) == current_zone)
            .filter_map(trust_anchor_to_ds)
            .collect();
        let mut zone_dnskeys_cache: BTreeMap<String, Vec<(u16, DnskeyRecord)>> = BTreeMap::new();
        let mut chain_is_signed = want_dnssec && !active_ds_set.is_empty();

        for _depth in 0..max_depth {
            if stats.total_queries_sent >= MAX_TOTAL_ITERATIVE_QUERIES {
                let sf = build_servfail_with_ede(
                    client_query,
                    EDE_DNSSEC_BOGUS,
                    "nxnsattack-query-budget-exceeded",
                )
                .ok_or_else(|| "build servfail".to_owned())?;
                return Ok((sf, stats));
            }

            // Проверка `rpz-nsip` для текущих серверов зоны
            for srv in &current_servers {
                if let Some(cidr) = self.match_rpz_nsip(srv.ip()) {
                    stats.blocked_by_rpz_ns = true;
                    let resp = build_nxdomain_with_ede(
                        client_query,
                        EDE_BLOCKED,
                        &format!("rpz-nsip={cidr}"),
                    )
                    .ok_or_else(|| "build nxdomain".to_owned())?;
                    return Ok((resp, stats));
                }
            }

            // Если зона подписана (имеет активные DS / Trust Anchor), предварительно запрашиваем и
            // криптографически валидируем `DNSKEY` текущей зоны (`DS -> DNSKEY` + `RRSIG(DNSKEY)`).
            if chain_is_signed && !zone_dnskeys_cache.contains_key(&current_zone) {
                let dnskey_res = self
                    .fetch_and_validate_zone_dnskeys(
                        &current_zone,
                        &current_servers,
                        &active_ds_set,
                        now_unix,
                        &mut stats,
                    )
                    .await;
                match dnskey_res {
                    Ok(keys) => {
                        zone_dnskeys_cache.insert(current_zone.clone(), keys);
                    }
                    Err(reason) => {
                        let sf = build_servfail_with_ede(client_query, EDE_DNSSEC_BOGUS, &reason)
                            .ok_or_else(|| "build servfail".to_owned())?;
                        return Ok((sf, stats));
                    }
                }
            }

            // QNAME minimisation (RFC 9156): на промежуточных серверах посылаем только следующую метку!
            let (step_qname, step_qtype, is_final_step) = if self.cfg.qname_minimisation {
                match qname_minimisation_next_label(&current_zone, &target_qname) {
                    Some(next_lbl) if next_lbl != target_qname => (next_lbl, DNS_TYPE_NS, false),
                    _ => (target_qname.clone(), client_q.qtype, true),
                }
            } else {
                (target_qname.clone(), client_q.qtype, true)
            };

            let (raw_resp, parsed) = match self
                .send_iterative_query(
                    &current_servers,
                    &step_qname,
                    step_qtype,
                    want_dnssec,
                    max_ns_per_level,
                    &mut stats,
                )
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    let sf = build_servfail_with_ede(client_query, EDE_DNSSEC_BOGUS, &e)
                        .ok_or_else(|| "build servfail".to_owned())?;
                    return Ok((sf, stats));
                }
            };

            let rcode = parsed.header.flags & 0x000F;
            let is_aa = (parsed.header.flags & DNS_FLAG_AA) != 0;

            // Обработка NXDOMAIN (и запись в кэш `harden-below-nxdomain`)
            if rcode == DNS_RCODE_NXDOMAIN {
                self.record_nxdomain_zone(&step_qname);
                if is_final_step || step_qname == target_qname {
                    let fixed =
                        rewrite_dns_txid_and_qname_case(&raw_resp, client_query, client_hdr.id);
                    return Ok((set_dns_ad_flag(&fixed, false), stats));
                }
                let nx = build_nxdomain_with_ede(
                    client_query,
                    EDE_BLOCKED,
                    "nxdomain-intermediate-qname",
                )
                .ok_or_else(|| "build nxdomain".to_owned())?;
                return Ok((nx, stats));
            }

            // Проверяем, является ли ответ делегированием (NS в Authority без финального ответа)
            let referral_ns: Vec<ParsedDnsRr> = parsed
                .authorities
                .iter()
                .filter(|rr| rr.rtype == DNS_TYPE_NS)
                .cloned()
                .collect();

            if !referral_ns.is_empty() && (!is_aa || !is_final_step) && parsed.answers.is_empty() {
                let child_zone = normalize_zone_name(&referral_ns[0].name);
                // Защита от зацикливания делегирования: дочерняя зона обязана быть глубже текущей
                if !is_strict_subdomain(&child_zone, &current_zone)
                    || !is_subdomain_or_equal(&target_qname, &child_zone)
                {
                    let sf = build_servfail_with_ede(
                        client_query,
                        EDE_DNSSEC_BOGUS,
                        "invalid-delegation-loop",
                    )
                    .ok_or_else(|| "build servfail".to_owned())?;
                    return Ok((sf, stats));
                }

                // Проверка `rpz-nsdname` на имена NS в делегировании
                let mut ns_hosts = Vec::new();
                for ns_rr in referral_ns.iter().take(max_ns_per_level) {
                    if let Some((ns_host, _)) = decode_dns_name(&ns_rr.rdata, 0) {
                        if let Some(matched) = self.match_rpz_nsdname(&ns_host) {
                            stats.blocked_by_rpz_ns = true;
                            let resp = build_nxdomain_with_ede(
                                client_query,
                                EDE_BLOCKED,
                                &format!("rpz-nsdname={matched}"),
                            )
                            .ok_or_else(|| "build nxdomain".to_owned())?;
                            return Ok((resp, stats));
                        }
                        ns_hosts.push(normalize_zone_name(&ns_host));
                    }
                }

                // DNSSEC валидация `DS` делегирования в родительской зоне!
                if chain_is_signed {
                    let ds_rrs: Vec<ParsedDnsRr> = parsed
                        .authorities
                        .iter()
                        .filter(|rr| {
                            rr.rtype == DNS_TYPE_DS && normalize_zone_name(&rr.name) == child_zone
                        })
                        .cloned()
                        .collect();
                    let ds_rrsigs: Vec<RrsigRecord> = parsed
                        .authorities
                        .iter()
                        .filter(|rr| rr.rtype == DNS_TYPE_RRSIG)
                        .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
                        .filter(|sig| sig.type_covered == DNS_TYPE_DS)
                        .collect();

                    if !ds_rrs.is_empty() {
                        let parent_keys = zone_dnskeys_cache
                            .get(&current_zone)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if let Err(reason) =
                            verify_rrset_with_any_rrsig(&ds_rrs, &ds_rrsigs, parent_keys, now_unix)
                        {
                            let sf = build_servfail_with_ede(
                                client_query,
                                EDE_DNSSEC_BOGUS,
                                &format!("ds-rrsig-bogus:{reason}"),
                            )
                            .ok_or_else(|| "build servfail".to_owned())?;
                            return Ok((sf, stats));
                        }
                        active_ds_set = ds_rrs
                            .iter()
                            .filter_map(|rr| parse_ds_rdata(&rr.rdata))
                            .collect();
                        chain_is_signed = !active_ds_set.is_empty();
                    } else {
                        // Если родитель подписан, но не передал DS для дочерней зоны,
                        // зона переходит в unsigned (если нет явного Trust Anchor для child_zone)
                        active_ds_set = self
                            .cfg
                            .trust_anchors_ds
                            .iter()
                            .filter(|ta| normalize_zone_name(&ta.zone) == child_zone)
                            .filter_map(trust_anchor_to_ds)
                            .collect();
                        chain_is_signed = !active_ds_set.is_empty();
                    }
                }

                // Извлекаем glue A/AAAA со строгой проверкой bailiwick (`harden-glue` всегда активен!)
                let mut next_servers = Vec::new();
                let bailiwick_scope = if current_zone.is_empty() {
                    child_zone.as_str()
                } else {
                    current_zone.as_str()
                };
                for add in &parsed.additionals {
                    if add.rtype != DNS_TYPE_A && add.rtype != DNS_TYPE_AAAA {
                        continue;
                    }
                    let glue_owner = normalize_zone_name(&add.name);
                    if !ns_hosts.iter().any(|h| h == &glue_owner) {
                        continue;
                    }
                    if !is_in_bailiwick(&glue_owner, bailiwick_scope) {
                        stats.rejected_out_of_bailiwick_glue += 1;
                        continue;
                    }
                    let ip_opt = match add.rtype {
                        DNS_TYPE_A if add.rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
                            add.rdata[0],
                            add.rdata[1],
                            add.rdata[2],
                            add.rdata[3],
                        ))),
                        DNS_TYPE_AAAA if add.rdata.len() == 16 => {
                            let mut arr = [0u8; 16];
                            arr.copy_from_slice(&add.rdata);
                            Some(IpAddr::V6(Ipv6Addr::from(arr)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = ip_opt {
                        if let Some(cidr) = self.match_rpz_nsip(ip) {
                            stats.blocked_by_rpz_ns = true;
                            let resp = build_nxdomain_with_ede(
                                client_query,
                                EDE_BLOCKED,
                                &format!("rpz-nsip={cidr}"),
                            )
                            .ok_or_else(|| "build nxdomain".to_owned())?;
                            return Ok((resp, stats));
                        }
                        next_servers.push(self.resolve_ns_socket(ip));
                    }
                }

                if next_servers.is_empty() {
                    let sf = build_servfail_with_ede(
                        client_query,
                        EDE_DNSSEC_BOGUS,
                        "no-in-bailiwick-glue-for-delegation",
                    )
                    .ok_or_else(|| "build servfail".to_owned())?;
                    return Ok((sf, stats));
                }

                current_zone = child_zone;
                current_servers = next_servers;
                continue;
            }

            // Если QNAME minimisation ещё не дошёл до финального имени, но сервер уже авторитетен
            // для родительской зоны без подделегирования, переходим к финальному запросу к тем же серверам!
            if !is_final_step && is_aa {
                current_zone = step_qname;
                continue;
            }

            // Финальный ответ получен! Проверяем DNSSEC, если зона подписана.
            if rcode == DNS_RCODE_NOERROR && chain_is_signed {
                let zone_keys = zone_dnskeys_cache
                    .get(&current_zone)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let answer_rrs: Vec<ParsedDnsRr> = parsed
                    .answers
                    .iter()
                    .filter(|rr| rr.rtype != DNS_TYPE_RRSIG)
                    .cloned()
                    .collect();
                let answer_sigs: Vec<RrsigRecord> = parsed
                    .answers
                    .iter()
                    .filter(|rr| rr.rtype == DNS_TYPE_RRSIG)
                    .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
                    .collect();

                if !answer_rrs.is_empty() {
                    // Группируем по (owner, rtype) и валидируем каждый RRset!
                    let mut by_rrset: BTreeMap<(String, u16), Vec<ParsedDnsRr>> = BTreeMap::new();
                    for rr in answer_rrs {
                        by_rrset
                            .entry((normalize_zone_name(&rr.name), rr.rtype))
                            .or_default()
                            .push(rr);
                    }
                    for ((_, rtype), rrset) in by_rrset {
                        let matching_sigs: Vec<RrsigRecord> = answer_sigs
                            .iter()
                            .filter(|s| s.type_covered == rtype)
                            .cloned()
                            .collect();
                        if let Err(reason) =
                            verify_rrset_with_any_rrsig(&rrset, &matching_sigs, zone_keys, now_unix)
                        {
                            let sf = build_servfail_with_ede(
                                client_query,
                                EDE_DNSSEC_BOGUS,
                                &format!("answer-rrsig-bogus:{reason}"),
                            )
                            .ok_or_else(|| "build servfail".to_owned())?;
                            return Ok((sf, stats));
                        }
                    }
                    stats.dnssec_validated = true;
                }
            }

            let fixed = rewrite_dns_txid_and_qname_case(&raw_resp, client_query, client_hdr.id);
            return Ok((set_dns_ad_flag(&fixed, stats.dnssec_validated), stats));
        }

        let sf = build_servfail_with_ede(
            client_query,
            EDE_DNSSEC_BOGUS,
            "max-delegation-depth-exceeded",
        )
        .ok_or_else(|| "build servfail".to_owned())?;
        Ok((sf, stats))
    }

    async fn fetch_and_validate_zone_dnskeys(
        &self,
        zone: &str,
        servers: &[SocketAddr],
        expected_ds: &[DsRecord],
        now_unix: u64,
        stats: &mut RecursorStats,
    ) -> Result<Vec<(u16, DnskeyRecord)>, String> {
        let max_ns = usize::from(self.cfg.max_ns_queries_per_level.clamp(1, 4));
        let (_, parsed) = self
            .send_iterative_query(servers, zone, DNS_TYPE_DNSKEY, true, max_ns, stats)
            .await?;

        let dnskey_rrs: Vec<ParsedDnsRr> = parsed
            .answers
            .iter()
            .filter(|rr| rr.rtype == DNS_TYPE_DNSKEY && normalize_zone_name(&rr.name) == zone)
            .cloned()
            .collect();
        if dnskey_rrs.is_empty() {
            return Err(format!("dnssec: пустой DNSKEY RRset для зоны '{zone}'"));
        }

        let mut parsed_keys: Vec<(u16, DnskeyRecord)> = Vec::new();
        let mut ds_matched = false;
        for rr in &dnskey_rrs {
            if let Some(dk) = parse_dnskey_rdata(&rr.rdata) {
                let tag = compute_dnskey_key_tag(&rr.rdata);
                if expected_ds
                    .iter()
                    .any(|ds| verify_ds_matches_dnskey(zone, ds, &rr.rdata))
                {
                    ds_matched = true;
                }
                parsed_keys.push((tag, dk));
            }
        }
        if !ds_matched {
            return Err(format!(
                "dnssec: ни один DNSKEY зоны '{zone}' не совпал с DS Trust Anchor"
            ));
        }

        let sigs: Vec<RrsigRecord> = parsed
            .answers
            .iter()
            .filter(|rr| rr.rtype == DNS_TYPE_RRSIG)
            .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
            .filter(|s| s.type_covered == DNS_TYPE_DNSKEY)
            .collect();
        verify_rrset_with_any_rrsig(&dnskey_rrs, &sigs, &parsed_keys, now_unix)
            .map_err(|e| format!("dnssec: RRSIG(DNSKEY) зоны '{zone}' невалиден: {e}"))?;

        Ok(parsed_keys)
    }

    async fn send_iterative_query(
        &self,
        servers: &[SocketAddr],
        qname: &str,
        qtype: u16,
        want_dnssec_do: bool,
        max_attempts: usize,
        stats: &mut RecursorStats,
    ) -> Result<(Vec<u8>, ParsedDnsPacket), String> {
        let mut last_err = "no upstream servers".to_owned();
        for &srv in servers.iter().take(max_attempts) {
            if stats.total_queries_sent >= MAX_TOTAL_ITERATIVE_QUERIES {
                return Err("nxnsattack query budget reached".to_owned());
            }
            stats.total_queries_sent += 1;

            let mut entropy = [0u8; 32];
            let _ = SystemRandom::new().fill(&mut entropy);
            let txid = u16::from_be_bytes([entropy[0], entropy[1]]).max(1);
            let qname_cased = if self.cfg.use_0x20 {
                randomize_qname_0x20(qname, &entropy[2..])
            } else {
                qname.to_owned()
            };
            let wire_q = build_iterative_edns0_query(txid, &qname_cased, qtype, want_dnssec_do);

            match query_single_authoritative_udp_or_tcp(
                srv,
                &wire_q,
                txid,
                &qname_cased,
                qtype,
                self.cfg.use_0x20,
            )
            .await
            {
                Ok(pair) => return Ok(pair),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

async fn query_single_authoritative_udp_or_tcp(
    server: SocketAddr,
    wire_q: &[u8],
    expected_txid: u16,
    expected_cased_qname: &str,
    expected_qtype: u16,
    check_0x20_case: bool,
) -> Result<(Vec<u8>, ParsedDnsPacket), String> {
    let bind_addr: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("recursor udp bind: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("recursor udp connect {server}: {e}"))?;
    sock.send(wire_q)
        .await
        .map_err(|e| format!("recursor udp send: {e}"))?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .map_err(|_| format!("recursor timeout от {server}"))?
        .map_err(|e| format!("recursor udp recv: {e}"))?;

    let mut raw = buf[..n].to_vec();
    let mut parsed = parse_full_dns_packet(&raw)
        .ok_or_else(|| "recursor: невалидный DNS-ответ от авторитетного сервера".to_owned())?;

    if (parsed.header.flags & DNS_FLAG_TC) != 0
        && let Ok(Ok(tcp_raw)) =
            tokio::time::timeout(Duration::from_secs(3), query_tcp_dns(server, wire_q)).await
        && let Some(tcp_parsed) = parse_full_dns_packet(&tcp_raw)
    {
        raw = tcp_raw;
        parsed = tcp_parsed;
    }

    if parsed.header.id != expected_txid || (parsed.header.flags & DNS_FLAG_QR) == 0 {
        return Err("recursor: несовпадение TXID или QR=0".to_owned());
    }
    let Some(q) = &parsed.question else {
        return Err("recursor: отсутствует секция Question в ответе".to_owned());
    };
    if q.qtype != expected_qtype
        || normalize_zone_name(&q.qname) != normalize_zone_name(expected_cased_qname)
    {
        return Err("recursor: несовпадение QNAME/QTYPE в ответе".to_owned());
    }
    if check_0x20_case {
        let got_raw = parsed.question_raw_name.as_deref().unwrap_or("");
        if got_raw.trim_matches('.') != expected_cased_qname.trim_matches('.') {
            return Err("recursor: несовпадение 0x20 регистра QNAME (spoof check)".to_owned());
        }
    }
    Ok((raw, parsed))
}

/// Нормализует имя зоны к нижнему регистру без ведущих/хвостовых точек (`""` для корня `.`).
#[must_use]
pub fn normalize_zone_name(name: &str) -> String {
    name.trim().trim_matches('.').to_ascii_lowercase()
}

/// Проверяет, равен ли `child` зоне `parent` или является её поддоменом.
#[must_use]
pub fn is_subdomain_or_equal(child: &str, parent: &str) -> bool {
    let c = normalize_zone_name(child);
    let p = normalize_zone_name(parent);
    if p.is_empty() {
        return true;
    }
    c == p || (c.len() > p.len() && c.ends_with(&p) && c.as_bytes()[c.len() - p.len() - 1] == b'.')
}

/// Строго проверяет, что `child` лежит глубже `parent` (предотвращает петли делегирования).
#[must_use]
pub fn is_strict_subdomain(child: &str, parent: &str) -> bool {
    let c = normalize_zone_name(child);
    let p = normalize_zone_name(parent);
    if c.is_empty() {
        return false;
    }
    if p.is_empty() {
        return true;
    }
    c.len() > p.len() && c.ends_with(&p) && c.as_bytes()[c.len() - p.len() - 1] == b'.'
}

/// Проверка строгого bailiwick (`harden-glue`): glue принимается только внутри области `zone`.
#[must_use]
pub fn is_in_bailiwick(glue_owner: &str, scope_zone: &str) -> bool {
    is_subdomain_or_equal(glue_owner, scope_zone)
}

/// Вычисляет следующую метку для `QNAME minimisation` (RFC 9156) при спуске от `current_zone` к `target`.
#[must_use]
pub fn qname_minimisation_next_label(current_zone: &str, target: &str) -> Option<String> {
    let cur = normalize_zone_name(current_zone);
    let tgt = normalize_zone_name(target);
    if tgt.is_empty() || cur == tgt {
        return None;
    }
    let tgt_labels: Vec<&str> = tgt.split('.').collect();
    let cur_count = if cur.is_empty() {
        0
    } else {
        cur.split('.').count()
    };
    if cur_count >= tgt_labels.len() {
        return None;
    }
    let take_from = tgt_labels.len() - (cur_count + 1);
    Some(tgt_labels[take_from..].join("."))
}

/// Применяет `0x20` бит-рандомизацию регистра ASCII-букв домена (draft-vixie-dnsext-dns0x20).
#[must_use]
pub fn randomize_qname_0x20(qname: &str, entropy: &[u8]) -> String {
    let mut out = String::with_capacity(qname.len());
    for (idx, ch) in qname.chars().enumerate() {
        if ch.is_ascii_alphabetic() {
            let bit = entropy.get(idx / 8).map_or(0, |b| (b >> (idx % 8)) & 1);
            if bit == 1 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Преобразует `DnssecTrustAnchorConfig` в `DsRecord` для проверки корневой или делегированной зоны.
#[must_use]
pub fn trust_anchor_to_ds(ta: &DnssecTrustAnchorConfig) -> Option<DsRecord> {
    let digest = decode_hex_bytes(&ta.digest_hex)?;
    Some(DsRecord {
        key_tag: ta.key_tag,
        algorithm: ta.algorithm,
        digest_type: ta.digest_type,
        digest,
    })
}

fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    let s = hex_str.trim();
    if s.is_empty() || (s.len() % 2) != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Вычисляет DS-дайджест `DNSKEY` по RFC 4034 Section 5.1.4 (`SHA-256` или `SHA-384`).
#[must_use]
pub fn compute_ds_digest(zone: &str, dnskey_rdata: &[u8], digest_type: u8) -> Option<Vec<u8>> {
    let mut buf = encode_dns_name(&normalize_zone_name(zone));
    buf.extend_from_slice(dnskey_rdata);
    match digest_type {
        DS_DIGEST_SHA256 => Some(digest::digest(&digest::SHA256, &buf).as_ref().to_vec()),
        DS_DIGEST_SHA384 => Some(digest::digest(&digest::SHA384, &buf).as_ref().to_vec()),
        _ => None,
    }
}

/// Проверяет соответствие `DS` записи указанному `DNSKEY` (`key_tag`, `algorithm`, `ZONE` flag, дайджест).
#[must_use]
pub fn verify_ds_matches_dnskey(zone: &str, ds: &DsRecord, dnskey_rdata: &[u8]) -> bool {
    let Some(dk) = parse_dnskey_rdata(dnskey_rdata) else {
        return false;
    };
    if dk.protocol != 3 || (dk.flags & 0x0100) == 0 || dk.algorithm != ds.algorithm {
        return false;
    }
    if compute_dnskey_key_tag(dnskey_rdata) != ds.key_tag {
        return false;
    }
    let Some(expected) = compute_ds_digest(zone, dnskey_rdata, ds.digest_type) else {
        return false;
    };
    verify_slices_are_equal(&expected, &ds.digest).is_ok()
}

/// Строит канонический буфер для подписи/проверки `RRSIG` строго по RFC 4034 Section 6.2 & 6.3.
pub fn build_canonical_rrset_signing_bytes(
    rrset: &[ParsedDnsRr],
    rrsig: &RrsigRecord,
) -> Result<Vec<u8>, String> {
    if rrset.is_empty() {
        return Err("пустой RRset для DNSSEC верификации".to_owned());
    }
    let mut canonical_items: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(rrset.len());
    for rr in rrset {
        if rr.rtype != rrsig.type_covered {
            continue;
        }
        let owner_wire = encode_dns_name(&normalize_zone_name(&rr.name));
        let canon_rdata = canonicalize_rr_rdata(rr.rtype, &rr.rdata);
        let mut wire_rr = Vec::with_capacity(owner_wire.len() + 10 + canon_rdata.len());
        wire_rr.extend_from_slice(&owner_wire);
        wire_rr.extend_from_slice(&rr.rtype.to_be_bytes());
        wire_rr.extend_from_slice(&rr.rclass.to_be_bytes());
        wire_rr.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
        let rdlen = u16::try_from(canon_rdata.len())
            .map_err(|_| "RDATA превышает 65535 байт".to_owned())?;
        wire_rr.extend_from_slice(&rdlen.to_be_bytes());
        wire_rr.extend_from_slice(&canon_rdata);
        canonical_items.push((canon_rdata, wire_rr));
    }
    if canonical_items.is_empty() {
        return Err("нет RR соответствующего type_covered в RRset".to_owned());
    }
    // RFC 4034 Section 6.3: сортировка RR в RRset по каноническому RDATA
    canonical_items.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = rrsig.rrsig_rdata_no_sig.clone();
    for (_, wire_rr) in canonical_items {
        out.extend_from_slice(&wire_rr);
    }
    Ok(out)
}

fn canonicalize_rr_rdata(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    match rtype {
        DNS_TYPE_NS | DNS_TYPE_CNAME | DNS_TYPE_PTR => decode_dns_name(rdata, 0).map_or_else(
            || rdata.to_vec(),
            |(n, _)| encode_dns_name(&normalize_zone_name(&n)),
        ),
        DNS_TYPE_MX if rdata.len() >= 3 => {
            if let Some((exch, _)) = decode_dns_name(rdata, 2) {
                let mut v = rdata[..2].to_vec();
                v.extend_from_slice(&encode_dns_name(&normalize_zone_name(&exch)));
                return v;
            }
            rdata.to_vec()
        }
        DNS_TYPE_SRV if rdata.len() >= 7 => {
            if let Some((target, _)) = decode_dns_name(rdata, 6) {
                let mut v = rdata[..6].to_vec();
                v.extend_from_slice(&encode_dns_name(&normalize_zone_name(&target)));
                return v;
            }
            rdata.to_vec()
        }
        DNS_TYPE_SOA => {
            if let Some((mname, after_m)) = decode_dns_name(rdata, 0)
                && let Some((rname, after_r)) = decode_dns_name(rdata, after_m)
                && after_r + 20 <= rdata.len()
            {
                let mut v = encode_dns_name(&normalize_zone_name(&mname));
                v.extend_from_slice(&encode_dns_name(&normalize_zone_name(&rname)));
                v.extend_from_slice(&rdata[after_r..after_r + 20]);
                return v;
            }
            rdata.to_vec()
        }
        _ => rdata.to_vec(),
    }
}

/// Проверяет, что хотя бы одна `RRSIG` криптографически валидирует `rrset` одним из доверенных `DNSKEY`.
pub fn verify_rrset_with_any_rrsig(
    rrset: &[ParsedDnsRr],
    rrsigs: &[RrsigRecord],
    dnskeys: &[(u16, DnskeyRecord)],
    now_unix: u64,
) -> Result<(), String> {
    if rrsigs.is_empty() {
        return Err("отсутствует RRSIG для подписанной зоны".to_owned());
    }
    let mut last_err = "ни одна подпись RRSIG не прошла проверку".to_owned();
    for sig in rrsigs {
        if now_unix < u64::from(sig.sig_inception) || now_unix > u64::from(sig.sig_expiration) {
            last_err = "срок действия RRSIG истёк или ещё не наступил".to_owned();
            continue;
        }
        let Ok(signing_bytes) = build_canonical_rrset_signing_bytes(rrset, sig) else {
            last_err = "не удалось собрать канонический RRset".to_owned();
            continue;
        };
        for (tag, dk) in dnskeys {
            if *tag != sig.key_tag || dk.algorithm != sig.algorithm || dk.protocol != 3 {
                continue;
            }
            if (dk.flags & 0x0100) == 0 {
                continue;
            }
            if verify_dnssec_raw_signature(
                dk.algorithm,
                &dk.public_key,
                &signing_bytes,
                &sig.signature,
            )
            .is_ok()
            {
                return Ok(());
            }
            last_err = format!("криптографическая подпись RRSIG невалидна (key_tag={tag})");
        }
    }
    Err(last_err)
}

/// Проверяет сырую подпись DNSSEC на `aws-lc-rs` (`alg 8/13/14/15`).
pub fn verify_dnssec_raw_signature(
    algorithm: u8,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match algorithm {
        DNSSEC_ALG_ECDSAP256SHA256 => {
            if public_key.len() != 64 {
                return Err("ECDSAP256SHA256 pubkey должен быть 64 байта".to_owned());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(public_key);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1)
                .verify(message, signature)
                .map_err(|_| "ECDSAP256SHA256 verify failed".to_owned())
        }
        DNSSEC_ALG_ECDSAP384SHA384 => {
            if public_key.len() != 96 {
                return Err("ECDSAP384SHA384 pubkey должен быть 96 байт".to_owned());
            }
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(0x04);
            sec1.extend_from_slice(public_key);
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &sec1)
                .verify(message, signature)
                .map_err(|_| "ECDSAP384SHA384 verify failed".to_owned())
        }
        DNSSEC_ALG_ED25519 => {
            if public_key.len() != 32 {
                return Err("ED25519 pubkey должен быть 32 байта".to_owned());
            }
            UnparsedPublicKey::new(&ED25519, public_key)
                .verify(message, signature)
                .map_err(|_| "ED25519 verify failed".to_owned())
        }
        DNSSEC_ALG_RSASHA256 => {
            let der = rfc3110_rsa_dnskey_to_der(public_key)?;
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &der)
                .verify(message, signature)
                .map_err(|_| "RSASHA256 verify failed".to_owned())
        }
        other => Err(format!("неподдерживаемый алгоритм DNSSEC {other}")),
    }
}

/// Конвертирует RFC 3110 DNSKEY RSA (`exp_len || exponent || modulus`) в ASN.1 DER `RSAPublicKey`.
fn rfc3110_rsa_dnskey_to_der(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 4 {
        return Err("слишком короткий RFC 3110 RSA ключ".to_owned());
    }
    let (exp_len, exp_start) = if raw[0] == 0 {
        if raw.len() < 3 {
            return Err("некорректная длина экспоненты RSA".to_owned());
        }
        (usize::from(u16::from_be_bytes([raw[1], raw[2]])), 3usize)
    } else {
        (usize::from(raw[0]), 1usize)
    };
    if exp_len == 0 || exp_start + exp_len >= raw.len() {
        return Err("некорректные границы экспоненты/модуля RSA".to_owned());
    }
    let exp = &raw[exp_start..exp_start + exp_len];
    let modulus = &raw[exp_start + exp_len..];

    let mut body = Vec::with_capacity(modulus.len() + exp.len() + 16);
    encode_der_integer(&mut body, modulus);
    encode_der_integer(&mut body, exp);

    let mut der = Vec::with_capacity(body.len() + 8);
    der.push(0x30); // SEQUENCE
    encode_der_len(&mut der, body.len());
    der.extend_from_slice(&body);
    Ok(der)
}

fn encode_der_integer(out: &mut Vec<u8>, bytes: &[u8]) {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map_or(&bytes[bytes.len().saturating_sub(1)..], |i| &bytes[i..]);
    let need_zero = trimmed.first().is_some_and(|&b| (b & 0x80) != 0);
    out.push(0x02); // INTEGER
    encode_der_len(out, trimmed.len() + usize::from(need_zero));
    if need_zero {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}
