//! 100% Safe-Rust встроенный итеративный DNSSEC-рекурсор (`TI-03` / `TI-05`, ZERO `ring`):
//! - итеративное разрешение от `root_hints` (`UDP` + автоматический `TCP` fallback при `TC=1`);
//! - `QNAME minimisation` (RFC 9156), рандомизация `0x20` с проверкой точного эхо регистра;
//! - строгий bailiwick `harden-glue`, очистка out-of-bailiwick записей финального ответа,
//!   преследование cross-zone `CNAME` и sub-resolution для glueless `NS`;
//! - TTL-ограниченный негативный кэш `harden-below-nxdomain` (RFC 8020 + RFC 2308), применяющий
//!   поддерево строго для DNSSEC-валидированных `NXDOMAIN`;
//! - жёсткие квоты против `NXNSAttack` и `KeyTrap` (`CVE-2023-50387`);
//! - встроенные фильтры `rpz-nsdname` и `rpz-nsip` (`<= 5000` записей -> `NXDOMAIN + EDE 15`);
//! - полная криптографическая цепочка `DNSSEC` (`DS -> DNSKEY -> RRSIG` + `NSEC`/`NSEC3` доказательства
//!   отсутствия для insecure delegation, `NXDOMAIN`, `NODATA` и wildcard-синтеза) на `aws-lc-rs`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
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
    DNS_FLAG_AA, DNS_FLAG_CD, DNS_FLAG_QR, DNS_FLAG_TC, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_DNSKEY, DNS_TYPE_DS, DNS_TYPE_MX,
    DNS_TYPE_NS, DNS_TYPE_NSEC, DNS_TYPE_NSEC3, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_RRSIG,
    DNS_TYPE_SOA, DNS_TYPE_SRV, DnskeyRecord, DsRecord, EDE_BLOCKED, EDE_DNSSEC_BOGUS, Nsec3Record,
    NsecRecord, ParsedDnsPacket, ParsedDnsRr, RrsigRecord, build_iterative_edns0_query,
    build_nxdomain_with_ede, build_plain_nxdomain_response, build_servfail_with_ede,
    compute_dnskey_key_tag, decode_dns_name, encode_dns_name, extract_edns_do_bit,
    nsec_bitmap_has_type, parse_dns_query, parse_dnskey_rdata, parse_ds_rdata,
    parse_full_dns_packet, parse_nsec_rdata, parse_nsec3_rdata, parse_rrsig_rdata, parse_soa_rdata,
    rebuild_dns_response,
};
use crate::proxy_engine::query_tcp_dns;

/// Абсолютный потолок итеративных запросов на один клиентский DNS-запрос (защита от NXNSAttack).
pub const MAX_TOTAL_ITERATIVE_QUERIES: usize = 32;
/// Потолок негативного кэша `harden-below-nxdomain`.
pub const MAX_NXDOMAIN_CACHE_ENTRIES: usize = 4096;
/// Потолок криптографических проверок `RRSIG` на один RRset (защита от KeyTrap CVE-2023-50387).
pub const MAX_SIG_VERIFICATIONS_PER_RRSET: usize = 8;
/// Суммарный потолок криптографических проверок на один клиентский DNS-запрос (KeyTrap).
pub const MAX_CRYPTO_VALIDATIONS_PER_QUERY: usize = 32;
/// Потолок числа ключей `DNSKEY` в одной зоне.
pub const MAX_DNSKEYS_PER_ZONE: usize = 32;
/// Потолок числа записей `DS` на делегирование.
pub const MAX_DS_PER_ZONE: usize = 16;
/// Потолок числа итераций `NSEC3` (RFC 9276 / защита от CPU DoS).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;
/// Потолок числа вычислений хеша `NSEC3` на один клиентский запрос.
pub const MAX_NSEC3_HASH_CALCS: usize = 64;
/// Потолок длины цепочки `CNAME`.
pub const MAX_CNAME_CHAIN_HOPS: usize = 8;
/// Максимальная глубина рекурсивного разрешения glueless `NS`.
pub const MAX_GLUELESS_DEPTH: usize = 2;
/// Максимум glueless `NS`, разрешаемых на одном делегировании.
pub const MAX_GLUELESS_NS_RESOLVES: usize = 2;

/// Алгоритмы DNSSEC, поддерживаемые встроенным валидатором на `aws-lc-rs`.
pub const DNSSEC_ALG_RSASHA256: u8 = 8;
pub const DNSSEC_ALG_ECDSAP256SHA256: u8 = 13;
pub const DNSSEC_ALG_ECDSAP384SHA384: u8 = 14;
pub const DNSSEC_ALG_ED25519: u8 = 15;

/// Типы дайджестов DS (RFC 4034 / RFC 6605).
pub const DS_DIGEST_SHA256: u8 = 2;
pub const DS_DIGEST_SHA384: u8 = 4;

/// Тип RR `DNAME` (RFC 6672), проверяется при поиске Closest Encloser в `NSEC3`.
const DNS_TYPE_DNAME: u16 = 39;

/// Снимок одного итеративного ответа (используется и для аудита тестов QNAME minimisation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursorStats {
    pub total_queries_sent: usize,
    pub dnssec_validated: bool,
    pub blocked_by_rpz_ns: bool,
    pub rejected_out_of_bailiwick_glue: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NegativeCacheEntry {
    expires_at_unix: u64,
    dnssec_validated: bool,
}

#[derive(Default)]
struct ValidationBudget {
    crypto_ops: usize,
    nsec3_hashes: usize,
    hash_cache: BTreeMap<(Vec<u8>, u16, String), [u8; 20]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ValidatedRrsetInfo {
    /// Если подпись была сгенерирована из wildcard-записи (`sig.labels < rr_labels`),
    /// здесь хранится базовое имя (source of synthesis без `*.`).
    wildcard_base: Option<String>,
}

/// Встроенный 100% safe-Rust итеративный DNSSEC-рекурсор.
#[derive(Clone)]
pub struct SafeRustRecursor {
    pub cfg: RustRecursorConfig,
    /// Таблица портов по IP для лабораторных/моковых иерархий (в проде пуста -> порт 53).
    pub port_overrides: BTreeMap<IpAddr, u16>,
    /// TTL-ограниченный негативный кэш `harden-below-nxdomain` (RFC 8020 + RFC 2308).
    nxdomain_zones: Arc<Mutex<BTreeMap<String, NegativeCacheEntry>>>,
}

impl SafeRustRecursor {
    #[must_use]
    pub fn new(cfg: RustRecursorConfig) -> Self {
        Self {
            cfg,
            port_overrides: BTreeMap::new(),
            nxdomain_zones: Arc::new(Mutex::new(BTreeMap::new())),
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

    fn lookup_cached_nxdomain(&self, qname: &str, now_unix: u64) -> Option<bool> {
        let norm = normalize_zone_name(qname);
        if norm.is_empty() {
            return None;
        }
        let Ok(mut guard) = self.nxdomain_zones.lock() else {
            return None;
        };
        guard.retain(|_, entry| entry.expires_at_unix > now_unix);
        for (nx, entry) in guard.iter() {
            if nx.is_empty() {
                continue;
            }
            if entry.dnssec_validated {
                // RFC 8020 subtree synthesis строго для DNSSEC-валидированного NXDOMAIN
                if is_subdomain_or_equal(&norm, nx) {
                    return Some(true);
                }
            } else if norm == *nx {
                // Неподписанный NXDOMAIN никогда не отравляет дочерние/соседние поддеревья!
                return Some(false);
            }
        }
        None
    }

    fn record_nxdomain_zone(
        &self,
        qname: &str,
        authorities: &[ParsedDnsRr],
        scope_zone: &str,
        now_unix: u64,
        dnssec_validated: bool,
    ) {
        let norm = normalize_zone_name(qname);
        if norm.is_empty() {
            return;
        }
        // RFC 2308 §5: негативный TTL берём строго из in-bailiwick SOA (`min(SOA.ttl, SOA.minimum)`)
        let Some(raw_ttl) = authorities.iter().find_map(|rr| {
            if rr.rtype == DNS_TYPE_SOA && is_in_bailiwick(&rr.name, scope_zone) {
                parse_soa_rdata(&rr.rdata).map(|soa| u64::from(rr.ttl.min(soa.minimum)))
            } else {
                None
            }
        }) else {
            return;
        };
        let ttl = if dnssec_validated {
            raw_ttl.clamp(5, 900)
        } else {
            raw_ttl.clamp(5, 120)
        };
        let expires_at_unix = now_unix.saturating_add(ttl);
        if let Ok(mut guard) = self.nxdomain_zones.lock() {
            guard.retain(|_, entry| entry.expires_at_unix > now_unix);
            if guard.len() >= MAX_NXDOMAIN_CACHE_ENTRIES
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at_unix)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
            guard.insert(
                norm,
                NegativeCacheEntry {
                    expires_at_unix,
                    dnssec_validated,
                },
            );
        }
    }

    /// Выполняет полное итеративное разрешение + криптографическую валидацию DNSSEC.
    pub async fn resolve_iterative(
        &self,
        client_query: &[u8],
        now_unix_override: Option<u64>,
    ) -> Result<(Vec<u8>, RecursorStats), String> {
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
        let mut budget = ValidationBudget::default();
        let resp = self
            .resolve_iterative_inner(client_query, now_unix, 0, &mut stats, &mut budget)
            .await?;
        Ok((resp, stats))
    }

    fn resolve_iterative_inner<'a>(
        &'a self,
        client_query: &'a [u8],
        now_unix: u64,
        glueless_depth: usize,
        stats: &'a mut RecursorStats,
        budget: &'a mut ValidationBudget,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            let (client_hdr, client_q) = parse_dns_query(client_query)
                .ok_or_else(|| "recursor: некорректный клиентский DNS-запрос".to_owned())?;
            let client_do = extract_edns_do_bit(client_query);
            let client_cd = (client_hdr.flags & DNS_FLAG_CD) != 0;
            let mut target_qname = normalize_zone_name(&client_q.qname);

            // 1. RFC 8020 + RFC 2308 TTL-ограниченный негативный кэш (без ложного `EDE 15: Blocked`)
            if let Some(validated) = self.lookup_cached_nxdomain(&target_qname, now_unix) {
                let effective_ad = validated && !client_cd;
                stats.dnssec_validated = effective_ad;
                let resp = build_plain_nxdomain_response(client_query)
                    .ok_or_else(|| "build nxdomain failed".to_owned())?;
                return Ok(crate::dns_wire::set_dns_ad_flag(&resp, effective_ad));
            }

            if self.cfg.root_hints.is_empty() {
                return Err("recursor: пустой список root_hints".to_owned());
            }

            let max_depth = usize::from(self.cfg.max_delegation_depth.clamp(1, 16));
            let max_ns_per_level = usize::from(self.cfg.max_ns_queries_per_level.clamp(1, 4));
            // RFC 4035 §3.2.2: при `CD=1` локальная DNSSEC-блокировка отключена (`AD=0`),
            // но при `DO=1` всё равно запрашиваем DNSSEC-записи у авторитетного сервера для клиента.
            let want_dnssec = self.cfg.dnssec_validate && !client_cd;
            let upstream_do = want_dnssec || client_do;

            let mut current_zone = String::new(); // "." (корень)
            let mut qmin_cursor = String::new();
            let mut current_servers: Vec<SocketAddr> = self.cfg.root_hints.clone();

            let mut active_ds_set: Vec<DsRecord> = self
                .cfg
                .trust_anchors_ds
                .iter()
                .filter(|ta| normalize_zone_name(&ta.zone) == current_zone)
                .filter_map(trust_anchor_to_ds)
                .collect();
            let mut zone_dnskeys_cache: BTreeMap<String, Vec<(u16, DnskeyRecord)>> =
                BTreeMap::new();
            let mut chain_is_signed = want_dnssec && !active_ds_set.is_empty();

            let mut accumulated_cname_answers: Vec<ParsedDnsRr> = Vec::new();
            let mut seen_cnames: BTreeSet<String> = BTreeSet::new();
            let mut cname_hops: usize = 0;
            let mut all_cname_hops_validated = true;

            for _depth in 0..(max_depth + MAX_CNAME_CHAIN_HOPS * 4) {
                if _depth >= max_depth && cname_hops == 0 {
                    let sf = build_servfail_with_ede(
                        client_query,
                        EDE_DNSSEC_BOGUS,
                        "max-delegation-depth-exceeded",
                    )
                    .ok_or_else(|| "build servfail".to_owned())?;
                    return Ok(sf);
                }
                if stats.total_queries_sent >= MAX_TOTAL_ITERATIVE_QUERIES {
                    let sf = build_servfail_with_ede(
                        client_query,
                        EDE_DNSSEC_BOGUS,
                        "nxnsattack-query-budget-exceeded",
                    )
                    .ok_or_else(|| "build servfail".to_owned())?;
                    return Ok(sf);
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
                        return Ok(resp);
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
                            stats,
                            budget,
                        )
                        .await;
                    match dnskey_res {
                        Ok(keys) => {
                            zone_dnskeys_cache.insert(current_zone.clone(), keys);
                        }
                        Err(reason) => {
                            let sf =
                                build_servfail_with_ede(client_query, EDE_DNSSEC_BOGUS, &reason)
                                    .ok_or_else(|| "build servfail".to_owned())?;
                            return Ok(sf);
                        }
                    }
                }

                // QNAME minimisation (RFC 9156): на промежуточных серверах посылаем только следующую метку!
                let (step_qname, step_qtype, is_final_step) = if self.cfg.qname_minimisation {
                    match qname_minimisation_next_label(&qmin_cursor, &target_qname) {
                        Some(next_lbl) if next_lbl != target_qname => {
                            (next_lbl, DNS_TYPE_NS, false)
                        }
                        _ => (target_qname.clone(), client_q.qtype, true),
                    }
                } else {
                    (target_qname.clone(), client_q.qtype, true)
                };

                let (_raw_resp, parsed) = match self
                    .send_iterative_query(
                        &current_servers,
                        &step_qname,
                        step_qtype,
                        upstream_do,
                        max_ns_per_level,
                        stats,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        let sf = build_servfail_with_ede(client_query, EDE_DNSSEC_BOGUS, &e)
                            .ok_or_else(|| "build servfail".to_owned())?;
                        return Ok(sf);
                    }
                };

                let rcode = parsed.header.flags & 0x000F;
                let is_aa = (parsed.header.flags & DNS_FLAG_AA) != 0;

                // Обработка NXDOMAIN с обязательным NSEC/NSEC3 доказательством в подписанной зоне!
                if rcode == DNS_RCODE_NXDOMAIN {
                    let clean_auth: Vec<ParsedDnsRr> = parsed
                        .authorities
                        .iter()
                        .filter(|rr| is_in_bailiwick(&rr.name, &current_zone))
                        .cloned()
                        .collect();
                    let clean_add: Vec<ParsedDnsRr> = parsed
                        .additionals
                        .iter()
                        .filter(|rr| {
                            rr.rtype == DNS_TYPE_OPT || is_in_bailiwick(&rr.name, &current_zone)
                        })
                        .cloned()
                        .collect();

                    if chain_is_signed {
                        let zone_keys = zone_dnskeys_cache
                            .get(&current_zone)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if let Err(reason) = verify_signed_nxdomain_proof(
                            &step_qname,
                            &current_zone,
                            &clean_auth,
                            zone_keys,
                            now_unix,
                            budget,
                        ) {
                            let sf = build_servfail_with_ede(
                                client_query,
                                EDE_DNSSEC_BOGUS,
                                &format!("nxdomain-nsec-proof-bogus:{reason}"),
                            )
                            .ok_or_else(|| "build servfail".to_owned())?;
                            return Ok(sf);
                        }
                        stats.dnssec_validated = all_cname_hops_validated;
                    } else {
                        stats.dnssec_validated = false;
                    }

                    self.record_nxdomain_zone(
                        &step_qname,
                        &clean_auth,
                        &current_zone,
                        now_unix,
                        chain_is_signed,
                    );

                    let out_cnames = filter_rrs_for_client_do(
                        &accumulated_cname_answers,
                        client_do,
                        client_q.qtype,
                    );
                    let out_auth = filter_rrs_for_client_do(&clean_auth, client_do, client_q.qtype);
                    let out_add = filter_rrs_for_client_do(&clean_add, client_do, client_q.qtype);
                    let rebuilt = rebuild_dns_response(
                        client_query,
                        parsed.header.flags,
                        DNS_RCODE_NXDOMAIN,
                        stats.dnssec_validated,
                        &out_cnames,
                        &out_auth,
                        &out_add,
                    )
                    .ok_or_else(|| "rebuild nxdomain failed".to_owned())?;
                    return Ok(rebuilt);
                }

                // Проверяем, является ли ответ делегированием (NS в Authority без финального ответа)
                let referral_ns: Vec<ParsedDnsRr> = parsed
                    .authorities
                    .iter()
                    .filter(|rr| rr.rtype == DNS_TYPE_NS)
                    .cloned()
                    .collect();

                if !referral_ns.is_empty()
                    && (!is_aa || !is_final_step)
                    && parsed.answers.is_empty()
                {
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
                        return Ok(sf);
                    }

                    // Проверка `rpz-nsdname` на имена NS в делегировании (строго ДО фильтрации glue!)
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
                                return Ok(resp);
                            }
                            ns_hosts.push(normalize_zone_name(&ns_host));
                        }
                    }

                    // DNSSEC валидация `DS` делегирования в родительской зоне —
                    // при отсутствии `DS` в подписанном родителе ТРЕБУЕТСЯ криптографическое NSEC/NSEC3 доказательство!
                    if chain_is_signed {
                        let parent_keys = zone_dnskeys_cache
                            .get(&current_zone)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let ds_rrs: Vec<ParsedDnsRr> = parsed
                            .authorities
                            .iter()
                            .filter(|rr| {
                                rr.rtype == DNS_TYPE_DS
                                    && normalize_zone_name(&rr.name) == child_zone
                            })
                            .cloned()
                            .collect();
                        let ds_rrsigs: Vec<RrsigRecord> = parsed
                            .authorities
                            .iter()
                            .filter(|rr| {
                                rr.rtype == DNS_TYPE_RRSIG
                                    && normalize_zone_name(&rr.name) == child_zone
                            })
                            .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
                            .filter(|sig| sig.type_covered == DNS_TYPE_DS)
                            .collect();

                        if !ds_rrs.is_empty() {
                            if ds_rrs.len() > MAX_DS_PER_ZONE {
                                let sf = build_servfail_with_ede(
                                    client_query,
                                    EDE_DNSSEC_BOGUS,
                                    "keytrap-ds-limit-exceeded",
                                )
                                .ok_or_else(|| "build servfail".to_owned())?;
                                return Ok(sf);
                            }
                            if let Err(reason) = verify_rrset_for_zone(
                                &ds_rrs,
                                &ds_rrsigs,
                                parent_keys,
                                &current_zone,
                                now_unix,
                                budget,
                            ) {
                                let sf = build_servfail_with_ede(
                                    client_query,
                                    EDE_DNSSEC_BOGUS,
                                    &format!("ds-rrsig-bogus:{reason}"),
                                )
                                .ok_or_else(|| "build servfail".to_owned())?;
                                return Ok(sf);
                            }
                            let parsed_ds: Vec<DsRecord> = ds_rrs
                                .iter()
                                .filter_map(|rr| parse_ds_rdata(&rr.rdata))
                                .collect();
                            let supported_ds: Vec<DsRecord> = parsed_ds
                                .into_iter()
                                .filter(|ds| {
                                    is_supported_dnssec_alg(ds.algorithm)
                                        && (ds.digest_type == DS_DIGEST_SHA256
                                            || ds.digest_type == DS_DIGEST_SHA384)
                                })
                                .collect();
                            if supported_ds.is_empty() {
                                // RFC 6840 §5.2: валидно подписанный DS с неподдерживаемым алгоритмом/дайджестом -> insecure
                                active_ds_set.clear();
                                chain_is_signed = false;
                            } else {
                                active_ds_set = supported_ds;
                                chain_is_signed = true;
                            }
                        } else {
                            // Нет DS от подписанного родителя -> ОБЯЗАТЕЛЬНО проверяем NSEC/NSEC3 доказательство отсутствия DS!
                            let explicit_child_ta: Vec<DsRecord> = self
                                .cfg
                                .trust_anchors_ds
                                .iter()
                                .filter(|ta| normalize_zone_name(&ta.zone) == child_zone)
                                .filter_map(trust_anchor_to_ds)
                                .collect();
                            if !explicit_child_ta.is_empty() {
                                active_ds_set = explicit_child_ta;
                                chain_is_signed = true;
                            } else {
                                if let Err(reason) = verify_insecure_delegation_proof(
                                    &child_zone,
                                    &current_zone,
                                    &parsed.authorities,
                                    parent_keys,
                                    now_unix,
                                    budget,
                                ) {
                                    let sf = build_servfail_with_ede(
                                        client_query,
                                        EDE_DNSSEC_BOGUS,
                                        &format!("ds-strip-downgrade-without-nsec-proof:{reason}"),
                                    )
                                    .ok_or_else(|| "build servfail".to_owned())?;
                                    return Ok(sf);
                                }
                                active_ds_set.clear();
                                chain_is_signed = false;
                            }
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
                        if let Some(ip) = parse_ip_rdata(add.rtype, &add.rdata) {
                            if let Some(cidr) = self.match_rpz_nsip(ip) {
                                stats.blocked_by_rpz_ns = true;
                                let resp = build_nxdomain_with_ede(
                                    client_query,
                                    EDE_BLOCKED,
                                    &format!("rpz-nsip={cidr}"),
                                )
                                .ok_or_else(|| "build nxdomain".to_owned())?;
                                return Ok(resp);
                            }
                            next_servers.push(self.resolve_ns_socket(ip));
                        }
                    }

                    // Если in-bailiwick glue отсутствует (glueless NS делегирование, например ns1.dns-provider.net),
                    // разрешаем out-of-bailiwick NS отдельным итеративным подзапросом с общей квотой!
                    if next_servers.is_empty() && glueless_depth < MAX_GLUELESS_DEPTH {
                        let external_ns: Vec<String> = ns_hosts
                            .iter()
                            .filter(|h| !is_subdomain_or_equal(h, &child_zone))
                            .take(MAX_GLUELESS_NS_RESOLVES)
                            .cloned()
                            .collect();
                        for ns_host in external_ns {
                            if stats.total_queries_sent >= MAX_TOTAL_ITERATIVE_QUERIES {
                                break;
                            }
                            let ns_ips = self
                                .resolve_glueless_ns_ips(
                                    &ns_host,
                                    now_unix,
                                    glueless_depth + 1,
                                    stats,
                                    budget,
                                )
                                .await;
                            for ip in ns_ips {
                                if let Some(cidr) = self.match_rpz_nsip(ip) {
                                    stats.blocked_by_rpz_ns = true;
                                    let resp = build_nxdomain_with_ede(
                                        client_query,
                                        EDE_BLOCKED,
                                        &format!("rpz-nsip={cidr}"),
                                    )
                                    .ok_or_else(|| "build nxdomain".to_owned())?;
                                    return Ok(resp);
                                }
                                next_servers.push(self.resolve_ns_socket(ip));
                            }
                            if !next_servers.is_empty() {
                                break;
                            }
                        }
                    }

                    if next_servers.is_empty() {
                        let sf = build_servfail_with_ede(
                            client_query,
                            EDE_DNSSEC_BOGUS,
                            "no-in-bailiwick-glue-for-delegation",
                        )
                        .ok_or_else(|| "build servfail".to_owned())?;
                        return Ok(sf);
                    }

                    current_zone = child_zone.clone();
                    qmin_cursor = child_zone;
                    current_servers = next_servers;
                    continue;
                }

                // Если QNAME minimisation ещё не дошёл до финального имени, но сервер уже авторитетен
                // для текущей зоны без подделегирования, продвигаем только курсор `qmin_cursor`, сохраняя `current_zone`!
                if !is_final_step && is_aa {
                    qmin_cursor = step_qname;
                    continue;
                }

                // Очищаем секции ответа от out-of-bailiwick записей ДО валидации и возврата клиенту!
                let mut clean_answers: Vec<ParsedDnsRr> = parsed
                    .answers
                    .iter()
                    .filter(|rr| is_in_bailiwick(&rr.name, &current_zone))
                    .cloned()
                    .collect();
                let clean_auth: Vec<ParsedDnsRr> = parsed
                    .authorities
                    .iter()
                    .filter(|rr| is_in_bailiwick(&rr.name, &current_zone))
                    .cloned()
                    .collect();
                let clean_add: Vec<ParsedDnsRr> = parsed
                    .additionals
                    .iter()
                    .filter(|rr| {
                        rr.rtype == DNS_TYPE_OPT || is_in_bailiwick(&rr.name, &current_zone)
                    })
                    .cloned()
                    .collect();

                // Финальный ответ получен! Проверяем связность Answer с `target_qname`/`qtype`
                // (отбрасываем чужие/нерелевантные записи зоны, предотвращая обход signed NODATA и отравление кэша/snoop).
                let mut hop_validated = false;
                let mut traced_chain: Option<TracedAnswerChain> = None;
                let mut in_zone_cname_nodata_proven = false;

                if rcode == DNS_RCODE_NOERROR {
                    let traced = match trace_relevant_answer_chain(
                        &target_qname,
                        client_q.qtype,
                        &clean_answers,
                    ) {
                        Ok(t) => t,
                        Err(reason) => {
                            let sf =
                                build_servfail_with_ede(client_query, EDE_DNSSEC_BOGUS, reason)
                                    .ok_or_else(|| "build servfail".to_owned())?;
                            return Ok(sf);
                        }
                    };
                    clean_answers = traced.relevant_with_rrsig.clone();

                    if chain_is_signed {
                        let zone_keys = zone_dnskeys_cache
                            .get(&current_zone)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let answer_sigs: Vec<(String, RrsigRecord)> = clean_answers
                            .iter()
                            .filter(|rr| rr.rtype == DNS_TYPE_RRSIG)
                            .filter_map(|rr| {
                                parse_rrsig_rdata(&rr.rdata)
                                    .map(|sig| (normalize_zone_name(&rr.name), sig))
                            })
                            .collect();

                        if !traced.relevant_non_rrsig.is_empty() {
                            // Группируем по (owner, rtype) и валидируем каждый релевантный RRset строго со СВОИМ owner RRSIG!
                            let mut by_rrset: BTreeMap<(String, u16), Vec<ParsedDnsRr>> =
                                BTreeMap::new();
                            for rr in &traced.relevant_non_rrsig {
                                by_rrset
                                    .entry((normalize_zone_name(&rr.name), rr.rtype))
                                    .or_default()
                                    .push(rr.clone());
                            }
                            let mut wildcard_checks: Vec<(String, String)> = Vec::new();
                            for ((rr_owner, rtype), rrset) in by_rrset {
                                let matching_sigs: Vec<RrsigRecord> = answer_sigs
                                    .iter()
                                    .filter(|(sig_owner, s)| {
                                        sig_owner == &rr_owner && s.type_covered == rtype
                                    })
                                    .map(|(_, s)| s.clone())
                                    .collect();
                                match verify_rrset_for_zone(
                                    &rrset,
                                    &matching_sigs,
                                    zone_keys,
                                    &current_zone,
                                    now_unix,
                                    budget,
                                ) {
                                    Ok(info) => {
                                        if let Some(wc_base) = info.wildcard_base {
                                            wildcard_checks.push((rr_owner, wc_base));
                                        }
                                    }
                                    Err(reason) => {
                                        let sf = build_servfail_with_ede(
                                            client_query,
                                            EDE_DNSSEC_BOGUS,
                                            &format!("answer-rrsig-bogus:{reason}"),
                                        )
                                        .ok_or_else(|| "build servfail".to_owned())?;
                                        return Ok(sf);
                                    }
                                }
                            }
                            // RFC 4035 §5.3.4 / RFC 5155 §7.2.6: wildcard-ответ обязан сопровождаться NSEC/NSEC3!
                            for (rr_owner, wc_base) in wildcard_checks {
                                if let Err(reason) = verify_wildcard_nonexistence_proof(
                                    &rr_owner,
                                    &wc_base,
                                    &current_zone,
                                    &clean_auth,
                                    zone_keys,
                                    now_unix,
                                    budget,
                                ) {
                                    let sf = build_servfail_with_ede(
                                        client_query,
                                        EDE_DNSSEC_BOGUS,
                                        &format!("wildcard-nsec-proof-bogus:{reason}"),
                                    )
                                    .ok_or_else(|| "build servfail".to_owned())?;
                                    return Ok(sf);
                                }
                            }
                        }

                        if traced.answered_target {
                            hop_validated = true;
                        } else if traced.local_cname_hops == 0 {
                            // Signed NODATA: отсутствие релевантного ответа (даже если MITM подбросил
                            // валидно подписанную запись соседнего хоста!) обязано иметь NSEC/NSEC3 доказательство!
                            if let Err(reason) = verify_signed_nodata_proof(
                                &target_qname,
                                client_q.qtype,
                                &current_zone,
                                &clean_auth,
                                zone_keys,
                                now_unix,
                                budget,
                            ) {
                                let sf = build_servfail_with_ede(
                                    client_query,
                                    EDE_DNSSEC_BOGUS,
                                    &format!("nodata-nsec-proof-bogus:{reason}"),
                                )
                                .ok_or_else(|| "build servfail".to_owned())?;
                                return Ok(sf);
                            }
                            hop_validated = true;
                        } else {
                            // Получена валидно подписанная цепочка CNAME до `traced.final_owner` без целевого `qtype`.
                            if is_in_bailiwick(&traced.final_owner, &current_zone)
                                && !clean_auth.is_empty()
                                && verify_signed_nodata_proof(
                                    &traced.final_owner,
                                    client_q.qtype,
                                    &current_zone,
                                    &clean_auth,
                                    zone_keys,
                                    now_unix,
                                    budget,
                                )
                                .is_ok()
                            {
                                in_zone_cname_nodata_proven = true;
                            }
                            hop_validated = true;
                        }
                    }

                    traced_chain = Some(traced);
                }

                // Преследование цепочки `CNAME`: при обрыве, цикле или превышении MAX_CNAME_CHAIN_HOPS
                // возвращаем `SERVFAIL` (`EDE_DNSSEC_BOGUS`), НИКОГДА не оставляя `AD=1` без доказательства!
                if rcode == DNS_RCODE_NOERROR
                    && is_final_step
                    && !in_zone_cname_nodata_proven
                    && let Some(traced) = traced_chain
                    && !traced.answered_target
                    && traced.local_cname_hops > 0
                {
                    if traced.final_owner.is_empty()
                        || cname_hops.saturating_add(traced.local_cname_hops) > MAX_CNAME_CHAIN_HOPS
                        || !seen_cnames.insert(traced.final_owner.clone())
                    {
                        let sf = build_servfail_with_ede(
                            client_query,
                            EDE_DNSSEC_BOGUS,
                            "cname-chain-loop-or-limit-exceeded",
                        )
                        .ok_or_else(|| "build servfail".to_owned())?;
                        return Ok(sf);
                    }
                    accumulated_cname_answers.extend(clean_answers.iter().cloned());
                    all_cname_hops_validated &= hop_validated;
                    cname_hops = cname_hops.saturating_add(traced.local_cname_hops);
                    target_qname = traced.final_owner;
                    current_zone = String::new();
                    qmin_cursor = String::new();
                    current_servers = self.cfg.root_hints.clone();
                    active_ds_set = self
                        .cfg
                        .trust_anchors_ds
                        .iter()
                        .filter(|ta| normalize_zone_name(&ta.zone) == current_zone)
                        .filter_map(trust_anchor_to_ds)
                        .collect();
                    chain_is_signed = want_dnssec && !active_ds_set.is_empty();
                    continue;
                }

                stats.dnssec_validated = all_cname_hops_validated && hop_validated;
                let mut final_answers = accumulated_cname_answers;
                final_answers.extend(clean_answers);
                let out_answers =
                    filter_rrs_for_client_do(&final_answers, client_do, client_q.qtype);
                let out_auth = filter_rrs_for_client_do(&clean_auth, client_do, client_q.qtype);
                let out_add = filter_rrs_for_client_do(&clean_add, client_do, client_q.qtype);

                let rebuilt = rebuild_dns_response(
                    client_query,
                    parsed.header.flags,
                    rcode,
                    stats.dnssec_validated,
                    &out_answers,
                    &out_auth,
                    &out_add,
                )
                .ok_or_else(|| "rebuild final dns response failed".to_owned())?;
                return Ok(rebuilt);
            }

            let sf = build_servfail_with_ede(
                client_query,
                EDE_DNSSEC_BOGUS,
                "max-delegation-depth-exceeded",
            )
            .ok_or_else(|| "build servfail".to_owned())?;
            Ok(sf)
        })
    }

    async fn resolve_glueless_ns_ips(
        &self,
        ns_host: &str,
        now_unix: u64,
        next_depth: usize,
        stats: &mut RecursorStats,
        budget: &mut ValidationBudget,
    ) -> Vec<IpAddr> {
        let target = normalize_zone_name(ns_host);
        let mut ips = Vec::new();
        for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
            let sub_q = crate::dns_wire::build_test_dns_query(1, ns_host, qtype);
            let Ok(resp) = self
                .resolve_iterative_inner(&sub_q, now_unix, next_depth, stats, budget)
                .await
            else {
                continue;
            };
            let Some(parsed) = parse_full_dns_packet(&resp) else {
                continue;
            };
            if (parsed.header.flags & 0x000F) != DNS_RCODE_NOERROR {
                continue;
            }
            for rr in &parsed.answers {
                if (rr.rtype == DNS_TYPE_A || rr.rtype == DNS_TYPE_AAAA)
                    && normalize_zone_name(&rr.name) == target
                    && let Some(ip) = parse_ip_rdata(rr.rtype, &rr.rdata)
                    && !ips.contains(&ip)
                {
                    ips.push(ip);
                }
            }
            if !ips.is_empty() {
                break;
            }
        }
        ips
    }

    async fn fetch_and_validate_zone_dnskeys(
        &self,
        zone: &str,
        servers: &[SocketAddr],
        expected_ds: &[DsRecord],
        now_unix: u64,
        stats: &mut RecursorStats,
        budget: &mut ValidationBudget,
    ) -> Result<Vec<(u16, DnskeyRecord)>, String> {
        if expected_ds.len() > MAX_DS_PER_ZONE {
            return Err("keytrap: превышен лимит DS записей в зоне".to_owned());
        }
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
        if dnskey_rrs.len() > MAX_DNSKEYS_PER_ZONE {
            return Err(format!(
                "keytrap: превышен лимит DNSKEY ({} > {MAX_DNSKEYS_PER_ZONE}) для зоны '{zone}'",
                dnskey_rrs.len()
            ));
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
            .filter(|rr| rr.rtype == DNS_TYPE_RRSIG && normalize_zone_name(&rr.name) == zone)
            .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
            .filter(|s| s.type_covered == DNS_TYPE_DNSKEY)
            .collect();
        verify_rrset_for_zone(&dnskey_rrs, &sigs, &parsed_keys, zone, now_unix, budget)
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
            SystemRandom::new()
                .fill(&mut entropy)
                .map_err(|_| "recursor: сбой CSPRNG при генерации энтропии запроса".to_owned())?;
            let txid = u16::from_be_bytes([entropy[0], entropy[1]]);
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

fn parse_ip_rdata(rtype: u16, rdata: &[u8]) -> Option<IpAddr> {
    match rtype {
        DNS_TYPE_A if rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
            rdata[0], rdata[1], rdata[2], rdata[3],
        ))),
        DNS_TYPE_AAAA if rdata.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(rdata);
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

const fn is_supported_dnssec_alg(alg: u8) -> bool {
    matches!(
        alg,
        DNSSEC_ALG_RSASHA256
            | DNSSEC_ALG_ECDSAP256SHA256
            | DNSSEC_ALG_ECDSAP384SHA384
            | DNSSEC_ALG_ED25519
    )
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

/// Возвращает количество меток DNS-имени по RFC 4034 §3.1.3 (без корневой метки и без ведущей `*`).
#[must_use]
pub fn dnssec_label_count(name: &str) -> usize {
    let norm = normalize_zone_name(name);
    if norm.is_empty() {
        return 0;
    }
    let mut parts = norm.split('.');
    let first = parts.next();
    let rest = parts.count();
    if first == Some("*") { rest } else { rest + 1 }
}

/// Канонический порядок DNS-имён по RFC 4034 Section 6.1 (сравнение меток справа налево).
#[must_use]
pub fn canon_dns_cmp(a: &str, b: &str) -> Ordering {
    let na = normalize_zone_name(a);
    let nb = normalize_zone_name(b);
    let la: Vec<&str> = if na.is_empty() {
        Vec::new()
    } else {
        na.split('.').collect()
    };
    let lb: Vec<&str> = if nb.is_empty() {
        Vec::new()
    } else {
        nb.split('.').collect()
    };
    let mut ia = la.iter().rev();
    let mut ib = lb.iter().rev();
    loop {
        match (ia.next(), ib.next()) {
            (Some(sa), Some(sb)) => match sa.as_bytes().cmp(sb.as_bytes()) {
                Ordering::Equal => {}
                ord => return ord,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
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

/// Декодирует 32-символьный RFC 4648 §7 Base32Hex SHA-1 дайджест владельца записи `NSEC3`.
#[must_use]
pub fn decode_base32hex_sha1(label: &str) -> Option<[u8; 20]> {
    let bytes = label.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'v' => Some(b - b'a' + 10),
            b'A'..=b'V' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 20];
    for (chunk_idx, chunk) in bytes.chunks_exact(8).enumerate() {
        let mut acc = 0u64;
        for &c in chunk {
            acc = (acc << 5) | u64::from(val(c)?);
        }
        let dst = chunk_idx * 5;
        out[dst] = ((acc >> 32) & 0xFF) as u8;
        out[dst + 1] = ((acc >> 24) & 0xFF) as u8;
        out[dst + 2] = ((acc >> 16) & 0xFF) as u8;
        out[dst + 3] = ((acc >> 8) & 0xFF) as u8;
        out[dst + 4] = (acc & 0xFF) as u8;
    }
    Some(out)
}

/// Кодирует 20-байтный SHA-1 дайджест `NSEC3` в 32-символьную нижнерегистровую метку Base32Hex (RFC 4648 §7).
#[must_use]
pub fn encode_base32hex_sha1(hash: &[u8; 20]) -> String {
    const ALPH: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity(32);
    for chunk in hash.chunks_exact(5) {
        let acc = (u64::from(chunk[0]) << 32)
            | (u64::from(chunk[1]) << 24)
            | (u64::from(chunk[2]) << 16)
            | (u64::from(chunk[3]) << 8)
            | u64::from(chunk[4]);
        for shift in [35, 30, 25, 20, 15, 10, 5, 0] {
            let idx = ((acc >> shift) & 0x1F) as usize;
            out.push(char::from(ALPH[idx]));
        }
    }
    out
}

/// Вычисляет `NSEC3` SHA-1 хеш (RFC 5155 Section 5) с жёстким лимитом итераций `<= MAX_NSEC3_ITERATIONS`.
pub fn compute_nsec3_hash(name: &str, salt: &[u8], iterations: u16) -> Result<[u8; 20], String> {
    if iterations > MAX_NSEC3_ITERATIONS {
        return Err(format!(
            "nsec3 iterations ({iterations}) превышает лимит {MAX_NSEC3_ITERATIONS}"
        ));
    }
    let wire = encode_dns_name(&normalize_zone_name(name));
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&wire);
    ctx.update(salt);
    let mut cur = ctx.finish();
    for _ in 0..iterations {
        let mut next_ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        next_ctx.update(cur.as_ref());
        next_ctx.update(salt);
        cur = next_ctx.finish();
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(cur.as_ref());
    Ok(out)
}

fn compute_nsec3_hash_budgeted(
    name: &str,
    salt: &[u8],
    iterations: u16,
    budget: &mut ValidationBudget,
) -> Result<[u8; 20], String> {
    let norm = normalize_zone_name(name);
    let key = (salt.to_vec(), iterations, norm.clone());
    if let Some(&cached) = budget.hash_cache.get(&key) {
        return Ok(cached);
    }
    if budget.nsec3_hashes >= MAX_NSEC3_HASH_CALCS {
        return Err("keytrap: превышен бюджет вычислений NSEC3-хешей".to_owned());
    }
    budget.nsec3_hashes += 1;
    let h = compute_nsec3_hash(&norm, salt, iterations)?;
    budget.hash_cache.insert(key, h);
    Ok(h)
}

fn nsec3_owner_hash(owner: &str, zone: &str) -> Option<[u8; 20]> {
    let o = normalize_zone_name(owner);
    let z = normalize_zone_name(zone);
    let label = if z.is_empty() {
        if o.contains('.') {
            return None;
        }
        o.as_str()
    } else {
        let suffix = format!(".{z}");
        let prefix = o.strip_suffix(&suffix)?;
        if prefix.contains('.') {
            return None;
        }
        prefix
    };
    decode_base32hex_sha1(label)
}

fn nsec_covers(owner: &str, next: &str, name: &str, zone: &str) -> bool {
    let o = normalize_zone_name(owner);
    let n = normalize_zone_name(next);
    let q = normalize_zone_name(name);
    if !is_subdomain_or_equal(&o, zone)
        || !is_subdomain_or_equal(&n, zone)
        || !is_subdomain_or_equal(&q, zone)
    {
        return false;
    }
    match canon_dns_cmp(&o, &n) {
        Ordering::Equal => canon_dns_cmp(&q, &o) == Ordering::Greater,
        Ordering::Less => {
            canon_dns_cmp(&o, &q) == Ordering::Less && canon_dns_cmp(&q, &n) == Ordering::Less
        }
        Ordering::Greater => {
            canon_dns_cmp(&q, &o) == Ordering::Greater || canon_dns_cmp(&q, &n) == Ordering::Less
        }
    }
}

fn nsec3_covers(owner_hash: &[u8; 20], next_hash: &[u8; 20], target: &[u8; 20]) -> bool {
    match owner_hash.cmp(next_hash) {
        Ordering::Equal => target != owner_hash,
        Ordering::Less => owner_hash < target && target < next_hash,
        Ordering::Greater => target > owner_hash || target < next_hash,
    }
}

fn wildcard_name_for(base: &str) -> String {
    let b = normalize_zone_name(base);
    if b.is_empty() {
        "*".to_owned()
    } else {
        format!("*.{b}")
    }
}

/// Возвращает пары `(ancestor, next_closer)` от самого глубокого строгого предка `qname` вверх до `zone`.
fn ancestor_next_closer_pairs(qname: &str, zone: &str) -> Vec<(String, String)> {
    let q = normalize_zone_name(qname);
    let z = normalize_zone_name(zone);
    if !is_strict_subdomain(&q, &z) {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    let mut cur = q;
    while cur != z {
        let parent = match cur.find('.') {
            Some(dot) => cur[dot + 1..].to_owned(),
            None => String::new(),
        };
        pairs.push((parent.clone(), cur));
        if parent == z {
            break;
        }
        cur = parent;
    }
    pairs
}

fn closest_encloser_for_nsec(owner: &str, next: &str, qname: &str, zone: &str) -> String {
    for (anc, _) in ancestor_next_closer_pairs(qname, zone) {
        if is_subdomain_or_equal(owner, &anc) || is_subdomain_or_equal(next, &anc) {
            return anc;
        }
    }
    normalize_zone_name(zone)
}

type VerifiedNsecPair = (Vec<(String, NsecRecord)>, Vec<([u8; 20], Nsec3Record)>);

fn collect_verified_nsecs(
    authorities: &[ParsedDnsRr],
    zone: &str,
    zone_keys: &[(u16, DnskeyRecord)],
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<VerifiedNsecPair, String> {
    let zone_norm = normalize_zone_name(zone);
    let auth_sigs: Vec<(String, RrsigRecord)> = authorities
        .iter()
        .filter(|rr| rr.rtype == DNS_TYPE_RRSIG)
        .filter_map(|rr| {
            parse_rrsig_rdata(&rr.rdata).map(|sig| (normalize_zone_name(&rr.name), sig))
        })
        .collect();

    let mut nsec_groups: BTreeMap<String, Vec<ParsedDnsRr>> = BTreeMap::new();
    let mut nsec3_groups: BTreeMap<String, Vec<ParsedDnsRr>> = BTreeMap::new();
    for rr in authorities {
        let owner = normalize_zone_name(&rr.name);
        if !is_subdomain_or_equal(&owner, &zone_norm) {
            continue;
        }
        if rr.rtype == DNS_TYPE_NSEC {
            nsec_groups.entry(owner).or_default().push(rr.clone());
        } else if rr.rtype == DNS_TYPE_NSEC3 {
            nsec3_groups.entry(owner).or_default().push(rr.clone());
        }
    }

    let mut verified_nsecs = Vec::new();
    for (owner, rrset) in nsec_groups {
        let sigs: Vec<RrsigRecord> = auth_sigs
            .iter()
            .filter(|(sig_owner, s)| sig_owner == &owner && s.type_covered == DNS_TYPE_NSEC)
            .map(|(_, s)| s.clone())
            .collect();
        let info = verify_rrset_for_zone(&rrset, &sigs, zone_keys, &zone_norm, now_unix, budget)?;
        if info.wildcard_base.is_some() {
            return Err("NSEC не может быть синтезирован через wildcard".to_owned());
        }
        for rr in rrset {
            let parsed =
                parse_nsec_rdata(&rr.rdata).ok_or_else(|| "невалидная RDATA NSEC".to_owned())?;
            verified_nsecs.push((owner.clone(), parsed));
        }
    }

    let mut verified_nsec3s = Vec::new();
    for (owner, rrset) in nsec3_groups {
        let sigs: Vec<RrsigRecord> = auth_sigs
            .iter()
            .filter(|(sig_owner, s)| sig_owner == &owner && s.type_covered == DNS_TYPE_NSEC3)
            .map(|(_, s)| s.clone())
            .collect();
        let info = verify_rrset_for_zone(&rrset, &sigs, zone_keys, &zone_norm, now_unix, budget)?;
        if info.wildcard_base.is_some() {
            return Err("NSEC3 не может быть синтезирован через wildcard".to_owned());
        }
        let Some(owner_hash) = nsec3_owner_hash(&owner, &zone_norm) else {
            return Err("невалидное Base32Hex имя владельца NSEC3".to_owned());
        };
        for rr in rrset {
            let parsed =
                parse_nsec3_rdata(&rr.rdata).ok_or_else(|| "невалидная RDATA NSEC3".to_owned())?;
            if parsed.hash_algorithm == 1 && parsed.next_hashed_owner.len() == 20 {
                verified_nsec3s.push((owner_hash, parsed));
            }
        }
    }

    Ok((verified_nsecs, verified_nsec3s))
}

fn find_nsec3_closest_encloser(
    qname: &str,
    zone: &str,
    nsec3s: &[([u8; 20], Nsec3Record)],
    budget: &mut ValidationBudget,
) -> Result<Option<(String, String, Nsec3Record)>, String> {
    let zone_norm = normalize_zone_name(zone);
    let pairs = ancestor_next_closer_pairs(qname, &zone_norm);
    if pairs.is_empty() || nsec3s.is_empty() {
        return Ok(None);
    }

    // Собираем уникальные параметры (iterations, salt) среди допустимых NSEC3
    let mut param_sets: Vec<(u16, Vec<u8>)> = Vec::new();
    for (_, rec) in nsec3s {
        if rec.iterations > MAX_NSEC3_ITERATIONS {
            return Err(format!(
                "nsec3 iterations ({}) превышает лимит {MAX_NSEC3_ITERATIONS}",
                rec.iterations
            ));
        }
        let p = (rec.iterations, rec.salt.clone());
        if !param_sets.contains(&p) {
            param_sets.push(p);
        }
    }

    for (iterations, salt) in param_sets {
        for (ce, next_closer) in &pairs {
            let h_ce = compute_nsec3_hash_budgeted(ce, &salt, iterations, budget)?;
            let ce_match = nsec3s.iter().find(|(oh, rec)| {
                oh == &h_ce
                    && rec.iterations == iterations
                    && rec.salt == salt
                    && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_DNAME)
                    && (*ce == zone_norm
                        || !(nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_NS)
                            && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_SOA)))
            });
            if ce_match.is_none() {
                continue;
            }
            let h_nc = compute_nsec3_hash_budgeted(next_closer, &salt, iterations, budget)?;
            if let Some((_, cov_rec)) = nsec3s.iter().find(|(oh, rec)| {
                if rec.iterations != iterations || rec.salt != salt {
                    return false;
                }
                let Ok(next_arr): Result<[u8; 20], _> = rec.next_hashed_owner.as_slice().try_into()
                else {
                    return false;
                };
                nsec3_covers(oh, &next_arr, &h_nc)
            }) {
                return Ok(Some((ce.clone(), next_closer.clone(), cov_rec.clone())));
            }
        }
    }

    Ok(None)
}

fn verify_insecure_delegation_proof(
    child_zone: &str,
    parent_zone: &str,
    authorities: &[ParsedDnsRr],
    parent_keys: &[(u16, DnskeyRecord)],
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<(), String> {
    let (nsecs, nsec3s) =
        collect_verified_nsecs(authorities, parent_zone, parent_keys, now_unix, budget)?;
    let child_norm = normalize_zone_name(child_zone);

    // 1. NSEC точное совпадение в точке делегирования: NS && !DS && !SOA && !CNAME
    for (owner, nsec) in &nsecs {
        if owner == &child_norm
            && nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_NS)
            && !nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_DS)
            && !nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_SOA)
            && !nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_CNAME)
        {
            return Ok(());
        }
    }

    // 2. NSEC3 точное совпадение H(child_zone): NS && !DS && !SOA && !CNAME
    for (owner_hash, rec) in &nsec3s {
        let h_child = compute_nsec3_hash_budgeted(&child_norm, &rec.salt, rec.iterations, budget)?;
        if owner_hash == &h_child
            && nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_NS)
            && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_DS)
            && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_SOA)
            && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_CNAME)
        {
            return Ok(());
        }
    }

    // 3. NSEC3 Opt-Out (RFC 5155 §7.2.7): Closest Encloser + покрывающий next_closer с флагом Opt-Out (0x01)
    if let Some((_, _, covering)) =
        find_nsec3_closest_encloser(&child_norm, parent_zone, &nsec3s, budget)?
        && (covering.flags & 0x01) != 0
    {
        return Ok(());
    }

    Err(
        "отсутствует валидное NSEC/NSEC3 доказательство отсутствия DS для insecure delegation"
            .to_owned(),
    )
}

fn verify_signed_nxdomain_proof(
    qname: &str,
    zone: &str,
    authorities: &[ParsedDnsRr],
    zone_keys: &[(u16, DnskeyRecord)],
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<(), String> {
    let zone_norm = normalize_zone_name(zone);
    let q_norm = normalize_zone_name(qname);

    // 1. В подписанной зоне NXDOMAIN обязан иметь валидную RRSIG(SOA)
    let soa_rrs: Vec<ParsedDnsRr> = authorities
        .iter()
        .filter(|rr| rr.rtype == DNS_TYPE_SOA && normalize_zone_name(&rr.name) == zone_norm)
        .cloned()
        .collect();
    if soa_rrs.is_empty() {
        return Err("отсутствует SOA в Authority для подписанного NXDOMAIN".to_owned());
    }
    let soa_sigs: Vec<RrsigRecord> = authorities
        .iter()
        .filter(|rr| rr.rtype == DNS_TYPE_RRSIG && normalize_zone_name(&rr.name) == zone_norm)
        .filter_map(|rr| parse_rrsig_rdata(&rr.rdata))
        .filter(|s| s.type_covered == DNS_TYPE_SOA)
        .collect();
    verify_rrset_for_zone(&soa_rrs, &soa_sigs, zone_keys, &zone_norm, now_unix, budget)?;

    // 2. Валидируем все NSEC/NSEC3 в Authority
    let (nsecs, nsec3s) =
        collect_verified_nsecs(authorities, &zone_norm, zone_keys, now_unix, budget)?;

    // 2a. NSEC: покрывает qname + покрывает `*.<closest_encloser>`
    // (RFC 6840 §4.1: отклоняем родительский delegation NSEC (`NS && !SOA`) для потомков делегированной зоны!)
    for (owner, nsec) in &nsecs {
        if nsec_covers_non_delegated(owner, nsec, &q_norm, &zone_norm) {
            let ce = closest_encloser_for_nsec(owner, &nsec.next_domain_name, &q_norm, &zone_norm);
            let wc = wildcard_name_for(&ce);
            let wc_covered = nsecs
                .iter()
                .any(|(o2, n2)| nsec_covers_non_delegated(o2, n2, &wc, &zone_norm));
            if wc_covered {
                return Ok(());
            }
        }
    }

    // 2b. NSEC3: Closest Encloser + покрывающий next_closer + покрывающий `H(*.<ce>)`
    if let Some((ce, _, cov_rec)) =
        find_nsec3_closest_encloser(&q_norm, &zone_norm, &nsec3s, budget)?
    {
        let wc = wildcard_name_for(&ce);
        let h_wc = compute_nsec3_hash_budgeted(&wc, &cov_rec.salt, cov_rec.iterations, budget)?;
        let wc_covered = nsec3s.iter().any(|(oh, rec)| {
            if rec.iterations != cov_rec.iterations || rec.salt != cov_rec.salt {
                return false;
            }
            let Ok(next_arr): Result<[u8; 20], _> = rec.next_hashed_owner.as_slice().try_into()
            else {
                return false;
            };
            nsec3_covers(oh, &next_arr, &h_wc)
        });
        if wc_covered {
            return Ok(());
        }
    }

    Err(
        "отсутствует валидное NSEC/NSEC3 доказательство NXDOMAIN (и отсутствия wildcard)"
            .to_owned(),
    )
}

fn verify_signed_nodata_proof(
    qname: &str,
    qtype: u16,
    zone: &str,
    authorities: &[ParsedDnsRr],
    zone_keys: &[(u16, DnskeyRecord)],
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<(), String> {
    let zone_norm = normalize_zone_name(zone);
    let q_norm = normalize_zone_name(qname);
    let (nsecs, nsec3s) =
        collect_verified_nsecs(authorities, &zone_norm, zone_keys, now_unix, budget)?;

    // 1. NSEC: точное совпадение без qtype/CNAME, ENT, или wildcard NODATA
    // RFC 4035 §5.4: для прямого запроса `QTYPE = DS` родительский zone-cut NSEC (`NS && !SOA && !DS`) валиден!
    for (owner, nsec) in &nsecs {
        if owner == &q_norm
            && !nsec_bitmap_has_type(&nsec.type_bit_maps, qtype)
            && !nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_CNAME)
            && (owner == &zone_norm
                || qtype == DNS_TYPE_DS
                || !(nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_NS)
                    && !nsec_bitmap_has_type(&nsec.type_bit_maps, DNS_TYPE_SOA)))
        {
            return Ok(());
        }
        // Empty Non-Terminal (RFC 4035 §5.4): owner < qname < next и next — потомок qname
        if nsec_covers_non_delegated(owner, nsec, &q_norm, &zone_norm)
            && is_strict_subdomain(&nsec.next_domain_name, &q_norm)
        {
            return Ok(());
        }
        // Wildcard NODATA
        if nsec_covers_non_delegated(owner, nsec, &q_norm, &zone_norm) {
            let ce = closest_encloser_for_nsec(owner, &nsec.next_domain_name, &q_norm, &zone_norm);
            let wc = wildcard_name_for(&ce);
            if nsecs.iter().any(|(o2, n2)| {
                o2 == &wc
                    && !nsec_bitmap_has_type(&n2.type_bit_maps, qtype)
                    && !nsec_bitmap_has_type(&n2.type_bit_maps, DNS_TYPE_CNAME)
            }) {
                return Ok(());
            }
        }
    }

    // 2. NSEC3: точное совпадение H(qname) без qtype/CNAME, wildcard NODATA, или DS Opt-Out
    for (oh, rec) in &nsec3s {
        let h_q = compute_nsec3_hash_budgeted(&q_norm, &rec.salt, rec.iterations, budget)?;
        if oh == &h_q
            && !nsec_bitmap_has_type(&rec.type_bit_maps, qtype)
            && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_CNAME)
            && (q_norm == zone_norm
                || qtype == DNS_TYPE_DS
                || !(nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_NS)
                    && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_SOA)))
        {
            return Ok(());
        }
    }
    if let Some((ce, _, cov_rec)) =
        find_nsec3_closest_encloser(&q_norm, &zone_norm, &nsec3s, budget)?
    {
        if qtype == DNS_TYPE_DS && (cov_rec.flags & 0x01) != 0 {
            return Ok(());
        }
        let wc = wildcard_name_for(&ce);
        let h_wc = compute_nsec3_hash_budgeted(&wc, &cov_rec.salt, cov_rec.iterations, budget)?;
        if nsec3s.iter().any(|(oh, rec)| {
            oh == &h_wc
                && rec.iterations == cov_rec.iterations
                && rec.salt == cov_rec.salt
                && !nsec_bitmap_has_type(&rec.type_bit_maps, qtype)
                && !nsec_bitmap_has_type(&rec.type_bit_maps, DNS_TYPE_CNAME)
        }) {
            return Ok(());
        }
    }

    Err("отсутствует валидное NSEC/NSEC3 доказательство NODATA".to_owned())
}

fn verify_wildcard_nonexistence_proof(
    rr_owner: &str,
    wildcard_base: &str,
    zone: &str,
    authorities: &[ParsedDnsRr],
    zone_keys: &[(u16, DnskeyRecord)],
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<(), String> {
    let zone_norm = normalize_zone_name(zone);
    let owner_norm = normalize_zone_name(rr_owner);
    let base_norm = normalize_zone_name(wildcard_base);
    if !is_strict_subdomain(&owner_norm, &base_norm) {
        return Err("некорректная база wildcard-синтеза".to_owned());
    }

    let (nsecs, nsec3s) =
        collect_verified_nsecs(authorities, &zone_norm, zone_keys, now_unix, budget)?;

    // 1. NSEC: покрывает rr_owner (не являясь ancestor delegation NSEC!) и имеет closest encloser == wildcard_base
    if nsecs.iter().any(|(o, n)| {
        nsec_covers_non_delegated(o, n, &owner_norm, &zone_norm)
            && closest_encloser_for_nsec(o, &n.next_domain_name, &owner_norm, &zone_norm)
                == base_norm
    }) {
        return Ok(());
    }

    // 2. NSEC3 (RFC 5155 §7.2.6): покрывает H(next_closer) — непосредственного потомка wildcard_base
    let next_closer = ancestor_next_closer_pairs(&owner_norm, &base_norm)
        .into_iter()
        .find(|(anc, _)| anc == &base_norm)
        .map(|(_, nc)| nc)
        .ok_or_else(|| "не удалось вычислить next_closer для wildcard".to_owned())?;

    for (oh, rec) in &nsec3s {
        let h_nc = compute_nsec3_hash_budgeted(&next_closer, &rec.salt, rec.iterations, budget)?;
        let Ok(next_arr): Result<[u8; 20], _> = rec.next_hashed_owner.as_slice().try_into() else {
            continue;
        };
        if nsec3_covers(oh, &next_arr, &h_nc) {
            return Ok(());
        }
    }

    Err(
        "отсутствует NSEC/NSEC3 доказательство несуществования точного имени при wildcard-синтезе"
            .to_owned(),
    )
}

/// RFC 6840 §4.1: возвращает `true`, если NSEC описывает родительскую точку делегирования
/// (`owner != zone_norm`, установлен `NS` и отсутствует `SOA`), которая НЕ имеет права
/// доказывать отсутствие имён или wildcard внутри делегированной дочерней зоны!
fn is_parent_delegation_nsec(owner: &str, bitmap: &[u8], zone_norm: &str) -> bool {
    owner != zone_norm
        && nsec_bitmap_has_type(bitmap, DNS_TYPE_NS)
        && !nsec_bitmap_has_type(bitmap, DNS_TYPE_SOA)
}

fn nsec_covers_non_delegated(
    owner: &str,
    nsec: &NsecRecord,
    target: &str,
    zone_norm: &str,
) -> bool {
    if is_parent_delegation_nsec(owner, &nsec.type_bit_maps, zone_norm)
        && is_subdomain_or_equal(target, owner)
    {
        return false;
    }
    nsec_covers(owner, &nsec.next_domain_name, target, zone_norm)
}

/// Фильтрует DNSSEC-записи (`RRSIG`, `NSEC`, `NSEC3`) из ответа клиенту с `DO=0`
/// (если только клиент явно не запросил этот конкретный `qtype`).
fn filter_rrs_for_client_do(
    rrs: &[ParsedDnsRr],
    client_do: bool,
    client_qtype: u16,
) -> Vec<ParsedDnsRr> {
    if client_do {
        return rrs.to_vec();
    }
    rrs.iter()
        .filter(|rr| {
            rr.rtype == client_qtype
                || !matches!(rr.rtype, DNS_TYPE_RRSIG | DNS_TYPE_NSEC | DNS_TYPE_NSEC3)
        })
        .cloned()
        .collect()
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

/// Строит канонический буфер для подписи/проверки `RRSIG` строго по RFC 4034 Section 6.2 & 6.3,
/// включая корректную реконструкцию wildcard-имени при `rrsig.labels < dnssec_label_count(owner)`.
pub fn build_canonical_rrset_signing_bytes(
    rrset: &[ParsedDnsRr],
    rrsig: &RrsigRecord,
) -> Result<Vec<u8>, String> {
    if rrset.is_empty() {
        return Err("пустой RRset для DNSSEC верификации".to_owned());
    }
    let mut canonical_items: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(rrset.len());
    let sig_labels = usize::from(rrsig.labels);
    for rr in rrset {
        if rr.rtype != rrsig.type_covered {
            continue;
        }
        let owner_norm = normalize_zone_name(&rr.name);
        let rr_labels = dnssec_label_count(&owner_norm);
        if sig_labels > rr_labels {
            return Err("RRSIG labels превышает количество меток владельца RR".to_owned());
        }
        let owner_wire = if sig_labels < rr_labels {
            if sig_labels == 0 {
                encode_dns_name("*")
            } else {
                let parts: Vec<&str> = owner_norm.split('.').collect();
                let tail = parts[parts.len() - sig_labels..].join(".");
                encode_dns_name(&format!("*.{tail}"))
            }
        } else {
            encode_dns_name(&owner_norm)
        };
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
    // RFC 6840 §5.1: Next Domain Name внутри NSEC НЕ переводится в нижний регистр при верификации!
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

fn verify_rrset_for_zone(
    rrset: &[ParsedDnsRr],
    rrsigs: &[RrsigRecord],
    dnskeys: &[(u16, DnskeyRecord)],
    expected_zone: &str,
    now_unix: u64,
    budget: &mut ValidationBudget,
) -> Result<ValidatedRrsetInfo, String> {
    if rrset.is_empty() {
        return Err("пустой RRset для DNSSEC верификации".to_owned());
    }
    if rrsigs.is_empty() {
        return Err("отсутствует RRSIG для подписанной зоны".to_owned());
    }
    let zone_norm = normalize_zone_name(expected_zone);
    let rr_owner = normalize_zone_name(&rrset[0].name);
    let rr_type = rrset[0].rtype;
    if !is_subdomain_or_equal(&rr_owner, &zone_norm) {
        return Err("владелец RRset выходит за пределы ожидаемой зоны".to_owned());
    }
    if rrset
        .iter()
        .any(|rr| normalize_zone_name(&rr.name) != rr_owner || rr.rtype != rr_type)
    {
        return Err("неоднородный RRset (смешанные owner/rtype)".to_owned());
    }

    let rr_labels = dnssec_label_count(&rr_owner);
    let zone_labels = dnssec_label_count(&zone_norm);
    let mut rrset_attempts = 0usize;
    let mut last_err = "ни одна подпись RRSIG не прошла проверку".to_owned();

    for sig in rrsigs {
        if sig.type_covered != rr_type {
            continue;
        }
        if normalize_zone_name(&sig.signer_name) != zone_norm {
            last_err = "signer_name RRSIG не совпадает с текущей зоной".to_owned();
            continue;
        }
        let sig_labels = usize::from(sig.labels);
        if sig_labels < zone_labels || sig_labels > rr_labels {
            last_err = "некорректное поле labels в RRSIG".to_owned();
            continue;
        }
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
            if rrset_attempts >= MAX_SIG_VERIFICATIONS_PER_RRSET
                || budget.crypto_ops >= MAX_CRYPTO_VALIDATIONS_PER_QUERY
            {
                return Err("keytrap-crypto-validation-budget-exceeded".to_owned());
            }
            rrset_attempts += 1;
            budget.crypto_ops += 1;

            if verify_dnssec_raw_signature(
                dk.algorithm,
                &dk.public_key,
                &signing_bytes,
                &sig.signature,
            )
            .is_ok()
            {
                let wildcard_base = if sig_labels < rr_labels {
                    if sig_labels == 0 {
                        Some(String::new())
                    } else {
                        let parts: Vec<&str> = rr_owner.split('.').collect();
                        Some(parts[parts.len() - sig_labels..].join("."))
                    }
                } else {
                    None
                };
                return Ok(ValidatedRrsetInfo { wildcard_base });
            }
            last_err = format!("криптографическая подпись RRSIG невалидна (key_tag={tag})");
        }
    }
    Err(last_err)
}

/// Проверяет, что хотя бы одна `RRSIG` криптографически валидирует `rrset` одним из доверенных `DNSKEY`
/// с защитой от KeyTrap (`MAX_SIG_VERIFICATIONS_PER_RRSET` / `MAX_CRYPTO_VALIDATIONS_PER_QUERY`) и проверкой `signer_name`/`labels`.
pub fn verify_rrset_with_any_rrsig(
    rrset: &[ParsedDnsRr],
    rrsigs: &[RrsigRecord],
    dnskeys: &[(u16, DnskeyRecord)],
    now_unix: u64,
) -> Result<(), String> {
    if rrset.is_empty() {
        return Err("пустой RRset для DNSSEC верификации".to_owned());
    }
    if rrsigs.is_empty() {
        return Err("отсутствует RRSIG для подписанной зоны".to_owned());
    }
    let rr_owner = normalize_zone_name(&rrset[0].name);
    let mut budget = ValidationBudget::default();
    let mut last_err = "ни одна подпись RRSIG не прошла проверку".to_owned();
    for sig in rrsigs {
        if budget.crypto_ops >= MAX_SIG_VERIFICATIONS_PER_RRSET {
            return Err("keytrap-crypto-validation-budget-exceeded".to_owned());
        }
        let signer = normalize_zone_name(&sig.signer_name);
        if !is_subdomain_or_equal(&rr_owner, &signer) {
            last_err = "signer_name RRSIG не является предком владельца RRset".to_owned();
            continue;
        }
        match verify_rrset_for_zone(
            rrset,
            std::slice::from_ref(sig),
            dnskeys,
            &signer,
            now_unix,
            &mut budget,
        ) {
            Ok(_) => return Ok(()),
            Err(e) => {
                if e.contains("keytrap") {
                    return Err(e);
                }
                last_err = e;
            }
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

struct TracedAnswerChain {
    relevant_non_rrsig: Vec<ParsedDnsRr>,
    relevant_with_rrsig: Vec<ParsedDnsRr>,
    answered_target: bool,
    final_owner: String,
    local_cname_hops: usize,
}

fn push_matching_rrsigs(
    out: &mut Vec<ParsedDnsRr>,
    clean_answers: &[ParsedDnsRr],
    owner: &str,
    covered_type: u16,
) {
    for rr in clean_answers {
        if rr.rtype == DNS_TYPE_RRSIG
            && normalize_zone_name(&rr.name) == owner
            && parse_rrsig_rdata(&rr.rdata).is_some_and(|sig| sig.type_covered == covered_type)
        {
            out.push(rr.clone());
        }
    }
}

/// Строит строго связную цепочку ответа `start_qname -> CNAME* -> final_owner` (с целевым типом `qtype`),
/// отбрасывая любые нерелевантные/подложенные записи соседних хостов той же зоны и обнаруживая циклы CNAME.
fn trace_relevant_answer_chain(
    start_qname: &str,
    qtype: u16,
    clean_answers: &[ParsedDnsRr],
) -> Result<TracedAnswerChain, &'static str> {
    let mut cur = normalize_zone_name(start_qname);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(cur.clone());

    let mut relevant_non_rrsig: Vec<ParsedDnsRr> = Vec::new();
    let mut relevant_with_rrsig: Vec<ParsedDnsRr> = Vec::new();
    let mut local_cname_hops = 0usize;

    loop {
        let target_rrs: Vec<ParsedDnsRr> = clean_answers
            .iter()
            .filter(|rr| {
                rr.rtype != DNS_TYPE_RRSIG
                    && rr.rtype == qtype
                    && normalize_zone_name(&rr.name) == cur
            })
            .cloned()
            .collect();
        if !target_rrs.is_empty() {
            relevant_non_rrsig.extend(target_rrs.iter().cloned());
            relevant_with_rrsig.extend(target_rrs);
            push_matching_rrsigs(&mut relevant_with_rrsig, clean_answers, &cur, qtype);
            return Ok(TracedAnswerChain {
                relevant_non_rrsig,
                relevant_with_rrsig,
                answered_target: true,
                final_owner: cur,
                local_cname_hops,
            });
        }

        if qtype == DNS_TYPE_CNAME {
            return Ok(TracedAnswerChain {
                relevant_non_rrsig,
                relevant_with_rrsig,
                answered_target: false,
                final_owner: cur,
                local_cname_hops,
            });
        }

        let cname_rrs: Vec<ParsedDnsRr> = clean_answers
            .iter()
            .filter(|rr| rr.rtype == DNS_TYPE_CNAME && normalize_zone_name(&rr.name) == cur)
            .cloned()
            .collect();
        if cname_rrs.is_empty() {
            return Ok(TracedAnswerChain {
                relevant_non_rrsig,
                relevant_with_rrsig,
                answered_target: false,
                final_owner: cur,
                local_cname_hops,
            });
        }

        let Some((first_target_raw, _)) = decode_dns_name(&cname_rrs[0].rdata, 0) else {
            return Err("malformed-cname-rdata");
        };
        let next_target = normalize_zone_name(&first_target_raw);
        if next_target.is_empty() {
            return Err("empty-cname-target");
        }
        for extra in cname_rrs.iter().skip(1) {
            let Some((t_raw, _)) = decode_dns_name(&extra.rdata, 0) else {
                return Err("malformed-cname-rdata");
            };
            if normalize_zone_name(&t_raw) != next_target {
                return Err("multiple-conflicting-cnames-at-owner");
            }
        }
        if local_cname_hops >= MAX_CNAME_CHAIN_HOPS {
            return Err("cname-chain-max-hops-exceeded");
        }
        if !visited.insert(next_target.clone()) {
            return Err("cname-chain-loop-detected");
        }

        relevant_non_rrsig.extend(cname_rrs.iter().cloned());
        relevant_with_rrsig.extend(cname_rrs);
        push_matching_rrsigs(
            &mut relevant_with_rrsig,
            clean_answers,
            &cur,
            DNS_TYPE_CNAME,
        );
        cur = next_target;
        local_cname_hops += 1;
    }
}
