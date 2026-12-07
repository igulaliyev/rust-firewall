//! Движок `Protective DNS Front-End` (`firewall-dns-proxy`):
//! - Raw L1 кэш + Singleflight к loopback `Unbound` (`127.0.0.1:5353`);
//! - Пост-L1 конвейер `Per-VLAN / ZTNA`: доменная блокировка (`ArcSwap`), Anti-CNAME-cloaking,
//!   `rpz-ip`, опциональный `ECH strip` (`AD=0` + удаление `RRSIG`) и синхронный `dns_snoop_ip` ДО ответа клиенту;
//! - Слушатели `UDP/53`, `TCP/53` и `DoT` (`TCP/853` на `tokio-rustls` TLS 1.3 `aws_lc_rs`).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use firewall_config::{DnsProxyConfig, DnsRecursorEngine};
use firewall_ti_ingestor::HotDomainFilter;
use ipnet::IpNet;
use policy_ir::IpIntervalSet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

use crate::dns_wire::{
    DNS_FLAG_CD, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, DNS_TYPE_CNAME, DnsAnswerData, EDE_BLOCKED,
    EDE_FILTERED, build_nxdomain_with_ede, extract_edns_do_bit, extract_ips_with_ttl_for_qname,
    extract_negative_soa_ttl, extract_response_answers, parse_dns_header, parse_dns_query,
    rewrite_dns_txid, rewrite_dns_txid_and_qname_case, strip_svcb_https_ech_params,
};
use crate::l1_cache::{DnsCacheKey, RawDnsL1Cache, SingleflightDns};
use crate::recursor::SafeRustRecursor;
use tokio::sync::Semaphore;

/// Политика DNS для конкретного клиента/VLAN/ZTNA-сегмента.
#[derive(Clone, Debug, Default)]
pub struct DnsClientPolicy {
    pub profile_id: String,
    pub apply_ti_blocking: bool,
    pub block_categories: Vec<String>,
    pub strip_ech: bool,
    pub snoop_domains: Vec<String>,
    pub blocked_answer_cidrs: Vec<IpNet>,
    pub custom_allowed_domains: Vec<String>,
    pub custom_blocked_domains: Vec<String>,
}

/// Синхронное обновление nftables-набора `@dns_snoop_ip` ДО выдачи DNS-ответа клиенту.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSnoopUpdate {
    pub domain: String,
    pub ips_with_ttl: Vec<(IpAddr, u32)>,
}

/// Событие `OCSF DNS Activity (class_uid = 4003)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfDnsActivityEvent {
    pub class_uid: u16,
    pub client_ip: IpAddr,
    pub profile_id: String,
    pub qname: String,
    pub qtype: u16,
    pub rcode: u16,
    pub ede_code: Option<u16>,
    pub action: String,
    pub reason: String,
    pub stripped_ech: bool,
}

#[derive(Clone, Debug)]
pub struct DnsProxyOutcome {
    pub response_wire: Vec<u8>,
    pub snoop_update: Option<DnsSnoopUpdate>,
    pub event: OcsfDnsActivityEvent,
}

/// Асинхронный колбэк синхронной записи `dns_snoop_ip` (обязан завершиться ДО отправки DNS-ответа клиенту).
pub type SnoopSink =
    Arc<dyn Fn(DnsSnoopUpdate) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Асинхронный upstream-транспорт (по умолчанию UDP к loopback `Unbound`, а в режиме
/// `DnsRecursorEngine::HickoryRecursor` — встроенный safe-Rust `SafeRustRecursor`).
#[derive(Clone)]
pub struct ProtectiveDnsEngine {
    pub cfg: DnsProxyConfig,
    pub dynamic_cfg: Arc<ArcSwap<DnsProxyConfig>>,
    pub dynamic_snoop_domains: Arc<ArcSwap<Vec<String>>>,
    pub dynamic_domain_objects: Arc<ArcSwap<BTreeMap<String, Vec<String>>>>,
    pub dynamic_url_objects: Arc<ArcSwap<BTreeMap<String, Vec<String>>>>,
    pub dynamic_upstream: Arc<ArcSwap<SocketAddr>>,
    pub dynamic_recursor: Arc<ArcSwap<Option<Arc<SafeRustRecursor>>>>,
    pub ti_blocked_cidrs: Arc<ArcSwap<IpIntervalSet>>,
    pub upstream_unbound: SocketAddr,
    pub domain_filter: Arc<HotDomainFilter>,
    pub l1_cache: Arc<RawDnsL1Cache>,
    pub singleflight: Arc<SingleflightDns>,
    pub snoop_sink: Option<SnoopSink>,
    /// P2: Опциональный встроенный 100% safe-Rust итеративный DNSSEC-рекурсор.
    pub recursor: Option<Arc<SafeRustRecursor>>,
}

impl ProtectiveDnsEngine {
    #[must_use]
    pub fn new(
        cfg: DnsProxyConfig,
        upstream_unbound: SocketAddr,
        domain_filter: Arc<HotDomainFilter>,
        snoop_sink: Option<SnoopSink>,
    ) -> Self {
        let recursor = build_recursor_for_cfg(&cfg, upstream_unbound);
        let dynamic_cfg = Arc::new(ArcSwap::from_pointee(cfg.clone()));
        let dynamic_upstream = Arc::new(ArcSwap::from_pointee(upstream_unbound));
        let dynamic_recursor = Arc::new(ArcSwap::from_pointee(recursor.clone()));
        Self {
            cfg,
            dynamic_cfg,
            dynamic_snoop_domains: Arc::new(ArcSwap::from_pointee(Vec::new())),
            dynamic_domain_objects: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            dynamic_url_objects: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            dynamic_upstream,
            dynamic_recursor,
            ti_blocked_cidrs: Arc::new(ArcSwap::from_pointee(IpIntervalSet::default())),
            upstream_unbound,
            domain_filter,
            l1_cache: Arc::new(RawDnsL1Cache::default()),
            singleflight: Arc::new(SingleflightDns::default()),
            snoop_sink,
            recursor,
        }
    }

    /// Горячо подменяет конфигурацию `DnsProxyConfig` (профили Per-VLAN/ZTNA, `recursor_engine`, `unbound_upstream`) без рестарта слушателей.
    pub fn swap_config(&self, next_cfg: DnsProxyConfig) {
        if let Ok(parsed_up) = next_cfg.unbound_upstream.parse::<SocketAddr>() {
            self.dynamic_upstream.store(Arc::new(parsed_up));
        }
        let effective_up = **self.dynamic_upstream.load();
        let next_recursor = build_recursor_for_cfg(&next_cfg, effective_up);
        self.dynamic_recursor.store(Arc::new(next_recursor));
        self.dynamic_cfg.store(Arc::new(next_cfg));
    }

    /// Горячо подменяет список доменов `ObjectKind::Domain` для синхронного `dns_snoop_ip`.
    pub fn swap_snoop_domains(&self, domains: Vec<String>) {
        self.dynamic_snoop_domains.store(Arc::new(domains));
    }

    /// Горячо подменяет скомпилированные объекты `Domain` и `URL` для per-profile DNS-политик.
    pub fn swap_l7_objects(
        &self,
        domains: BTreeMap<String, Vec<String>>,
        urls: BTreeMap<String, Vec<String>>,
    ) {
        self.dynamic_domain_objects.store(Arc::new(domains));
        self.dynamic_url_objects.store(Arc::new(urls));
    }

    /// Горячо подменяет скомпилированный интервальный индекс TI/EDL/`rpz-ip` CIDR (`O(log N)`).
    pub fn swap_ti_cidrs(&self, cidrs: &[IpNet]) {
        self.ti_blocked_cidrs
            .store(Arc::new(IpIntervalSet::from_ip_nets(cidrs)));
    }

    /// Подбирает клиентский профиль DNS по `peer_ip` (`source_cidrs` в `DnsProxyConfig::profiles`),
    /// затем fallback на catch-all профиль с `source_cidrs.is_empty()`, с подмешиванием актуальных `dynamic_snoop_domains`.
    #[must_use]
    pub fn policy_for_client(
        &self,
        peer_ip: IpAddr,
        fallback: &DnsClientPolicy,
    ) -> DnsClientPolicy {
        let cfg = self.dynamic_cfg.load();
        let dyn_snoop = self.dynamic_snoop_domains.load();
        let mut merged_snoop = fallback.snoop_domains.clone();
        for d in dyn_snoop.iter() {
            if !merged_snoop.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                merged_snoop.push(d.clone());
            }
        }
        let dyn_domains = self.dynamic_domain_objects.load();
        let dyn_urls = self.dynamic_url_objects.load();
        let resolve_profile_domains = |profile: &firewall_config::DnsProfileConfig| {
            let mut allowed = Vec::new();
            let mut blocked = Vec::new();
            for obj_id in &profile.allowed_domain_objects {
                if let Some(list) = dyn_domains.get(obj_id) {
                    allowed.extend(list.iter().cloned());
                }
            }
            for obj_id in &profile.blocked_domain_objects {
                if let Some(list) = dyn_domains.get(obj_id) {
                    blocked.extend(list.iter().cloned());
                }
            }
            for obj_id in &profile.blocked_url_objects {
                if let Some(list) = dyn_urls.get(obj_id) {
                    for pat in list {
                        if let Some(h) = extract_url_pattern_host(pat) {
                            blocked.push(h);
                        }
                    }
                }
            }
            (allowed, blocked)
        };
        for profile in &cfg.profiles {
            if !profile.source_cidrs.is_empty()
                && profile.source_cidrs.iter().any(|c| c.contains(&peer_ip))
            {
                let (custom_allowed_domains, custom_blocked_domains) =
                    resolve_profile_domains(profile);
                return DnsClientPolicy {
                    profile_id: profile.id.clone(),
                    apply_ti_blocking: true,
                    block_categories: profile.block_categories.clone(),
                    strip_ech: profile.strip_ech_svcb,
                    snoop_domains: if profile.enable_dns_snoop_ip {
                        merged_snoop
                    } else {
                        Vec::new()
                    },
                    blocked_answer_cidrs: profile.blocked_answer_cidrs.clone(),
                    custom_allowed_domains,
                    custom_blocked_domains,
                };
            }
        }
        if let Some(catch_all) = cfg.profiles.iter().find(|p| p.source_cidrs.is_empty()) {
            let (custom_allowed_domains, custom_blocked_domains) =
                resolve_profile_domains(catch_all);
            return DnsClientPolicy {
                profile_id: catch_all.id.clone(),
                apply_ti_blocking: true,
                block_categories: catch_all.block_categories.clone(),
                strip_ech: catch_all.strip_ech_svcb,
                snoop_domains: if catch_all.enable_dns_snoop_ip {
                    merged_snoop
                } else {
                    Vec::new()
                },
                blocked_answer_cidrs: catch_all.blocked_answer_cidrs.clone(),
                custom_allowed_domains,
                custom_blocked_domains,
            };
        }
        let mut out = fallback.clone();
        out.snoop_domains = merged_snoop;
        out
    }

    #[must_use]
    pub fn with_recursor(mut self, recursor: Arc<SafeRustRecursor>) -> Self {
        self.dynamic_recursor
            .store(Arc::new(Some(Arc::clone(&recursor))));
        self.recursor = Some(recursor);
        self
    }

    /// Обрабатывает один DNS-запрос:
    /// 1. Pre-resolution доменный фильтр (`ArcSwap<SuffixRadixSnapshot>`) -> `NXDOMAIN + EDE 15/17`;
    /// 2. Raw L1 кэш + Singleflight запрос к loopback `Unbound` (`127.0.0.1`);
    /// 3. Post-L1 per-client pipeline: Anti-CNAME-cloaking, `rpz-ip`, opt-in `ECH strip` (`AD=0` + без `RRSIG`),
    ///    и синхронный `dns_snoop_ip` строго ДО возврата ответа клиенту!
    pub async fn handle_query(
        &self,
        query_wire: &[u8],
        client_ip: IpAddr,
        policy: &DnsClientPolicy,
    ) -> Result<DnsProxyOutcome, String> {
        let (hdr, q) =
            parse_dns_query(query_wire).ok_or_else(|| "некорректный DNS-запрос".to_owned())?;

        // 1. Pre-resolution блокировка: сначала проверяем привязанные Domain/URL объекты профиля
        //    (allowed перекрывает blocked и TI), затем суффиксный FST/Radix TI.
        let explicitly_allowed = policy
            .custom_allowed_domains
            .iter()
            .any(|p| domain_matches_snoop_pattern(&q.qname, p));
        if !explicitly_allowed
            && let Some(matched_pat) = policy
                .custom_blocked_domains
                .iter()
                .find(|p| domain_matches_snoop_pattern(&q.qname, p))
        {
            let extra = format!("policy_domain_object_blocked match={matched_pat}");
            let resp = build_nxdomain_with_ede(query_wire, EDE_BLOCKED, &extra)
                .ok_or_else(|| "ошибка сборки NXDOMAIN+EDE".to_owned())?;
            return Ok(DnsProxyOutcome {
                response_wire: resp,
                snoop_update: None,
                event: OcsfDnsActivityEvent {
                    class_uid: 4003,
                    client_ip,
                    profile_id: policy.profile_id.clone(),
                    qname: q.qname,
                    qtype: q.qtype,
                    rcode: DNS_RCODE_NXDOMAIN,
                    ede_code: Some(EDE_BLOCKED),
                    action: "blocked_custom_object".to_owned(),
                    reason: extra,
                    stripped_ech: false,
                },
            });
        }

        if !explicitly_allowed
            && policy.apply_ti_blocking
            && let Some(matched) = self.domain_filter.lookup(&q.qname)
            && (policy.block_categories.is_empty()
                || policy
                    .block_categories
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&matched.category)))
        {
            let ede = if matched.category.eq_ignore_ascii_case("content") {
                EDE_FILTERED
            } else {
                EDE_BLOCKED
            };
            let extra = format!("feed={} match={}", matched.feed_id, matched.matched_suffix);
            let resp = build_nxdomain_with_ede(query_wire, ede, &extra)
                .ok_or_else(|| "ошибка сборки NXDOMAIN+EDE".to_owned())?;
            return Ok(DnsProxyOutcome {
                response_wire: resp,
                snoop_update: None,
                event: OcsfDnsActivityEvent {
                    class_uid: 4003,
                    client_ip,
                    profile_id: policy.profile_id.clone(),
                    qname: q.qname,
                    qtype: q.qtype,
                    rcode: DNS_RCODE_NXDOMAIN,
                    ede_code: Some(ede),
                    action: "blocked".to_owned(),
                    reason: extra,
                    stripped_ech: false,
                },
            });
        }

        // 2. Raw L1 кэш + Singleflight к loopback Unbound (храним СТРОГО немутированный ответ,
        // изолированный по флагам `DO` и `CD`, чтобы DO=0 и DO=1 клиенты не смешивали записи!)
        let cache_key = DnsCacheKey {
            qname: q.qname.clone(),
            qtype: q.qtype,
            qclass: q.qclass,
            dnssec_do: extract_edns_do_bit(query_wire),
            checking_disabled: (hdr.flags & DNS_FLAG_CD) != 0,
        };
        let raw_upstream = if let Some(hit) = self.l1_cache.get(&cache_key).await {
            hit
        } else {
            let upstream_addr = **self.dynamic_upstream.load();
            let recursor_opt = (**self.dynamic_recursor.load()).clone();
            let q_owned = query_wire.to_vec();
            let qtype_for_cache = q.qtype;
            let cache_clone = Arc::clone(&self.l1_cache);
            let key_clone = cache_key.clone();
            self.singleflight
                .do_or_join(cache_key, move || async move {
                    let resp = if let Some(rec) = recursor_opt {
                        rec.resolve_iterative(&q_owned, None).await?.0
                    } else {
                        query_upstream_udp(upstream_addr, &q_owned).await?
                    };
                    // Кэшируем ТОЛЬКО успешные ответы (NOERROR / NXDOMAIN), никогда не кэшируя SERVFAIL / REFUSED!
                    // Для негативных ответов (NXDOMAIN или NODATA, включая цепочки `CNAME -> NXDOMAIN/NODATA` по RFC 2308 §2.1/§2.2)
                    // TTL берём строго из SOA Authority (ограниченный `min(soa_ttl, cname_ttl)`).
                    if let Some(rh) = parse_dns_header(&resp) {
                        let rcode = rh.flags & 0x000F;
                        if rcode == DNS_RCODE_NOERROR || rcode == DNS_RCODE_NXDOMAIN {
                            let parsed_answers = extract_response_answers(&resp);
                            let answer_ttl = parsed_answers.iter().map(|r| r.ttl).min();
                            let has_target_answer = qtype_for_cache == DNS_TYPE_CNAME
                                || parsed_answers.iter().any(|r| r.rtype == qtype_for_cache);
                            let is_negative = rcode == DNS_RCODE_NXDOMAIN
                                || (rcode == DNS_RCODE_NOERROR && !has_target_answer);
                            let cache_ttl = if is_negative {
                                extract_negative_soa_ttl(&resp).map(|soa| {
                                    let clamped = soa.clamp(5, 900);
                                    answer_ttl.map_or(clamped, |at| clamped.min(at))
                                })
                            } else {
                                answer_ttl
                            };
                            if let Some(ttl) = cache_ttl {
                                cache_clone.insert(key_clone, resp.clone(), ttl).await;
                            }
                        }
                    }
                    Ok(resp)
                })
                .await?
        };

        // 3. Post-L1 per-client pipeline (строго ПОСЛЕ Raw L1, исключает утечку между VLAN!)
        let answers = extract_response_answers(&raw_upstream);

        // 3a. Anti-CNAME-cloaking
        if policy.apply_ti_blocking {
            for rr in &answers {
                if let DnsAnswerData::Cname(target) = &rr.data
                    && let Some(matched) = self.domain_filter.lookup(target)
                    && (policy.block_categories.is_empty()
                        || policy
                            .block_categories
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&matched.category)))
                {
                    let extra = format!("cname_cloak={} feed={}", target, matched.feed_id);
                    let resp = build_nxdomain_with_ede(query_wire, EDE_BLOCKED, &extra)
                        .ok_or_else(|| "ошибка сборки NXDOMAIN+EDE".to_owned())?;
                    return Ok(DnsProxyOutcome {
                        response_wire: resp,
                        snoop_update: None,
                        event: OcsfDnsActivityEvent {
                            class_uid: 4003,
                            client_ip,
                            profile_id: policy.profile_id.clone(),
                            qname: q.qname,
                            qtype: q.qtype,
                            rcode: DNS_RCODE_NXDOMAIN,
                            ede_code: Some(EDE_BLOCKED),
                            action: "blocked_cname_cloak".to_owned(),
                            reason: extra,
                            stripped_ech: false,
                        },
                    });
                }
            }
        }

        // 3b. rpz-ip проверка A/AAAA ответов (строго по связной цепочке `q.qname -> CNAME* -> A/AAAA`)
        let ips_with_ttl = extract_ips_with_ttl_for_qname(&q.qname, &answers);
        if policy.apply_ti_blocking {
            let ti_cidrs = self.ti_blocked_cidrs.load();
            for &(ip, _) in &ips_with_ttl {
                if policy.blocked_answer_cidrs.iter().any(|c| c.contains(&ip))
                    || ti_cidrs.contains(ip)
                {
                    let extra = format!("rpz-ip blocked {ip}");
                    let resp = build_nxdomain_with_ede(query_wire, EDE_BLOCKED, &extra)
                        .ok_or_else(|| "ошибка сборки NXDOMAIN+EDE".to_owned())?;
                    return Ok(DnsProxyOutcome {
                        response_wire: resp,
                        snoop_update: None,
                        event: OcsfDnsActivityEvent {
                            class_uid: 4003,
                            client_ip,
                            profile_id: policy.profile_id.clone(),
                            qname: q.qname,
                            qtype: q.qtype,
                            rcode: DNS_RCODE_NXDOMAIN,
                            ede_code: Some(EDE_BLOCKED),
                            action: "blocked_rpz_ip".to_owned(),
                            reason: extra,
                            stripped_ech: false,
                        },
                    });
                }
            }
        }

        // 3c. Подмена TXID + сохранение 0x20-регистра клиента и опциональное удаление ECH (`AD=0` + `RRSIG`)
        let mut client_resp = rewrite_dns_txid_and_qname_case(&raw_upstream, query_wire, hdr.id);
        let mut stripped_ech = false;
        if policy.strip_ech {
            let (mutated_resp, did_strip) = strip_svcb_https_ech_params(&client_resp);
            client_resp = mutated_resp;
            stripped_ech = did_strip;
        }

        // 3d. Синхронный `dns_snoop_ip` ДО возврата DNS-ответа клиенту (отбрасываем bogon/loopback/RFC1918 IP!)
        let mut snoop_update = None;
        let safe_snoop_ips: Vec<(IpAddr, u32)> = ips_with_ttl
            .into_iter()
            .filter(|(ip, _)| is_safe_dns_snoop_ip(*ip))
            .collect();
        if !safe_snoop_ips.is_empty()
            && policy
                .snoop_domains
                .iter()
                .any(|d| domain_matches_snoop_pattern(&q.qname, d))
        {
            let upd = DnsSnoopUpdate {
                domain: q.qname.clone(),
                ips_with_ttl: safe_snoop_ips,
            };
            if let Some(sink) = &self.snoop_sink {
                sink(upd.clone()).await;
            }
            snoop_update = Some(upd);
        }

        let resp_rcode =
            parse_dns_header(&client_resp).map_or(DNS_RCODE_NOERROR, |h| h.flags & 0x000F);

        Ok(DnsProxyOutcome {
            response_wire: client_resp,
            snoop_update,
            event: OcsfDnsActivityEvent {
                class_uid: 4003,
                client_ip,
                profile_id: policy.profile_id.clone(),
                qname: q.qname,
                qtype: q.qtype,
                rcode: resp_rcode,
                ede_code: None,
                action: "allowed".to_owned(),
                reason: "ok".to_owned(),
                stripped_ech,
            },
        })
    }
}

fn build_recursor_for_cfg(
    cfg: &DnsProxyConfig,
    fallback_upstream: SocketAddr,
) -> Option<Arc<SafeRustRecursor>> {
    if cfg.recursor_engine == DnsRecursorEngine::HickoryRecursor {
        let mut rcfg = cfg.rust_recursor.clone();
        if rcfg.root_hints.is_empty() {
            rcfg.root_hints.push(fallback_upstream);
        }
        Some(Arc::new(SafeRustRecursor::new(rcfg)))
    } else {
        None
    }
}

/// Проверяет совпадение имени запроса `qname` с шаблоном `dns_snoop_ip`
/// (поддерживает точное совпадение, суффикс поддомена, `*.example.com`, `.example.com`, trailing `.` и регистронезависимость).
#[must_use]
pub fn domain_matches_snoop_pattern(qname: &str, pattern: &str) -> bool {
    let q = qname.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = p.strip_prefix("*.") {
        p = stripped.to_owned();
    } else if let Some(stripped) = p.strip_prefix('.') {
        p = stripped.to_owned();
    }
    if q.is_empty() || p.is_empty() {
        return false;
    }
    q == p || (q.len() > p.len() && q.ends_with(&p) && q.as_bytes()[q.len() - p.len() - 1] == b'.')
}

fn is_safe_dns_snoop_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_private()
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (segs[0] & 0xFFC0) != 0xFE80
                && (v6.octets()[0] & 0xFE) != 0xFC
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

fn generate_random_txid() -> Result<u16, String> {
    let mut buf = [0u8; 2];
    aws_lc_rs::rand::fill(&mut buf).map_err(|_| "сбой CSPRNG при генерации DNS TXID".to_owned())?;
    Ok(u16::from_be_bytes(buf))
}

async fn query_upstream_udp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let bind_addr: SocketAddr = if upstream.is_ipv4() {
        SocketAddr::from(([127, 0, 0, 1], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0))
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    // Явный connect() фильтрует пакеты в ядре строго по (upstream IP, upstream port)
    sock.connect(upstream)
        .await
        .map_err(|e| format!("udp connect: {e}"))?;

    let expected_txid = generate_random_txid()?;
    let outbound = rewrite_dns_txid(query, expected_txid);
    let expected_q = parse_dns_query(&outbound);

    sock.send(&outbound)
        .await
        .map_err(|e| format!("udp send: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);

    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("таймаут ответа от loopback Unbound".to_owned());
        }
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .map_err(|_| "таймаут ответа от loopback Unbound".to_owned())?
            .map_err(|e| format!("udp recv: {e}"))?;
        let resp = &buf[..n];
        let Some(rh) = parse_dns_header(resp) else {
            continue;
        };
        // Строго проверяем TXID, флаг QR=1 и совпадение секции Question
        if rh.id != expected_txid || (rh.flags & 0x8000) == 0 {
            continue;
        }
        if let (Some((_, eq)), Some((_, rq))) = (&expected_q, parse_dns_query(resp))
            && (!eq.qname.eq_ignore_ascii_case(&rq.qname)
                || eq.qtype != rq.qtype
                || eq.qclass != rq.qclass)
        {
            continue;
        }
        // При усечении UDP-ответа (TC=1) автоматически переключаемся на TCP fallback (RFC 1035)
        if (rh.flags & 0x0200) != 0
            && let Ok(Ok(tcp_resp)) =
                tokio::time::timeout(Duration::from_secs(3), query_tcp_dns(upstream, &outbound))
                    .await
        {
            return Ok(tcp_resp);
        }
        return Ok(resp.to_vec());
    }
}

/// Конкурентный слушатель `UDP/53` (RFC 1035): каждый пакет обрабатывается в отдельной задаче
/// с ограниченным семафором (устраняет последовательную блокировку 0.33 QPS при таймауте апстрима!).
pub async fn serve_udp_dns(
    sock: UdpSocket,
    engine: Arc<ProtectiveDnsEngine>,
    default_policy: DnsClientPolicy,
) -> std::io::Result<()> {
    let sock = Arc::new(sock);
    let sem = Arc::new(Semaphore::new(512));
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            continue;
        };
        let packet = buf[..n].to_vec();
        let sock_c = Arc::clone(&sock);
        let eng_c = Arc::clone(&engine);
        let pol_c = default_policy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let effective_pol = eng_c.policy_for_client(peer.ip(), &pol_c);
            if let Ok(out) = eng_c.handle_query(&packet, peer.ip(), &effective_pol).await {
                let _ = sock_c.send_to(&out.response_wire, peer).await;
            }
        });
    }
}

/// Слушатель `TCP/53` (RFC 1035/7766: 2-байтный big-endian префикс, лимит 256 соединений, таймауты, keep-alive).
pub async fn serve_tcp_dns(
    listener: TcpListener,
    engine: Arc<ProtectiveDnsEngine>,
    default_policy: DnsClientPolicy,
) -> std::io::Result<()> {
    let sem = Arc::new(Semaphore::new(256));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let eng = Arc::clone(&engine);
        let default_pol = default_policy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_dns_stream(stream, peer.ip(), &eng, &default_pol).await;
        });
    }
}

/// Слушатель `DoT` (`TCP/853` поверх `tokio-rustls` TLS 1.3 `aws_lc_rs`) с лимитом соединений и таймаутами.
pub async fn serve_dot_tls13(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    engine: Arc<ProtectiveDnsEngine>,
    default_policy: DnsClientPolicy,
) -> std::io::Result<()> {
    let sem = Arc::new(Semaphore::new(256));
    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let acc = acceptor.clone();
        let eng = Arc::clone(&engine);
        let default_pol = default_policy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), acc.accept(tcp)).await
            {
                let _ = handle_dns_stream(tls, peer.ip(), &eng, &default_pol).await;
            }
        });
    }
}

async fn handle_dns_stream<S>(
    mut stream: S,
    peer_ip: IpAddr,
    engine: &ProtectiveDnsEngine,
    default_policy: &DnsClientPolicy,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let io_timeout = Duration::from_secs(5);
    for _ in 0..64u32 {
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(io_timeout, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 || msg_len > 4096 {
            break;
        }
        let mut query = vec![0u8; msg_len];
        if tokio::time::timeout(io_timeout, stream.read_exact(&mut query))
            .await
            .map_or(true, |r| r.is_err())
        {
            break;
        }
        let effective_pol = engine.policy_for_client(peer_ip, default_policy);
        if let Ok(out) = engine.handle_query(&query, peer_ip, &effective_pol).await {
            let resp_len = u16::try_from(out.response_wire.len()).unwrap_or(0);
            let write_ok = tokio::time::timeout(io_timeout, async {
                stream.write_all(&resp_len.to_be_bytes()).await?;
                stream.write_all(&out.response_wire).await?;
                stream.flush().await
            })
            .await
            .is_ok_and(|r| r.is_ok());
            if !write_ok {
                break;
            }
        }
    }
    Ok(())
}

/// Помощник TCP DNS клиента (для интеграционных тестов).
pub async fn query_tcp_dns(addr: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await?;
    let qlen = u16::try_from(query.len()).unwrap_or(0);
    s.write_all(&qlen.to_be_bytes()).await?;
    s.write_all(query).await?;
    s.flush().await?;
    let mut rlen_buf = [0u8; 2];
    s.read_exact(&mut rlen_buf).await?;
    let rlen = usize::from(u16::from_be_bytes(rlen_buf));
    let mut resp = vec![0u8; rlen];
    s.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Извлекает доменную часть хоста из URL-шаблона (например `"https://evil.example/admin/*"` -> `"evil.example"`).
fn extract_url_pattern_host(pattern: &str) -> Option<String> {
    let trimmed = pattern.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_part = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host_part.is_empty()).then_some(host_part)
}
