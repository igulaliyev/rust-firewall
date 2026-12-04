//! Движок `Protective DNS Front-End` (`firewall-dns-proxy`):
//! - Raw L1 кэш + Singleflight к loopback `Unbound` (`127.0.0.1:5353`);
//! - Пост-L1 конвейер `Per-VLAN / ZTNA`: доменная блокировка (`ArcSwap`), Anti-CNAME-cloaking,
//!   `rpz-ip`, опциональный `ECH strip` (`AD=0` + удаление `RRSIG`) и синхронный `dns_snoop_ip` ДО ответа клиенту;
//! - Слушатели `UDP/53`, `TCP/53` и `DoT` (`TCP/853` на `tokio-rustls` TLS 1.3 `aws_lc_rs`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use firewall_config::{DnsProxyConfig, DnsRecursorEngine};
use firewall_ti_ingestor::HotDomainFilter;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;

use crate::dns_wire::{
    DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, DnsAnswerData, EDE_BLOCKED, EDE_FILTERED,
    build_nxdomain_with_ede, extract_ips_with_ttl, extract_response_answers, parse_dns_header,
    parse_dns_query, rewrite_dns_txid, rewrite_dns_txid_and_qname_case,
    strip_svcb_https_ech_params,
};
use crate::l1_cache::{DnsCacheKey, RawDnsL1Cache, SingleflightDns};
use crate::recursor::SafeRustRecursor;
use tokio::sync::Semaphore;

/// Политика DNS для конкретного клиента/VLAN/ZTNA-сегмента.
#[derive(Clone, Debug, Default)]
pub struct DnsClientPolicy {
    pub profile_id: String,
    pub apply_ti_blocking: bool,
    pub strip_ech: bool,
    pub snoop_domains: Vec<String>,
    pub blocked_answer_cidrs: Vec<IpNet>,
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
pub type SnoopSink = Arc<dyn Fn(DnsSnoopUpdate) + Send + Sync>;

/// Асинхронный upstream-транспорт (по умолчанию UDP к loopback `Unbound`, а в режиме
/// `DnsRecursorEngine::HickoryRecursor` — встроенный safe-Rust `SafeRustRecursor`).
#[derive(Clone)]
pub struct ProtectiveDnsEngine {
    pub cfg: DnsProxyConfig,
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
        let recursor = if cfg.recursor_engine == DnsRecursorEngine::HickoryRecursor {
            let mut rcfg = cfg.rust_recursor.clone();
            if rcfg.root_hints.is_empty() {
                rcfg.root_hints.push(upstream_unbound);
            }
            Some(Arc::new(SafeRustRecursor::new(rcfg)))
        } else {
            None
        };
        Self {
            cfg,
            upstream_unbound,
            domain_filter,
            l1_cache: Arc::new(RawDnsL1Cache::default()),
            singleflight: Arc::new(SingleflightDns::default()),
            snoop_sink,
            recursor,
        }
    }

    #[must_use]
    pub fn with_recursor(mut self, recursor: Arc<SafeRustRecursor>) -> Self {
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

        // 1. Pre-resolution блокировка домена по суффиксному FST/Radix
        if policy.apply_ti_blocking
            && let Some(matched) = self.domain_filter.lookup(&q.qname)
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

        // 2. Raw L1 кэш + Singleflight к loopback Unbound (храним СТРОГО немутированный ответ!)
        let cache_key = DnsCacheKey {
            qname: q.qname.clone(),
            qtype: q.qtype,
            qclass: q.qclass,
        };
        let raw_upstream = if let Some(hit) = self.l1_cache.get(&cache_key).await {
            hit
        } else {
            let upstream_addr = self.upstream_unbound;
            let recursor_opt = if self.cfg.recursor_engine == DnsRecursorEngine::HickoryRecursor {
                self.recursor.clone()
            } else {
                None
            };
            let q_owned = query_wire.to_vec();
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
                    if let Some(rh) = parse_dns_header(&resp) {
                        let rcode = rh.flags & 0x000F;
                        if rcode == DNS_RCODE_NOERROR || rcode == DNS_RCODE_NXDOMAIN {
                            let min_ttl = extract_response_answers(&resp)
                                .iter()
                                .map(|r| r.ttl)
                                .min()
                                .unwrap_or(60);
                            cache_clone.insert(key_clone, resp.clone(), min_ttl).await;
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

        // 3b. rpz-ip проверка A/AAAA ответов
        let ips_with_ttl = extract_ips_with_ttl(&answers);
        if policy.apply_ti_blocking {
            for &(ip, _) in &ips_with_ttl {
                if policy.blocked_answer_cidrs.iter().any(|c| c.contains(&ip)) {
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
                .any(|d| d.eq_ignore_ascii_case(&q.qname))
        {
            let upd = DnsSnoopUpdate {
                domain: q.qname.clone(),
                ips_with_ttl: safe_snoop_ips,
            };
            if let Some(sink) = &self.snoop_sink {
                sink(upd.clone());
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

fn generate_random_txid() -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut h = RandomState::new().build_hasher();
    h.write_u64(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64),
    );
    (h.finish() as u16).max(1)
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

    let expected_txid = generate_random_txid();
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
            if let Ok(out) = eng_c.handle_query(&packet, peer.ip(), &pol_c).await {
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
        let pol = default_policy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_dns_stream(stream, peer.ip(), &eng, &pol).await;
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
        let pol = default_policy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), acc.accept(tcp)).await
            {
                let _ = handle_dns_stream(tls, peer.ip(), &eng, &pol).await;
            }
        });
    }
}

async fn handle_dns_stream<S>(
    mut stream: S,
    peer_ip: IpAddr,
    engine: &ProtectiveDnsEngine,
    policy: &DnsClientPolicy,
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
        if let Ok(out) = engine.handle_query(&query, peer_ip, policy).await {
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
