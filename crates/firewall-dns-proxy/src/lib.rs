//! `firewall-dns-proxy` — Protective DNS Front-End (`UDP/53`, `TCP/53`, `DoT TCP/853` на `rustls`):
//! - Raw L1 кэш + Singleflight перед loopback `Unbound` (`127.0.0.1`);
//! - Пост-L1 политика `Per-VLAN / ZTNA` (без кросс-профильной утечки кэша);
//! - Блокировка исключительно через `NXDOMAIN + RFC 8914 EDE 15/17` (NO Sinkhole IP!);
//! - Удаление `ECH` (`SvcParamKey = 5`) из `SVCB/HTTPS` с обязательным `AD = 0` и удалением `RRSIG`;
//! - Синхронное обновление `dns_snoop_ip` ДО отправки DNS-ответа клиенту.

pub mod dns_wire;
pub mod l1_cache;
pub mod proxy_engine;

pub use dns_wire::{
    DNS_CLASS_IN, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME,
    DNS_TYPE_HTTPS, DNS_TYPE_MX, DNS_TYPE_NS, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_RRSIG,
    DNS_TYPE_SOA, DNS_TYPE_SRV, DNS_TYPE_SVCB, DnsAnswerData, DnsAnswerRecord, DnsHeader,
    DnsQuestion, EDE_BLOCKED, EDE_FILTERED, EDNS_OPT_EXTENDED_DNS_ERROR, ParsedEdeOption,
    SVCB_PARAM_ECH, build_nxdomain_with_ede, build_test_dns_query, build_test_https_ech_response,
    decode_dns_name, encode_dns_name, extract_ede_option, extract_ips_with_ttl,
    extract_response_answers, parse_dns_header, parse_dns_query, rewrite_dns_txid,
    rewrite_dns_txid_and_qname_case, strip_svcb_https_ech_params,
};
pub use l1_cache::{
    DnsCacheKey, MAX_L1_CACHE_ENTRIES, MAX_L1_TTL_SECS, MIN_L1_TTL_SECS, RawDnsL1Cache,
    SingleflightDns,
};
pub use proxy_engine::{
    DnsClientPolicy, DnsProxyOutcome, DnsSnoopUpdate, OcsfDnsActivityEvent, ProtectiveDnsEngine,
    SnoopSink, query_tcp_dns, serve_dot_tls13, serve_tcp_dns, serve_udp_dns,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use firewall_config::DnsProxyConfig;
    use firewall_ti_ingestor::{DomainEntry, HotDomainFilter, SuffixRadixSnapshot};
    use tokio::net::UdpSocket;

    use super::*;

    fn build_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let Some((hdr, q)) = parse_dns_query(query) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        out.extend_from_slice(&hdr.id.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..q.question_end_offset]);
        out.extend_from_slice(&encode_dns_name(&q.qname));
        out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
        out
    }

    #[tokio::test]
    async fn raw_l1_isolates_per_vlan_policies_ech_strip_ede_and_sync_dns_snoop() {
        // Запускаем mock loopback Unbound UDP сервер
        let mock_unbound = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) => panic!("bind mock unbound: {e}"),
        };
        let unbound_addr = match mock_unbound.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr: {e}"),
        };
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = mock_unbound.recv_from(&mut buf).await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                if let Some((hdr, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_HTTPS {
                        build_test_https_ech_response(hdr.id, &q.qname)
                    } else {
                        build_a_response(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 120)
                    };
                    let _ = mock_unbound.send_to(&resp, peer).await;
                }
            }
        });

        let snap = SuffixRadixSnapshot::compile(
            &[DomainEntry {
                domain: "malware.bad.test".to_owned(),
                feed_id: "rpz-c2".to_owned(),
                category: "malware".to_owned(),
            }],
            &[],
        );
        let filter = Arc::new(HotDomainFilter::new(snap));
        let snooped: Arc<Mutex<Vec<DnsSnoopUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let snooped_cb = Arc::clone(&snooped);
        let engine = ProtectiveDnsEngine::new(
            DnsProxyConfig::default(),
            unbound_addr,
            filter,
            Some(Arc::new(move |upd| {
                if let Ok(mut g) = snooped_cb.lock() {
                    g.push(upd);
                }
            })),
        );

        let corp_policy = DnsClientPolicy {
            profile_id: "vlan-corp".to_owned(),
            apply_ti_blocking: true,
            strip_ech: true,
            snoop_domains: vec!["api.partner.example".to_owned()],
            blocked_answer_cidrs: vec![],
        };
        let guest_policy = DnsClientPolicy {
            profile_id: "vlan-guest".to_owned(),
            apply_ti_blocking: false,
            strip_ech: false,
            snoop_domains: vec![],
            blocked_answer_cidrs: vec![],
        };
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 50));

        // 1. Заблокированный домен -> NXDOMAIN + RFC 8914 EDE 15 (Blocked), БЕЗ Sinkhole IP!
        let bad_q = build_test_dns_query(0x1122, "sub.malware.bad.test", DNS_TYPE_A);
        let bad_res = match engine.handle_query(&bad_q, client_ip, &corp_policy).await {
            Ok(v) => v,
            Err(e) => panic!("bad_q failed: {e}"),
        };
        let bad_hdr = parse_dns_header(&bad_res.response_wire).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(bad_hdr.flags & 0x000F, DNS_RCODE_NXDOMAIN);
        assert_eq!(bad_hdr.ancount, 0);
        let ede = extract_ede_option(&bad_res.response_wire).unwrap_or_else(|| panic!("no EDE"));
        assert_eq!(ede.info_code, EDE_BLOCKED);
        assert!(ede.extra_text.contains("rpz-c2"));
        assert_eq!(bad_res.event.class_uid, 4003);

        // 2. HTTPS RR с ECH + RRSIG + AD=1:
        //    - Для vlan-corp (`strip_ech=true`): ECH удалён, AD=0, RRSIG удалён!
        //    - Затем для vlan-guest (`strip_ech=false`) из ТОГО ЖЕ Raw L1 кэша (upstream_hits не растёт!):
        //      исходный ECH, AD=1 и RRSIG сохранены полностью (ZERO утечки между профилями)!
        let https_q1 = build_test_dns_query(0x2233, "ech.example.com", DNS_TYPE_HTTPS);
        let corp_https = match engine
            .handle_query(&https_q1, client_ip, &corp_policy)
            .await
        {
            Ok(v) => v,
            Err(e) => panic!("corp https failed: {e}"),
        };
        assert!(corp_https.event.stripped_ech);
        let chdr = parse_dns_header(&corp_https.response_wire).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(
            chdr.flags & 0x0020,
            0,
            "AD flag must be cleared on ECH strip"
        );
        assert_eq!(chdr.ancount, 1, "RRSIG must be stripped on ECH strip");
        assert!(
            !corp_https
                .response_wire
                .windows(4)
                .any(|w| w == [0xDE, 0xAD, 0xBE, 0xEF])
        );
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let https_q2 = build_test_dns_query(0x4455, "ech.example.com", DNS_TYPE_HTTPS);
        let guest_https = match engine
            .handle_query(&https_q2, client_ip, &guest_policy)
            .await
        {
            Ok(v) => v,
            Err(e) => panic!("guest https failed: {e}"),
        };
        assert!(!guest_https.event.stripped_ech);
        let ghdr = parse_dns_header(&guest_https.response_wire).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(ghdr.id, 0x4455);
        assert_ne!(
            ghdr.flags & 0x0020,
            0,
            "Raw L1 must keep AD=1 for non-stripping VLAN"
        );
        assert_eq!(
            ghdr.ancount, 2,
            "Raw L1 must keep RRSIG for non-stripping VLAN"
        );
        assert!(
            guest_https
                .response_wire
                .windows(4)
                .any(|w| w == [0xDE, 0xAD, 0xBE, 0xEF])
        );
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            1,
            "must hit Raw L1 cache"
        );

        // 3. Синхронный `dns_snoop_ip`: колбэк вызван ДО возврата ответа клиенту!
        let snoop_q = build_test_dns_query(0x6677, "api.partner.example", DNS_TYPE_A);
        let snoop_res = match engine.handle_query(&snoop_q, client_ip, &corp_policy).await {
            Ok(v) => v,
            Err(e) => panic!("snoop query failed: {e}"),
        };
        assert!(snoop_res.snoop_update.is_some());
        let recorded = snooped.lock().map(|g| g.len()).unwrap_or(0);
        assert_eq!(recorded, 1);
    }
}
