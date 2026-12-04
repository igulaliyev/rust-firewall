//! `firewall-dns-proxy` — Protective DNS Front-End (`UDP/53`, `TCP/53`, `DoT TCP/853` на `rustls`):
//! - Raw L1 кэш + Singleflight перед loopback `Unbound` (`127.0.0.1`);
//! - Пост-L1 политика `Per-VLAN / ZTNA` (без кросс-профильной утечки кэша);
//! - Блокировка исключительно через `NXDOMAIN + RFC 8914 EDE 15/17` (NO Sinkhole IP!);
//! - Удаление `ECH` (`SvcParamKey = 5`) из `SVCB/HTTPS` с обязательным `AD = 0` и удалением `RRSIG`;
//! - Синхронное обновление `dns_snoop_ip` ДО отправки DNS-ответа клиенту.

pub mod dns_wire;
pub mod l1_cache;
pub mod proxy_engine;
pub mod recursor;

pub use dns_wire::{
    DNS_CLASS_IN, DNS_FLAG_AA, DNS_FLAG_AD, DNS_FLAG_CD, DNS_FLAG_QR, DNS_FLAG_RA, DNS_FLAG_RD,
    DNS_FLAG_TC, DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN, DNS_RCODE_SERVFAIL, DNS_TYPE_A,
    DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_DNSKEY, DNS_TYPE_DS, DNS_TYPE_HTTPS, DNS_TYPE_MX,
    DNS_TYPE_NS, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_RRSIG, DNS_TYPE_SOA, DNS_TYPE_SRV,
    DNS_TYPE_SVCB, DnsAnswerData, DnsAnswerRecord, DnsHeader, DnsQuestion, DnskeyRecord, DsRecord,
    EDE_BLOCKED, EDE_DNSSEC_BOGUS, EDE_FILTERED, EDNS_DO_BIT, EDNS_OPT_EXTENDED_DNS_ERROR,
    ParsedDnsPacket, ParsedDnsRr, ParsedEdeOption, RrsigRecord, SVCB_PARAM_ECH,
    build_iterative_edns0_query, build_nxdomain_with_ede, build_servfail_with_ede,
    build_test_dns_query, build_test_https_ech_response, compute_dnskey_key_tag, decode_dns_name,
    decode_dns_name_preserving_case, encode_dns_name, extract_ede_option, extract_ips_with_ttl,
    extract_response_answers, parse_dns_header, parse_dns_query, parse_dnskey_rdata,
    parse_ds_rdata, parse_full_dns_packet, parse_rrsig_rdata, rewrite_dns_txid,
    rewrite_dns_txid_and_qname_case, set_dns_ad_flag, strip_svcb_https_ech_params,
};
pub use l1_cache::{
    DnsCacheKey, MAX_L1_CACHE_ENTRIES, MAX_L1_TTL_SECS, MIN_L1_TTL_SECS, RawDnsL1Cache,
    SingleflightDns,
};
pub use proxy_engine::{
    DnsClientPolicy, DnsProxyOutcome, DnsSnoopUpdate, OcsfDnsActivityEvent, ProtectiveDnsEngine,
    SnoopSink, query_tcp_dns, serve_dot_tls13, serve_tcp_dns, serve_udp_dns,
};
pub use recursor::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ECDSAP384SHA384, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DS_DIGEST_SHA256, DS_DIGEST_SHA384, MAX_NXDOMAIN_CACHE_ENTRIES,
    MAX_TOTAL_ITERATIVE_QUERIES, RecursorStats, SafeRustRecursor,
    build_canonical_rrset_signing_bytes, compute_ds_digest, is_in_bailiwick, is_strict_subdomain,
    is_subdomain_or_equal, normalize_zone_name, qname_minimisation_next_label,
    randomize_qname_0x20, trust_anchor_to_ds, verify_dnssec_raw_signature,
    verify_ds_matches_dnskey, verify_rrset_with_any_rrsig,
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

    #[tokio::test]
    async fn p2_safe_rust_dnssec_recursor_validates_chain_rejects_bogus_and_poisoned_glue() {
        use std::collections::BTreeMap;

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use firewall_config::{DnsRecursorEngine, DnssecTrustAnchorConfig, RustRecursorConfig};

        let rng = SystemRandom::new();
        let mk_ed = || {
            let pkcs8 =
                Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|e| panic!("ed keygen: {e}"));
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|e| panic!("ed load: {e}"))
        };
        let root_kp = mk_ed();
        let tld_kp = mk_ed();
        let auth_kp = mk_ed();

        let mk_dnskey_rdata = |kp: &Ed25519KeyPair| -> Vec<u8> {
            let mut r = Vec::with_capacity(36);
            r.extend_from_slice(&257u16.to_be_bytes()); // KSK/ZONE flag
            r.push(3); // protocol
            r.push(DNSSEC_ALG_ED25519);
            r.extend_from_slice(kp.public_key().as_ref());
            r
        };
        let root_dk = mk_dnskey_rdata(&root_kp);
        let tld_dk = mk_dnskey_rdata(&tld_kp);
        let auth_dk = mk_dnskey_rdata(&auth_kp);

        let root_tag = compute_dnskey_key_tag(&root_dk);
        let tld_tag = compute_dnskey_key_tag(&tld_dk);
        let auth_tag = compute_dnskey_key_tag(&auth_dk);

        let mk_ds_rdata = |zone: &str, dk: &[u8]| -> Vec<u8> {
            let tag = compute_dnskey_key_tag(dk);
            let digest = compute_ds_digest(zone, dk, DS_DIGEST_SHA256)
                .unwrap_or_else(|| panic!("ds digest"));
            let mut r = Vec::new();
            r.extend_from_slice(&tag.to_be_bytes());
            r.push(DNSSEC_ALG_ED25519);
            r.push(DS_DIGEST_SHA256);
            r.extend_from_slice(&digest);
            r
        };

        let now_sec: u32 = 1_750_000_000;
        let sign_rrset = |signer_zone: &str,
                          kp: &Ed25519KeyPair,
                          key_tag: u16,
                          rrset: &[ParsedDnsRr],
                          corrupt: bool|
         -> ParsedDnsRr {
            let type_covered = rrset[0].rtype;
            let labels = if normalize_zone_name(&rrset[0].name).is_empty() {
                0u8
            } else {
                normalize_zone_name(&rrset[0].name).split('.').count() as u8
            };
            let mut head = Vec::new();
            head.extend_from_slice(&type_covered.to_be_bytes());
            head.push(DNSSEC_ALG_ED25519);
            head.push(labels);
            head.extend_from_slice(&300u32.to_be_bytes()); // orig ttl
            head.extend_from_slice(&(now_sec + 3600).to_be_bytes()); // exp
            head.extend_from_slice(&(now_sec - 3600).to_be_bytes()); // inc
            head.extend_from_slice(&key_tag.to_be_bytes());
            head.extend_from_slice(&encode_dns_name(signer_zone));

            let dummy_sig = RrsigRecord {
                type_covered,
                algorithm: DNSSEC_ALG_ED25519,
                labels,
                original_ttl: 300,
                sig_expiration: now_sec + 3600,
                sig_inception: now_sec - 3600,
                key_tag,
                signer_name: signer_zone.to_owned(),
                signature: Vec::new(),
                rrsig_rdata_no_sig: head.clone(),
            };
            let msg = build_canonical_rrset_signing_bytes(rrset, &dummy_sig)
                .unwrap_or_else(|e| panic!("canon rrset: {e}"));
            let mut sig = kp.sign(&msg).as_ref().to_vec();
            if corrupt && let Some(b) = sig.first_mut() {
                *b ^= 0xFF;
            }
            let mut rdata = head;
            rdata.extend_from_slice(&sig);
            ParsedDnsRr {
                name: rrset[0].name.clone(),
                rtype: DNS_TYPE_RRSIG,
                rclass: DNS_CLASS_IN,
                ttl: 300,
                rdata,
            }
        };

        let encode_packet = |req: &[u8],
                             aa: bool,
                             answers: &[ParsedDnsRr],
                             authorities: &[ParsedDnsRr],
                             additionals: &[ParsedDnsRr]|
         -> Vec<u8> {
            let (hdr, q) = parse_dns_query(req).unwrap_or_else(|| panic!("bad mock req"));
            let mut out = Vec::new();
            let flags = DNS_FLAG_QR | if aa { DNS_FLAG_AA } else { 0 };
            out.extend_from_slice(&hdr.id.to_be_bytes());
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            out.extend_from_slice(&(authorities.len() as u16).to_be_bytes());
            out.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
            // Echo exact 0x20-cased question from request!
            out.extend_from_slice(&req[12..q.question_end_offset]);
            for sec in [answers, authorities, additionals] {
                for rr in sec {
                    out.extend_from_slice(&encode_dns_name(&rr.name));
                    out.extend_from_slice(&rr.rtype.to_be_bytes());
                    out.extend_from_slice(&rr.rclass.to_be_bytes());
                    out.extend_from_slice(&rr.ttl.to_be_bytes());
                    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
                    out.extend_from_slice(&rr.rdata);
                }
            }
            out
        };

        let root_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind root: {e}"));
        let tld_sock = UdpSocket::bind("127.0.0.2:0")
            .await
            .unwrap_or_else(|e| panic!("bind tld: {e}"));
        let auth_sock = UdpSocket::bind("127.0.0.3:0")
            .await
            .unwrap_or_else(|e| panic!("bind auth: {e}"));

        let root_addr = root_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let tld_addr = tld_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let auth_addr = auth_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));

        let root_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let root_seen_clone = Arc::clone(&root_seen);

        // Precompute signed RRsets for Root, TLD, Auth
        let root_dk_rr = ParsedDnsRr {
            name: String::new(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: root_dk.clone(),
        };
        let root_dk_sig = sign_rrset(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&root_dk_rr),
            false,
        );
        let tld_ds_rr = ParsedDnsRr {
            name: "tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("tld", &tld_dk),
        };
        let tld_ds_sig = sign_rrset(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&tld_ds_rr),
            false,
        );

        let tld_dk_rr = ParsedDnsRr {
            name: "tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: tld_dk.clone(),
        };
        let tld_dk_sig = sign_rrset(
            "tld",
            &tld_kp,
            tld_tag,
            std::slice::from_ref(&tld_dk_rr),
            false,
        );
        let auth_ds_rr = ParsedDnsRr {
            name: "example.tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("example.tld", &auth_dk),
        };
        let auth_ds_sig = sign_rrset(
            "tld",
            &tld_kp,
            tld_tag,
            std::slice::from_ref(&auth_ds_rr),
            false,
        );

        let auth_dk_rr = ParsedDnsRr {
            name: "example.tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: auth_dk.clone(),
        };
        let auth_dk_sig = sign_rrset(
            "example.tld",
            &auth_kp,
            auth_tag,
            std::slice::from_ref(&auth_dk_rr),
            false,
        );
        let www_a_rr = ParsedDnsRr {
            name: "www.example.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![93, 184, 216, 34],
        };
        let www_a_sig = sign_rrset(
            "example.tld",
            &auth_kp,
            auth_tag,
            std::slice::from_ref(&www_a_rr),
            false,
        );
        let bogus_a_rr = ParsedDnsRr {
            name: "bogus.example.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![93, 184, 216, 99],
        };
        let bogus_a_sig = sign_rrset(
            "example.tld",
            &auth_kp,
            auth_tag,
            std::slice::from_ref(&bogus_a_rr),
            true, // Повреждённая RRSIG -> обязан вернуть SERVFAIL + EDE 6!
        );

        // Root server task
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = root_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    if let Ok(mut g) = root_seen_clone.lock() {
                        g.push(q.qname.clone());
                    }
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_packet(
                            &buf[..n],
                            true,
                            &[root_dk_rr.clone(), root_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        let ns_tld = ParsedDnsRr {
                            name: "tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.tld"),
                        };
                        let glue_tld = ParsedDnsRr {
                            name: "ns1.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 2],
                        };
                        encode_packet(
                            &buf[..n],
                            false,
                            &[],
                            &[ns_tld, tld_ds_rr.clone(), tld_ds_sig.clone()],
                            &[glue_tld],
                        )
                    };
                    let _ = root_sock.send_to(&resp, peer).await;
                }
            }
        });

        // TLD server task (включает poisoned out-of-bailiwick glue ns1.evil.org!)
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = tld_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_packet(
                            &buf[..n],
                            true,
                            &[tld_dk_rr.clone(), tld_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        let ns_evil = ParsedDnsRr {
                            name: "example.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.evil.org"),
                        };
                        let ns_ok = ParsedDnsRr {
                            name: "example.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.example.tld"),
                        };
                        let glue_evil = ParsedDnsRr {
                            name: "ns1.evil.org".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 99],
                        };
                        let glue_ok = ParsedDnsRr {
                            name: "ns1.example.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 3],
                        };
                        encode_packet(
                            &buf[..n],
                            false,
                            &[],
                            &[ns_evil, ns_ok, auth_ds_rr.clone(), auth_ds_sig.clone()],
                            &[glue_evil, glue_ok],
                        )
                    };
                    let _ = tld_sock.send_to(&resp, peer).await;
                }
            }
        });

        // Auth server task
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = auth_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_packet(
                            &buf[..n],
                            true,
                            &[auth_dk_rr.clone(), auth_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else if q.qname == "bogus.example.tld" {
                        encode_packet(
                            &buf[..n],
                            true,
                            &[bogus_a_rr.clone(), bogus_a_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        encode_packet(
                            &buf[..n],
                            true,
                            &[www_a_rr.clone(), www_a_sig.clone()],
                            &[],
                            &[],
                        )
                    };
                    let _ = auth_sock.send_to(&resp, peer).await;
                }
            }
        });

        let root_ta_hex: String = compute_ds_digest("", &root_dk, DS_DIGEST_SHA256)
            .unwrap_or_default()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let mut port_overrides = BTreeMap::new();
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), tld_addr.port());
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), auth_addr.port());

        let rcfg = RustRecursorConfig {
            qname_minimisation: true,
            use_0x20: true,
            dnssec_validate: true,
            max_delegation_depth: 16,
            max_ns_queries_per_level: 4,
            root_hints: vec![root_addr],
            trust_anchors_ds: vec![DnssecTrustAnchorConfig {
                zone: ".".to_owned(),
                key_tag: root_tag,
                algorithm: DNSSEC_ALG_ED25519,
                digest_type: DS_DIGEST_SHA256,
                digest_hex: root_ta_hex,
            }],
            rpz_ns_blocklist: vec![],
        };
        let recursor =
            SafeRustRecursor::new(rcfg.clone()).with_port_overrides(port_overrides.clone());

        // 1. Валидная цепочка DNSSEC Root -> TLD -> Auth -> NOERROR + AD=1 + QNAME minimisation + отброшенный evil glue!
        let q_ok = build_test_dns_query(0x7788, "www.example.tld", DNS_TYPE_A);
        let (resp_ok, stats_ok) = recursor
            .resolve_iterative(&q_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("recursor ok failed: {e}"));
        let hdr_ok = parse_dns_header(&resp_ok).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(hdr_ok.flags & 0x000F, DNS_RCODE_NOERROR);
        assert_ne!(
            hdr_ok.flags & DNS_FLAG_AD,
            0,
            "valid DNSSEC chain must set AD=1"
        );
        assert!(stats_ok.dnssec_validated);
        assert!(
            stats_ok.rejected_out_of_bailiwick_glue >= 1,
            "poisoned out-of-bailiwick glue ns1.evil.org must be rejected"
        );
        // QNAME minimisation: Root НИКОГДА не видел полный `www.example.tld`!
        let seen_by_root = root_seen.lock().map(|g| g.clone()).unwrap_or_default();
        assert!(
            seen_by_root.iter().all(|q| q != "www.example.tld"),
            "QNAME minimisation violated, root saw: {seen_by_root:?}"
        );

        // 2. Повреждённая подпись RRSIG -> SERVFAIL + EDE 6 (DNSSEC Bogus)!
        let q_bogus = build_test_dns_query(0x8899, "bogus.example.tld", DNS_TYPE_A);
        let (resp_bogus, stats_bogus) = recursor
            .resolve_iterative(&q_bogus, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("recursor bogus failed: {e}"));
        let hdr_bogus = parse_dns_header(&resp_bogus).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(hdr_bogus.flags & 0x000F, DNS_RCODE_SERVFAIL);
        assert_eq!(hdr_bogus.flags & DNS_FLAG_AD, 0);
        assert!(!stats_bogus.dnssec_validated);
        let ede_bogus = extract_ede_option(&resp_bogus).unwrap_or_else(|| panic!("missing EDE 6"));
        assert_eq!(ede_bogus.info_code, EDE_DNSSEC_BOGUS);

        // 3. rpz-nsdname блокировка NS -> NXDOMAIN + EDE 15!
        let mut rcfg_rpz = rcfg.clone();
        rcfg_rpz.rpz_ns_blocklist = vec!["evil.org".to_owned()];
        let rec_rpz = SafeRustRecursor::new(rcfg_rpz).with_port_overrides(port_overrides.clone());
        let (resp_rpz, stats_rpz) = rec_rpz
            .resolve_iterative(&q_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("rpz-ns failed: {e}"));
        assert!(stats_rpz.blocked_by_rpz_ns);
        let hdr_rpz = parse_dns_header(&resp_rpz).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(hdr_rpz.flags & 0x000F, DNS_RCODE_NXDOMAIN);
        let ede_rpz = extract_ede_option(&resp_rpz).unwrap_or_else(|| panic!("missing EDE 15"));
        assert_eq!(ede_rpz.info_code, EDE_BLOCKED);

        // 4. Квота NXNSAttack (`max_delegation_depth = 1`) -> SERVFAIL!
        let mut rcfg_shallow = rcfg;
        rcfg_shallow.max_delegation_depth = 1;
        let rec_shallow =
            SafeRustRecursor::new(rcfg_shallow).with_port_overrides(port_overrides.clone());
        let (resp_sh, _) = rec_shallow
            .resolve_iterative(&q_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("shallow failed: {e}"));
        let hdr_sh = parse_dns_header(&resp_sh).unwrap_or_else(|| panic!("no hdr"));
        assert_eq!(hdr_sh.flags & 0x000F, DNS_RCODE_SERVFAIL);

        // 5. Интеграция в ProtectiveDnsEngine с `DnsRecursorEngine::HickoryRecursor`
        let dcfg = DnsProxyConfig {
            recursor_engine: DnsRecursorEngine::HickoryRecursor,
            ..Default::default()
        };
        let engine = ProtectiveDnsEngine::new(
            dcfg,
            root_addr,
            Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[]))),
            None,
        )
        .with_recursor(Arc::new(recursor));
        let _ = engine.cfg.recursor_engine;
        assert!(engine.recursor.is_some());
    }
}
