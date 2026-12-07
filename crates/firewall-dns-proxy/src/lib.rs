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
    DNS_TYPE_NS, DNS_TYPE_NSEC, DNS_TYPE_NSEC3, DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_RRSIG,
    DNS_TYPE_SOA, DNS_TYPE_SRV, DNS_TYPE_SVCB, DnsAnswerData, DnsAnswerRecord, DnsHeader,
    DnsQuestion, DnskeyRecord, DsRecord, EDE_BLOCKED, EDE_DNSSEC_BOGUS, EDE_FILTERED, EDNS_DO_BIT,
    EDNS_OPT_EXTENDED_DNS_ERROR, Nsec3Record, NsecRecord, ParsedDnsPacket, ParsedDnsRr,
    ParsedEdeOption, RrsigRecord, SVCB_PARAM_ECH, SoaRecord, build_iterative_edns0_query,
    build_nxdomain_with_ede, build_servfail_with_ede, build_test_dns_query,
    build_test_https_ech_response, compute_dnskey_key_tag, decode_dns_name,
    decode_dns_name_preserving_case, decode_uncompressed_dns_name, encode_dns_name,
    encode_nsec_type_bitmaps, extract_ede_option, extract_edns_do_bit, extract_ips_with_ttl,
    extract_ips_with_ttl_for_qname, extract_negative_soa_ttl, extract_response_answers,
    nsec_bitmap_has_type, parse_dns_header, parse_dns_query, parse_dnskey_rdata, parse_ds_rdata,
    parse_full_dns_packet, parse_nsec_rdata, parse_nsec3_rdata, parse_rrsig_rdata, parse_soa_rdata,
    rebuild_dns_response, rewrite_dns_txid, rewrite_dns_txid_and_qname_case, set_dns_ad_flag,
    strip_svcb_https_ech_params, validate_nsec_type_bitmaps,
};
pub use l1_cache::{
    DnsCacheKey, MAX_L1_CACHE_ENTRIES, MAX_L1_TTL_SECS, MIN_L1_TTL_SECS, RawDnsL1Cache,
    SingleflightDns,
};
pub use proxy_engine::{
    DnsClientPolicy, DnsProxyOutcome, DnsSnoopUpdate, OcsfDnsActivityEvent, ProtectiveDnsEngine,
    SnoopSink, domain_matches_snoop_pattern, query_tcp_dns, serve_dot_tls13, serve_tcp_dns,
    serve_udp_dns,
};
pub use recursor::{
    DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ECDSAP384SHA384, DNSSEC_ALG_ED25519,
    DNSSEC_ALG_RSASHA256, DS_DIGEST_SHA256, DS_DIGEST_SHA384, MAX_CNAME_CHAIN_HOPS,
    MAX_CRYPTO_VALIDATIONS_PER_QUERY, MAX_DNSKEYS_PER_ZONE, MAX_DS_PER_ZONE, MAX_GLUELESS_DEPTH,
    MAX_NSEC3_HASH_CALCS, MAX_NSEC3_ITERATIONS, MAX_NXDOMAIN_CACHE_ENTRIES,
    MAX_SIG_VERIFICATIONS_PER_RRSET, MAX_TOTAL_ITERATIVE_QUERIES, RecursorStats, SafeRustRecursor,
    build_canonical_rrset_signing_bytes, canon_dns_cmp, compute_ds_digest, compute_nsec3_hash,
    decode_base32hex_sha1, dnssec_label_count, encode_base32hex_sha1, is_in_bailiwick,
    is_strict_subdomain, is_subdomain_or_equal, normalize_zone_name, qname_minimisation_next_label,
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
                let cb = Arc::clone(&snooped_cb);
                Box::pin(async move {
                    if let Ok(mut g) = cb.lock() {
                        g.push(upd);
                    }
                })
            })),
        );

        let corp_policy = DnsClientPolicy {
            profile_id: "vlan-corp".to_owned(),
            apply_ti_blocking: true,
            block_categories: vec![],
            strip_ech: true,
            snoop_domains: vec!["api.partner.example".to_owned()],
            blocked_answer_cidrs: vec![],
            custom_allowed_domains: vec![],
            custom_blocked_domains: vec![],
        };
        let guest_policy = DnsClientPolicy {
            profile_id: "vlan-guest".to_owned(),
            apply_ti_blocking: false,
            block_categories: vec![],
            strip_ech: false,
            snoop_domains: vec![],
            blocked_answer_cidrs: vec![],
            custom_allowed_domains: vec![],
            custom_blocked_domains: vec![],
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

    #[tokio::test]
    async fn p1_dnssec_nsec_nsec3_downgrade_keytrap_negative_ttl_bailiwick_and_do_isolation() {
        use std::collections::BTreeMap;

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use firewall_config::{DnssecTrustAnchorConfig, RustRecursorConfig};

        let rng = SystemRandom::new();
        let mk_ed = || {
            let pkcs8 =
                Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|e| panic!("ed keygen: {e}"));
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|e| panic!("ed load: {e}"))
        };
        let root_kp = mk_ed();
        let signed_kp = mk_ed();

        let mk_dnskey_rdata = |kp: &Ed25519KeyPair| -> Vec<u8> {
            let mut r = Vec::with_capacity(36);
            r.extend_from_slice(&257u16.to_be_bytes());
            r.push(3);
            r.push(DNSSEC_ALG_ED25519);
            r.extend_from_slice(kp.public_key().as_ref());
            r
        };
        let root_dk = mk_dnskey_rdata(&root_kp);
        let signed_dk = mk_dnskey_rdata(&signed_kp);
        let root_tag = compute_dnskey_key_tag(&root_dk);
        let signed_tag = compute_dnskey_key_tag(&signed_dk);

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

        let mk_soa_rdata = |zone: &str, min_ttl: u32| -> Vec<u8> {
            let mut r = encode_dns_name(&format!("ns1.{zone}"));
            r.extend_from_slice(&encode_dns_name(&format!("hostmaster.{zone}")));
            r.extend_from_slice(&1u32.to_be_bytes()); // serial
            r.extend_from_slice(&3600u32.to_be_bytes()); // refresh
            r.extend_from_slice(&600u32.to_be_bytes()); // retry
            r.extend_from_slice(&86400u32.to_be_bytes()); // expire
            r.extend_from_slice(&min_ttl.to_be_bytes()); // minimum
            r
        };

        let mk_nsec_rdata = |next_name: &str, types: &[u16]| -> Vec<u8> {
            let mut r = encode_dns_name(next_name);
            r.extend_from_slice(&encode_nsec_type_bitmaps(types));
            r
        };

        let mk_nsec3_rdata = |flags: u8,
                              iterations: u16,
                              salt: &[u8],
                              next_hash: &[u8; 20],
                              types: &[u16]|
         -> Vec<u8> {
            let mut r = Vec::new();
            r.push(1); // SHA-1
            r.push(flags);
            r.extend_from_slice(&iterations.to_be_bytes());
            r.push(salt.len() as u8);
            r.extend_from_slice(salt);
            r.push(20);
            r.extend_from_slice(next_hash);
            r.extend_from_slice(&encode_nsec_type_bitmaps(types));
            r
        };

        let now_sec: u32 = 1_760_000_000;
        let sign_rrset_with_labels = |signer_zone: &str,
                                      kp: &Ed25519KeyPair,
                                      key_tag: u16,
                                      rrset: &[ParsedDnsRr],
                                      labels_override: Option<u8>|
         -> ParsedDnsRr {
            let type_covered = rrset[0].rtype;
            let labels =
                labels_override.unwrap_or_else(|| dnssec_label_count(&rrset[0].name) as u8);
            let mut head = Vec::new();
            head.extend_from_slice(&type_covered.to_be_bytes());
            head.push(DNSSEC_ALG_ED25519);
            head.push(labels);
            head.extend_from_slice(&300u32.to_be_bytes());
            head.extend_from_slice(&(now_sec + 3600).to_be_bytes());
            head.extend_from_slice(&(now_sec - 3600).to_be_bytes());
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
            let sig = kp.sign(&msg).as_ref().to_vec();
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

        let encode_packet_rcode = |req: &[u8],
                                   aa: bool,
                                   rcode: u16,
                                   answers: &[ParsedDnsRr],
                                   authorities: &[ParsedDnsRr],
                                   additionals: &[ParsedDnsRr]|
         -> Vec<u8> {
            let (hdr, q) = parse_dns_query(req).unwrap_or_else(|| panic!("bad mock req"));
            let mut out = Vec::new();
            let flags = DNS_FLAG_QR | if aa { DNS_FLAG_AA } else { 0 } | (rcode & 0x000F);
            out.extend_from_slice(&hdr.id.to_be_bytes());
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            out.extend_from_slice(&(authorities.len() as u16).to_be_bytes());
            out.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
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

        // 1. KeyTrap DoS budget + compressed RRSIG signer_name rejection
        {
            let test_rr = ParsedDnsRr {
                name: "www.sec.tld".to_owned(),
                rtype: DNS_TYPE_A,
                rclass: DNS_CLASS_IN,
                ttl: 300,
                rdata: vec![1, 2, 3, 4],
            };
            let dk_parsed = parse_dnskey_rdata(&signed_dk).unwrap_or_else(|| panic!("dk"));
            let valid_sig_rr = sign_rrset_with_labels(
                "sec.tld",
                &signed_kp,
                signed_tag,
                std::slice::from_ref(&test_rr),
                None,
            );
            let mut bad_sig =
                parse_rrsig_rdata(&valid_sig_rr.rdata).unwrap_or_else(|| panic!("sig"));
            bad_sig.signature[0] ^= 0xFF;
            let flood_sigs = vec![bad_sig; MAX_SIG_VERIFICATIONS_PER_RRSET + 4];
            let err = verify_rrset_with_any_rrsig(
                std::slice::from_ref(&test_rr),
                &flood_sigs,
                &[(signed_tag, dk_parsed)],
                u64::from(now_sec),
            )
            .err()
            .unwrap_or_else(|| panic!("expected keytrap error"));
            assert!(err.contains("keytrap"), "unexpected error: {err}");

            // RFC 4034 §3.1.7: сжатый указатель 0xC0 в signer_name RRSIG обязан отклоняться!
            let mut compressed_rrsig = vec![0u8; 24];
            compressed_rrsig[18] = 0xC0;
            compressed_rrsig[19] = 0x0C;
            assert!(parse_rrsig_rdata(&compressed_rrsig).is_none());
        }

        // 2. Разворачиваем тестовую иерархию:
        //    - Root (signed): делегирует:
        //      * `sec.tld` -> signed (с DS)
        //      * `strip.tld` -> БЕЗ DS и БЕЗ NSEC (DS-strip downgrade атака!)
        //      * `nsec-insec.tld` -> БЕЗ DS, с валидным NSEC (NS, !DS, !SOA)
        //      * `optout.tld` -> БЕЗ DS, с валидным NSEC3 Opt-Out (flags=0x01)
        let root_sock = UdpSocket::bind("127.0.0.10:0")
            .await
            .unwrap_or_else(|e| panic!("bind root: {e}"));
        let sec_sock = UdpSocket::bind("127.0.0.11:0")
            .await
            .unwrap_or_else(|e| panic!("bind sec: {e}"));
        let unsec_sock = UdpSocket::bind("127.0.0.12:0")
            .await
            .unwrap_or_else(|e| panic!("bind unsec: {e}"));

        let root_addr = root_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let sec_addr = sec_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let unsec_addr = unsec_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));

        let unsec_hits = Arc::new(AtomicUsize::new(0));
        let unsec_hits_c = Arc::clone(&unsec_hits);
        let sec_hits = Arc::new(AtomicUsize::new(0));
        let sec_hits_c = Arc::clone(&sec_hits);

        // Precompute Root records
        let root_dk_rr = ParsedDnsRr {
            name: String::new(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: root_dk.clone(),
        };
        let root_dk_sig = sign_rrset_with_labels(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&root_dk_rr),
            None,
        );
        let sec_ds_rr = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("sec.tld", &signed_dk),
        };
        let sec_ds_sig = sign_rrset_with_labels(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&sec_ds_rr),
            None,
        );
        let nsec_insec_rr = ParsedDnsRr {
            name: "nsec-insec.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata("optout.tld", &[DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC]),
        };
        let nsec_insec_sig = sign_rrset_with_labels(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&nsec_insec_rr),
            None,
        );
        // NSEC3 Opt-Out proof at Root for `optout.tld` (single-node Opt-Out NSEC3 at H("") pointing to H("")):
        let root_salt = b"\xAA\xBB";
        let h_root = compute_nsec3_hash("", root_salt, 1).unwrap_or_else(|e| panic!("{e}"));
        let optout_nsec3_owner = encode_base32hex_sha1(&h_root);
        let optout_nsec3_rr = ParsedDnsRr {
            name: optout_nsec3_owner,
            rtype: DNS_TYPE_NSEC3,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec3_rdata(
                0x01, // Opt-Out!
                1,
                root_salt,
                &h_root,
                &[DNS_TYPE_SOA, DNS_TYPE_NS, DNS_TYPE_DNSKEY, DNS_TYPE_RRSIG],
            ),
        };
        let optout_nsec3_sig = sign_rrset_with_labels(
            "",
            &root_kp,
            root_tag,
            std::slice::from_ref(&optout_nsec3_rr),
            None,
        );

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = root_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[root_dk_rr.clone(), root_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else if is_subdomain_or_equal(&q.qname, "sec.tld") {
                        let ns = ParsedDnsRr {
                            name: "sec.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.sec.tld"),
                        };
                        let glue = ParsedDnsRr {
                            name: "ns1.sec.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 11],
                        };
                        encode_packet_rcode(
                            &buf[..n],
                            false,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[ns, sec_ds_rr.clone(), sec_ds_sig.clone()],
                            &[glue],
                        )
                    } else if is_subdomain_or_equal(&q.qname, "strip.tld") {
                        let ns = ParsedDnsRr {
                            name: "strip.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.strip.tld"),
                        };
                        let glue = ParsedDnsRr {
                            name: "ns1.strip.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 12],
                        };
                        // Атака: нет DS и нет NSEC/NSEC3!
                        encode_packet_rcode(
                            &buf[..n],
                            false,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[ns],
                            &[glue],
                        )
                    } else if is_subdomain_or_equal(&q.qname, "nsec-insec.tld") {
                        let ns = ParsedDnsRr {
                            name: "nsec-insec.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.nsec-insec.tld"),
                        };
                        let glue = ParsedDnsRr {
                            name: "ns1.nsec-insec.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 12],
                        };
                        encode_packet_rcode(
                            &buf[..n],
                            false,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[ns, nsec_insec_rr.clone(), nsec_insec_sig.clone()],
                            &[glue],
                        )
                    } else {
                        let ns = ParsedDnsRr {
                            name: "optout.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.optout.tld"),
                        };
                        let glue = ParsedDnsRr {
                            name: "ns1.optout.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 12],
                        };
                        encode_packet_rcode(
                            &buf[..n],
                            false,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[ns, optout_nsec3_rr.clone(), optout_nsec3_sig.clone()],
                            &[glue],
                        )
                    };
                    let _ = root_sock.send_to(&resp, peer).await;
                }
            }
        });

        // Precompute Signed Zone `sec.tld` records
        let sec_dk_rr = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: signed_dk.clone(),
        };
        let sec_dk_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&sec_dk_rr),
            None,
        );
        let sec_soa_rr = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_SOA,
            rclass: DNS_CLASS_IN,
            ttl: 30,
            rdata: mk_soa_rdata("sec.tld", 30),
        };
        let sec_soa_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&sec_soa_rr),
            None,
        );
        // NSEC covering both `missing.sec.tld` and `*.sec.tld` (sec.tld -> www.sec.tld)
        let sec_nsec_nx = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata(
                "www.sec.tld",
                &[
                    DNS_TYPE_SOA,
                    DNS_TYPE_NS,
                    DNS_TYPE_DNSKEY,
                    DNS_TYPE_RRSIG,
                    DNS_TYPE_NSEC,
                ],
            ),
        };
        let sec_nsec_nx_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&sec_nsec_nx),
            None,
        );
        // NSEC exact match at `nodata.sec.tld` with only A (no AAAA)
        let sec_nsec_nodata = ParsedDnsRr {
            name: "nodata.sec.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata("www.sec.tld", &[DNS_TYPE_A, DNS_TYPE_RRSIG, DNS_TYPE_NSEC]),
        };
        let sec_nsec_nodata_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&sec_nsec_nodata),
            None,
        );
        // Wildcard `*.sec.tld` answer for `wild.sec.tld` (labels=2) + covering NSEC (`sec.tld -> www.sec.tld`? No, `w` vs `wild`: `sec.tld -> zzz.sec.tld`)
        let wild_a_rr = ParsedDnsRr {
            name: "wild.sec.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 77],
        };
        let wild_a_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&wild_a_rr),
            Some(2), // *.sec.tld
        );
        let sec_nsec_wild = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata(
                "zzz.sec.tld",
                &[DNS_TYPE_SOA, DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC],
            ),
        };
        let sec_nsec_wild_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&sec_nsec_wild),
            None,
        );
        let wild_bad_rr = ParsedDnsRr {
            name: "wild-noproof.sec.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 78],
        };
        let wild_bad_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&wild_bad_rr),
            Some(2),
        );
        let poison_ok_rr = ParsedDnsRr {
            name: "poison.sec.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![93, 184, 216, 34],
        };
        let poison_ok_sig = sign_rrset_with_labels(
            "sec.tld",
            &signed_kp,
            signed_tag,
            std::slice::from_ref(&poison_ok_rr),
            None,
        );
        let poison_oob_rr = ParsedDnsRr {
            name: "evil.other.org".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![6, 6, 6, 6],
        };

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sec_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    sec_hits_c.fetch_add(1, Ordering::SeqCst);
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[sec_dk_rr.clone(), sec_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else if q.qname == "nx-noproof.sec.tld" {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NXDOMAIN,
                            &[],
                            &[sec_soa_rr.clone(), sec_soa_sig.clone()],
                            &[],
                        )
                    } else if q.qname == "missing.sec.tld" {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NXDOMAIN,
                            &[],
                            &[
                                sec_soa_rr.clone(),
                                sec_soa_sig.clone(),
                                sec_nsec_nx.clone(),
                                sec_nsec_nx_sig.clone(),
                            ],
                            &[],
                        )
                    } else if q.qname == "nodata.sec.tld" && q.qtype == DNS_TYPE_AAAA {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[sec_nsec_nodata.clone(), sec_nsec_nodata_sig.clone()],
                            &[],
                        )
                    } else if q.qname == "nodata-noproof.sec.tld" && q.qtype == DNS_TYPE_AAAA {
                        encode_packet_rcode(&buf[..n], true, DNS_RCODE_NOERROR, &[], &[], &[])
                    } else if q.qname == "wild.sec.tld" {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[wild_a_rr.clone(), wild_a_sig.clone()],
                            &[sec_nsec_wild.clone(), sec_nsec_wild_sig.clone()],
                            &[],
                        )
                    } else if q.qname == "wild-noproof.sec.tld" {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[wild_bad_rr.clone(), wild_bad_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[
                                poison_ok_rr.clone(),
                                poison_ok_sig.clone(),
                                poison_oob_rr.clone(),
                            ],
                            &[],
                            &[],
                        )
                    };
                    let _ = sec_sock.send_to(&resp, peer).await;
                }
            }
        });

        // Unsigned authoritative server (`nsec-insec.tld`, `optout.tld`, `strip.tld`)
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = unsec_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    unsec_hits_c.fetch_add(1, Ordering::SeqCst);
                    let resp = if q.qname == "nx.nsec-insec.tld" {
                        let soa = ParsedDnsRr {
                            name: "nsec-insec.tld".to_owned(),
                            rtype: DNS_TYPE_SOA,
                            rclass: DNS_CLASS_IN,
                            ttl: 10,
                            rdata: mk_soa_rdata("nsec-insec.tld", 10),
                        };
                        encode_packet_rcode(&buf[..n], true, DNS_RCODE_NXDOMAIN, &[], &[soa], &[])
                    } else {
                        let a = ParsedDnsRr {
                            name: q.qname.clone(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 60,
                            rdata: vec![203, 0, 113, 42],
                        };
                        encode_packet_rcode(&buf[..n], true, DNS_RCODE_NOERROR, &[a], &[], &[])
                    };
                    let _ = unsec_sock.send_to(&resp, peer).await;
                }
            }
        });

        let root_ta_hex: String = compute_ds_digest("", &root_dk, DS_DIGEST_SHA256)
            .unwrap_or_default()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut port_overrides = BTreeMap::new();
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 11)), sec_addr.port());
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 12)), unsec_addr.port());
        let rcfg = RustRecursorConfig {
            qname_minimisation: false,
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
        let recursor = SafeRustRecursor::new(rcfg).with_port_overrides(port_overrides);

        // 2a. DS strip-downgrade БЕЗ NSEC/NSEC3 -> SERVFAIL + EDE 6!
        let q_strip = build_test_dns_query(0x1001, "www.strip.tld", DNS_TYPE_A);
        let (r_strip, _) = recursor
            .resolve_iterative(&q_strip, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("strip failed: {e}"));
        let h_strip = parse_dns_header(&r_strip).unwrap_or_else(|| panic!("hdr"));
        assert_eq!(h_strip.flags & 0x000F, DNS_RCODE_SERVFAIL);
        assert_eq!(
            extract_ede_option(&r_strip).map(|e| e.info_code),
            Some(EDE_DNSSEC_BOGUS)
        );

        // 2b. Валидное NSEC доказательство insecure delegation -> NOERROR + AD=0
        let q_insec = build_test_dns_query(0x1002, "www.nsec-insec.tld", DNS_TYPE_A);
        let (r_insec, st_insec) = recursor
            .resolve_iterative(&q_insec, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("insec failed: {e}"));
        let h_insec = parse_dns_header(&r_insec).unwrap_or_else(|| panic!("hdr"));
        assert_eq!(h_insec.flags & 0x000F, DNS_RCODE_NOERROR);
        assert_eq!(h_insec.flags & DNS_FLAG_AD, 0);
        assert!(!st_insec.dnssec_validated);

        // 2c. Валидное NSEC3 Opt-Out доказательство insecure delegation -> NOERROR + AD=0
        let q_optout = build_test_dns_query(0x1003, "www.optout.tld", DNS_TYPE_A);
        let (r_optout, st_optout) = recursor
            .resolve_iterative(&q_optout, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("optout failed: {e}"));
        let h_optout = parse_dns_header(&r_optout).unwrap_or_else(|| panic!("hdr"));
        assert_eq!(h_optout.flags & 0x000F, DNS_RCODE_NOERROR);
        assert_eq!(h_optout.flags & DNS_FLAG_AD, 0);
        assert!(!st_optout.dnssec_validated);

        // 2d. Подписанный NXDOMAIN без NSEC -> SERVFAIL + EDE 6; с NSEC -> NXDOMAIN + AD=1 + RFC 8020 кэш с TTL=30
        let q_nx_bad = build_test_dns_query(0x1004, "nx-noproof.sec.tld", DNS_TYPE_A);
        let (r_nx_bad, _) = recursor
            .resolve_iterative(&q_nx_bad, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("nx bad: {e}"));
        assert_eq!(
            parse_dns_header(&r_nx_bad)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_SERVFAIL
        );

        let q_nx_ok = build_test_dns_query(0x1005, "missing.sec.tld", DNS_TYPE_A);
        let (r_nx_ok, st_nx_ok) = recursor
            .resolve_iterative(&q_nx_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("nx ok: {e}"));
        let h_nx_ok = parse_dns_header(&r_nx_ok).unwrap_or_else(|| panic!("hdr"));
        assert_eq!(h_nx_ok.flags & 0x000F, DNS_RCODE_NXDOMAIN);
        assert_ne!(h_nx_ok.flags & DNS_FLAG_AD, 0);
        assert!(st_nx_ok.dnssec_validated);

        // RFC 8020 subtree hit для подписанного NXDOMAIN до истечения TTL=30 (без новых запросов к sec_sock!)
        let hits_before = sec_hits.load(Ordering::SeqCst);
        let q_nx_sub = build_test_dns_query(0x1006, "child.missing.sec.tld", DNS_TYPE_A);
        let (r_nx_sub, st_nx_sub) = recursor
            .resolve_iterative(&q_nx_sub, Some(u64::from(now_sec) + 10))
            .await
            .unwrap_or_else(|e| panic!("nx sub: {e}"));
        assert_eq!(
            parse_dns_header(&r_nx_sub)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NXDOMAIN
        );
        assert!(st_nx_sub.dnssec_validated);
        assert_eq!(sec_hits.load(Ordering::SeqCst), hits_before);

        // После истечения SOA TTL=30 запись обязана протухнуть!
        let (_, _) = recursor
            .resolve_iterative(&q_nx_ok, Some(u64::from(now_sec) + 40))
            .await
            .unwrap_or_else(|e| panic!("nx expired: {e}"));
        assert!(sec_hits.load(Ordering::SeqCst) > hits_before);

        // 2e. Неподписанный NXDOMAIN НЕ отравляет дочерние поддомены и протухает по SOA TTL=10!
        let q_unsec_nx = build_test_dns_query(0x1007, "nx.nsec-insec.tld", DNS_TYPE_A);
        let (r_unx, _) = recursor
            .resolve_iterative(&q_unsec_nx, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("unsec nx: {e}"));
        assert_eq!(
            parse_dns_header(&r_unx)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NXDOMAIN
        );
        let q_unsec_child = build_test_dns_query(0x1008, "sub.nx.nsec-insec.tld", DNS_TYPE_A);
        let (r_uchild, _) = recursor
            .resolve_iterative(&q_unsec_child, Some(u64::from(now_sec) + 2))
            .await
            .unwrap_or_else(|e| panic!("unsec child: {e}"));
        assert_eq!(
            parse_dns_header(&r_uchild)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NOERROR,
            "неподписанный NXDOMAIN не должен блокировать поддомен!"
        );
        let unsec_before_exp = unsec_hits.load(Ordering::SeqCst);
        let (_, _) = recursor
            .resolve_iterative(&q_unsec_nx, Some(u64::from(now_sec) + 20))
            .await
            .unwrap_or_else(|e| panic!("unsec expired: {e}"));
        assert!(unsec_hits.load(Ordering::SeqCst) > unsec_before_exp);

        // 2f. Подписанный NODATA: с NSEC -> NOERROR + AD=1; без NSEC -> SERVFAIL
        let q_nodata_ok = build_test_dns_query(0x1009, "nodata.sec.tld", DNS_TYPE_AAAA);
        let (r_nd_ok, st_nd_ok) = recursor
            .resolve_iterative(&q_nodata_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("nodata ok: {e}"));
        assert_eq!(
            parse_dns_header(&r_nd_ok)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NOERROR
        );
        assert!(st_nd_ok.dnssec_validated);

        let q_nodata_bad = build_test_dns_query(0x100A, "nodata-noproof.sec.tld", DNS_TYPE_AAAA);
        let (r_nd_bad, _) = recursor
            .resolve_iterative(&q_nodata_bad, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("nodata bad: {e}"));
        assert_eq!(
            parse_dns_header(&r_nd_bad)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_SERVFAIL
        );

        // 2g. Wildcard синтез (`*.sec.tld`): с NSEC -> NOERROR + AD=1; без NSEC -> SERVFAIL
        let q_wild_ok = build_test_dns_query(0x100B, "wild.sec.tld", DNS_TYPE_A);
        let (r_wild_ok, st_wild_ok) = recursor
            .resolve_iterative(&q_wild_ok, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("wild ok: {e}"));
        assert_eq!(
            parse_dns_header(&r_wild_ok)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NOERROR
        );
        assert!(st_wild_ok.dnssec_validated);

        let q_wild_bad = build_test_dns_query(0x100C, "wild-noproof.sec.tld", DNS_TYPE_A);
        let (r_wild_bad, _) = recursor
            .resolve_iterative(&q_wild_bad, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("wild bad: {e}"));
        assert_eq!(
            parse_dns_header(&r_wild_bad)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_SERVFAIL
        );

        // 2h. Bailiwick Answer scrubbing: подброшенная запись `evil.other.org` вычищена из ответа!
        let q_poison = build_test_dns_query(0x100D, "poison.sec.tld", DNS_TYPE_A);
        let (r_poison, st_poison) = recursor
            .resolve_iterative(&q_poison, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("poison: {e}"));
        assert!(st_poison.dnssec_validated);
        let parsed_poison = parse_full_dns_packet(&r_poison).unwrap_or_else(|| panic!("parse"));
        assert!(
            parsed_poison
                .answers
                .iter()
                .all(|rr| normalize_zone_name(&rr.name) != "evil.other.org"),
            "out-of-bailiwick запись не была удалена из Answer!"
        );

        // 3. Raw L1 DnsCacheKey изолирует DO=0 и DO=1 запросы
        let q_do0 = build_iterative_edns0_query(0x2001, "cache-iso.example", DNS_TYPE_A, false);
        let q_do1 = build_iterative_edns0_query(0x2002, "cache-iso.example", DNS_TYPE_A, true);
        assert!(!extract_edns_do_bit(&q_do0));
        assert!(extract_edns_do_bit(&q_do1));
        let cache = RawDnsL1Cache::default();
        let k0 = DnsCacheKey {
            qname: "cache-iso.example".to_owned(),
            qtype: DNS_TYPE_A,
            qclass: DNS_CLASS_IN,
            dnssec_do: false,
            checking_disabled: false,
        };
        let k1 = DnsCacheKey {
            dnssec_do: true,
            ..k0.clone()
        };
        cache.insert(k0.clone(), b"resp-do0".to_vec(), 60).await;
        assert_eq!(
            cache.get(&k0).await.as_deref(),
            Some(b"resp-do0".as_slice())
        );
        assert!(cache.get(&k1).await.is_none());
    }

    #[tokio::test]
    async fn p1_audit_rfc6840_delegation_nsec_ds_nodata_cname_neg_ttl_plain_nxdomain_and_do0() {
        use std::collections::BTreeMap;

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use firewall_config::{DnssecTrustAnchorConfig, RustRecursorConfig};

        let rng = SystemRandom::new();
        let gen_ed25519 = || -> (Ed25519KeyPair, Vec<u8>, u16) {
            let pkcs8 =
                Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|e| panic!("gen ed25519: {e}"));
            let kp =
                Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|e| panic!("kp: {e}"));
            let mut dk = vec![0x01, 0x01, 0x03, DNSSEC_ALG_ED25519];
            dk.extend_from_slice(kp.public_key().as_ref());
            let tag = compute_dnskey_key_tag(&dk);
            (kp, dk, tag)
        };

        let (root_kp, root_dk, root_tag) = gen_ed25519();
        let (parent_kp, parent_dk, parent_tag) = gen_ed25519();

        let mk_ds_rdata = |zone: &str, dk: &[u8]| -> Vec<u8> {
            let tag = compute_dnskey_key_tag(dk);
            let digest = compute_ds_digest(zone, dk, DS_DIGEST_SHA256).unwrap_or_default();
            let mut r = Vec::new();
            r.extend_from_slice(&tag.to_be_bytes());
            r.push(DNSSEC_ALG_ED25519);
            r.push(DS_DIGEST_SHA256);
            r.extend_from_slice(&digest);
            r
        };
        let mk_soa_rdata = |zone: &str, min_ttl: u32| -> Vec<u8> {
            let mut r = encode_dns_name(&format!("ns1.{zone}"));
            r.extend_from_slice(&encode_dns_name(&format!("hostmaster.{zone}")));
            r.extend_from_slice(&1u32.to_be_bytes());
            r.extend_from_slice(&3600u32.to_be_bytes());
            r.extend_from_slice(&600u32.to_be_bytes());
            r.extend_from_slice(&86400u32.to_be_bytes());
            r.extend_from_slice(&min_ttl.to_be_bytes());
            r
        };
        let mk_nsec_rdata = |next_name: &str, types: &[u16]| -> Vec<u8> {
            let mut r = encode_dns_name(next_name);
            r.extend_from_slice(&encode_nsec_type_bitmaps(types));
            r
        };

        let now_sec: u32 = 1_760_000_000;
        let sign_rrset = |signer_zone: &str,
                          kp: &Ed25519KeyPair,
                          key_tag: u16,
                          rrset: &[ParsedDnsRr]|
         -> ParsedDnsRr {
            let type_covered = rrset[0].rtype;
            let labels = dnssec_label_count(&rrset[0].name) as u8;
            let mut head = Vec::new();
            head.extend_from_slice(&type_covered.to_be_bytes());
            head.push(DNSSEC_ALG_ED25519);
            head.push(labels);
            head.extend_from_slice(&300u32.to_be_bytes());
            head.extend_from_slice(&(now_sec + 3600).to_be_bytes());
            head.extend_from_slice(&(now_sec - 3600).to_be_bytes());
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
            let sig = kp.sign(&msg).as_ref().to_vec();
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

        let encode_packet_rcode = |req: &[u8],
                                   aa: bool,
                                   rcode: u16,
                                   answers: &[ParsedDnsRr],
                                   authorities: &[ParsedDnsRr],
                                   additionals: &[ParsedDnsRr]|
         -> Vec<u8> {
            let (hdr, q) = parse_dns_query(req).unwrap_or_else(|| panic!("bad mock req"));
            let mut out = Vec::new();
            let flags = DNS_FLAG_QR | if aa { DNS_FLAG_AA } else { 0 } | (rcode & 0x000F);
            out.extend_from_slice(&hdr.id.to_be_bytes());
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            out.extend_from_slice(&(authorities.len() as u16).to_be_bytes());
            out.extend_from_slice(&(additionals.len() as u16).to_be_bytes());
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
        let parent_sock = UdpSocket::bind("127.0.0.21:0")
            .await
            .unwrap_or_else(|e| panic!("bind parent: {e}"));
        let root_addr = root_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let parent_addr = parent_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));

        // Root records delegating `parent.tld` (signed DS)
        let root_dk_rr = ParsedDnsRr {
            name: String::new(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: root_dk.clone(),
        };
        let root_dk_sig = sign_rrset("", &root_kp, root_tag, std::slice::from_ref(&root_dk_rr));
        let parent_ds_rr = ParsedDnsRr {
            name: "parent.tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("parent.tld", &parent_dk),
        };
        let parent_ds_sig = sign_rrset("", &root_kp, root_tag, std::slice::from_ref(&parent_ds_rr));

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = root_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY && q.qname.is_empty() {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[root_dk_rr.clone(), root_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        let ns = ParsedDnsRr {
                            name: "parent.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.parent.tld"),
                        };
                        let glue = ParsedDnsRr {
                            name: "ns1.parent.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 21],
                        };
                        encode_packet_rcode(
                            &buf[..n],
                            false,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[ns, parent_ds_rr.clone(), parent_ds_sig.clone()],
                            &[glue],
                        )
                    };
                    let _ = root_sock.send_to(&resp, peer).await;
                }
            }
        });

        // Signed `parent.tld` records
        let parent_dk_rr = ParsedDnsRr {
            name: "parent.tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: parent_dk.clone(),
        };
        let parent_dk_sig = sign_rrset(
            "parent.tld",
            &parent_kp,
            parent_tag,
            std::slice::from_ref(&parent_dk_rr),
        );
        let parent_soa_rr = ParsedDnsRr {
            name: "parent.tld".to_owned(),
            rtype: DNS_TYPE_SOA,
            rclass: DNS_CLASS_IN,
            ttl: 60,
            rdata: mk_soa_rdata("parent.tld", 60),
        };
        let parent_soa_sig = sign_rrset(
            "parent.tld",
            &parent_kp,
            parent_tag,
            std::slice::from_ref(&parent_soa_rr),
        );
        // Родительская delegation NSEC: `child.parent.tld -> z.parent.tld` с битом NS и БЕЗ SOA/DS!
        // Законна для QTYPE=DS NODATA на `child.parent.tld`, но ЗАПРЕЩЕНА (RFC 6840 §4.1) для NXDOMAIN поддомена `secret.child.parent.tld`!
        let deleg_nsec_rr = ParsedDnsRr {
            name: "child.parent.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata(
                "z.parent.tld",
                &[DNS_TYPE_NS, DNS_TYPE_RRSIG, DNS_TYPE_NSEC],
            ),
        };
        let deleg_nsec_sig = sign_rrset(
            "parent.tld",
            &parent_kp,
            parent_tag,
            std::slice::from_ref(&deleg_nsec_rr),
        );
        // Легитимная apex NSEC (`parent.tld -> child.parent.tld`, имеет SOA), покрывающая `absent.parent.tld` и `*.parent.tld`
        let apex_nsec_rr = ParsedDnsRr {
            name: "parent.tld".to_owned(),
            rtype: DNS_TYPE_NSEC,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_nsec_rdata(
                "child.parent.tld",
                &[
                    DNS_TYPE_SOA,
                    DNS_TYPE_NS,
                    DNS_TYPE_DNSKEY,
                    DNS_TYPE_RRSIG,
                    DNS_TYPE_NSEC,
                ],
            ),
        };
        let apex_nsec_sig = sign_rrset(
            "parent.tld",
            &parent_kp,
            parent_tag,
            std::slice::from_ref(&apex_nsec_rr),
        );
        let www_a_rr = ParsedDnsRr {
            name: "www.parent.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 44],
        };
        let www_a_sig = sign_rrset(
            "parent.tld",
            &parent_kp,
            parent_tag,
            std::slice::from_ref(&www_a_rr),
        );

        let parent_hits = Arc::new(AtomicUsize::new(0));
        let parent_hits_c = Arc::clone(&parent_hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = parent_sock.recv_from(&mut buf).await {
                parent_hits_c.fetch_add(1, Ordering::SeqCst);
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY && q.qname == "parent.tld" {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[parent_dk_rr.clone(), parent_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else if q.qname == "child.parent.tld" && q.qtype == DNS_TYPE_DS {
                        // Валидный DS NODATA на границе неподписанного делегирования
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[],
                            &[
                                parent_soa_rr.clone(),
                                parent_soa_sig.clone(),
                                deleg_nsec_rr.clone(),
                                deleg_nsec_sig.clone(),
                            ],
                            &[],
                        )
                    } else if q.qname == "secret.child.parent.tld" {
                        // Атака RFC 6840 §4.1: злоумышленник подделывает NXDOMAIN для дочернего имени
                        // с помощью родительской delegation NSEC (`NS && !SOA`)!
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NXDOMAIN,
                            &[],
                            &[
                                parent_soa_rr.clone(),
                                parent_soa_sig.clone(),
                                deleg_nsec_rr.clone(),
                                deleg_nsec_sig.clone(),
                                apex_nsec_rr.clone(),
                                apex_nsec_sig.clone(),
                            ],
                            &[],
                        )
                    } else if q.qname == "absent.parent.tld" {
                        // Валидный подписанный NXDOMAIN
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NXDOMAIN,
                            &[],
                            &[
                                parent_soa_rr.clone(),
                                parent_soa_sig.clone(),
                                apex_nsec_rr.clone(),
                                apex_nsec_sig.clone(),
                            ],
                            &[],
                        )
                    } else {
                        encode_packet_rcode(
                            &buf[..n],
                            true,
                            DNS_RCODE_NOERROR,
                            &[www_a_rr.clone(), www_a_sig.clone()],
                            &[],
                            &[],
                        )
                    };
                    let _ = parent_sock.send_to(&resp, peer).await;
                }
            }
        });

        let root_ta_hex: String = compute_ds_digest("", &root_dk, DS_DIGEST_SHA256)
            .unwrap_or_default()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut port_overrides = BTreeMap::new();
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 21)), parent_addr.port());
        let rcfg = RustRecursorConfig {
            qname_minimisation: false,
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
        let recursor = SafeRustRecursor::new(rcfg).with_port_overrides(port_overrides);

        // 1a. Direct QTYPE=DS NODATA на границе делегирования `child.parent.tld` обязан пройти (NOERROR + AD=1)!
        let q_ds = build_iterative_edns0_query(0x4001, "child.parent.tld", DNS_TYPE_DS, true);
        let (r_ds, st_ds) = recursor
            .resolve_iterative(&q_ds, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("ds nodata failed: {e}"));
        let h_ds = parse_dns_header(&r_ds).unwrap_or_else(|| panic!("hdr ds"));
        assert_eq!(h_ds.flags & 0x000F, DNS_RCODE_NOERROR);
        assert!(st_ds.dnssec_validated);

        // 1b. RFC 6840 §4.1: подделка NXDOMAIN для `secret.child.parent.tld` через parental delegation NSEC -> SERVFAIL + EDE 6!
        let q_forge =
            build_iterative_edns0_query(0x4002, "secret.child.parent.tld", DNS_TYPE_A, true);
        let (r_forge, _) = recursor
            .resolve_iterative(&q_forge, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("forge failed: {e}"));
        let h_forge = parse_dns_header(&r_forge).unwrap_or_else(|| panic!("hdr forge"));
        assert_eq!(
            h_forge.flags & 0x000F,
            DNS_RCODE_SERVFAIL,
            "parental delegation NSEC (NS && !SOA) must NEVER prove child NXDOMAIN!"
        );
        assert_eq!(
            extract_ede_option(&r_forge).map(|e| e.info_code),
            Some(EDE_DNSSEC_BOGUS)
        );

        // 2. DO=0 обязан вычищать RRSIG из wire-ответа, а DO=1 сохранять RRSIG!
        let q_do0 = build_iterative_edns0_query(0x4003, "www.parent.tld", DNS_TYPE_A, false);
        let (r_do0, st_do0) = recursor
            .resolve_iterative(&q_do0, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("do0 failed: {e}"));
        assert!(st_do0.dnssec_validated);
        let p_do0 = parse_full_dns_packet(&r_do0).unwrap_or_else(|| panic!("parse do0"));
        assert!(p_do0.answers.iter().any(|rr| rr.rtype == DNS_TYPE_A));
        assert!(
            p_do0
                .answers
                .iter()
                .all(|rr| rr.rtype != DNS_TYPE_RRSIG && rr.rtype != DNS_TYPE_NSEC),
            "DO=0 response must strip RRSIG/NSEC!"
        );

        let q_do1 = build_iterative_edns0_query(0x4004, "www.parent.tld", DNS_TYPE_A, true);
        let (r_do1, _) = recursor
            .resolve_iterative(&q_do1, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("do1 failed: {e}"));
        let p_do1 = parse_full_dns_packet(&r_do1).unwrap_or_else(|| panic!("parse do1"));
        assert!(
            p_do1.answers.iter().any(|rr| rr.rtype == DNS_TYPE_RRSIG),
            "DO=1 response must preserve RRSIG!"
        );

        // 3. Попадание в негативный кэш возвращает чистый NXDOMAIN БЕЗ ложного EDE 15 (Blocked)!
        let q_abs = build_iterative_edns0_query(0x4005, "absent.parent.tld", DNS_TYPE_A, false);
        let (r_abs, st_abs) = recursor
            .resolve_iterative(&q_abs, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("absent: {e}"));
        assert_eq!(
            parse_dns_header(&r_abs)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NXDOMAIN
        );
        assert!(st_abs.dnssec_validated);

        let hits_before_neg = parent_hits.load(Ordering::SeqCst);
        let q_abs_sub =
            build_iterative_edns0_query(0x4006, "sub.absent.parent.tld", DNS_TYPE_A, false);
        let (r_abs_sub, _) = recursor
            .resolve_iterative(&q_abs_sub, Some(u64::from(now_sec) + 5))
            .await
            .unwrap_or_else(|e| panic!("absent sub: {e}"));
        assert_eq!(parent_hits.load(Ordering::SeqCst), hits_before_neg);
        assert_eq!(
            parse_dns_header(&r_abs_sub)
                .unwrap_or_else(|| panic!("hdr"))
                .flags
                & 0x000F,
            DNS_RCODE_NXDOMAIN
        );
        assert!(
            extract_ede_option(&r_abs_sub).is_none(),
            "negative cache hit must NOT attach false EDE 15 Blocked!"
        );

        // 4. ProtectiveDnsEngine: CNAME (ttl=86400) -> NXDOMAIN и CNAME -> NODATA без SOA не кэшируются на 86400с!
        let cname_up = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind cname up: {e}"));
        let cname_up_addr = cname_up.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let up_hits = Arc::new(AtomicUsize::new(0));
        let up_hits_c = Arc::clone(&up_hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = cname_up.recv_from(&mut buf).await {
                up_hits_c.fetch_add(1, Ordering::SeqCst);
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let cname_rr = ParsedDnsRr {
                        name: q.qname.clone(),
                        rtype: DNS_TYPE_CNAME,
                        rclass: DNS_CLASS_IN,
                        ttl: 86_400,
                        rdata: encode_dns_name("dead.target.example"),
                    };
                    let rcode = if q.qname.starts_with("nx-cname") {
                        DNS_RCODE_NXDOMAIN
                    } else {
                        DNS_RCODE_NOERROR // CNAME -> NODATA (нет A-записи!)
                    };
                    let resp = encode_packet_rcode(&buf[..n], true, rcode, &[cname_rr], &[], &[]);
                    let _ = cname_up.send_to(&resp, peer).await;
                }
            }
        });

        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let engine =
            ProtectiveDnsEngine::new(DnsProxyConfig::default(), cname_up_addr, filter, None);
        let pol = DnsClientPolicy {
            profile_id: "lan".to_owned(),
            apply_ti_blocking: false,
            block_categories: vec![],
            strip_ech: false,
            snoop_domains: vec![],
            blocked_answer_cidrs: vec![],
            custom_allowed_domains: vec![],
            custom_blocked_domains: vec![],
        };
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5));

        let q_cn_nx = build_test_dns_query(0x5001, "nx-cname.example", DNS_TYPE_A);
        let _ = engine
            .handle_query(&q_cn_nx, client_ip, &pol)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = engine
            .handle_query(&q_cn_nx, client_ip, &pol)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            up_hits.load(Ordering::SeqCst),
            2,
            "CNAME -> NXDOMAIN without SOA must NOT be cached using 86400s CNAME TTL!"
        );

        let q_cn_nd = build_test_dns_query(0x5002, "nodata-cname.example", DNS_TYPE_A);
        let _ = engine
            .handle_query(&q_cn_nd, client_ip, &pol)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = engine
            .handle_query(&q_cn_nd, client_ip, &pol)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            up_hits.load(Ordering::SeqCst),
            4,
            "CNAME -> NODATA without SOA must NOT be cached using 86400s CNAME TTL!"
        );
    }

    #[tokio::test]
    async fn p0_dnssec_nodata_sibling_replay_cname_loop_and_snoop_ip_isolation() {
        use std::collections::BTreeMap;

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        use firewall_config::{DnssecTrustAnchorConfig, RustRecursorConfig};

        let rng = SystemRandom::new();
        let mk_ed = || {
            let pkcs8 =
                Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|e| panic!("ed keygen: {e}"));
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|e| panic!("ed load: {e}"))
        };
        let root_kp = mk_ed();
        let tld_kp = mk_ed();
        let sec_kp = mk_ed();

        let mk_dnskey_rdata = |kp: &Ed25519KeyPair| -> Vec<u8> {
            let mut r = Vec::with_capacity(36);
            r.extend_from_slice(&257u16.to_be_bytes());
            r.push(3);
            r.push(DNSSEC_ALG_ED25519);
            r.extend_from_slice(kp.public_key().as_ref());
            r
        };
        let root_dk = mk_dnskey_rdata(&root_kp);
        let tld_dk = mk_dnskey_rdata(&tld_kp);
        let sec_dk = mk_dnskey_rdata(&sec_kp);
        let root_tag = compute_dnskey_key_tag(&root_dk);
        let tld_tag = compute_dnskey_key_tag(&tld_dk);
        let sec_tag = compute_dnskey_key_tag(&sec_dk);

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
                          rrset: &[ParsedDnsRr]|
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
            head.extend_from_slice(&300u32.to_be_bytes());
            head.extend_from_slice(&(now_sec + 3600).to_be_bytes());
            head.extend_from_slice(&(now_sec - 3600).to_be_bytes());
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
            let sig = kp.sign(&msg).as_ref().to_vec();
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

        let encode_pkt = |req: &[u8],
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
        let sec_sock = UdpSocket::bind("127.0.0.3:0")
            .await
            .unwrap_or_else(|e| panic!("bind sec: {e}"));

        let root_addr = root_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let tld_addr = tld_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let sec_addr = sec_sock.local_addr().unwrap_or_else(|e| panic!("{e}"));

        let root_dk_rr = ParsedDnsRr {
            name: String::new(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: root_dk.clone(),
        };
        let root_dk_sig = sign_rrset("", &root_kp, root_tag, std::slice::from_ref(&root_dk_rr));
        let tld_ds_rr = ParsedDnsRr {
            name: "tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("tld", &tld_dk),
        };
        let tld_ds_sig = sign_rrset("", &root_kp, root_tag, std::slice::from_ref(&tld_ds_rr));

        let tld_dk_rr = ParsedDnsRr {
            name: "tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: tld_dk.clone(),
        };
        let tld_dk_sig = sign_rrset("tld", &tld_kp, tld_tag, std::slice::from_ref(&tld_dk_rr));
        let sec_ds_rr = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_DS,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: mk_ds_rdata("sec.tld", &sec_dk),
        };
        let sec_ds_sig = sign_rrset("tld", &tld_kp, tld_tag, std::slice::from_ref(&sec_ds_rr));

        let sec_dk_rr = ParsedDnsRr {
            name: "sec.tld".to_owned(),
            rtype: DNS_TYPE_DNSKEY,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: sec_dk.clone(),
        };
        let sec_dk_sig = sign_rrset(
            "sec.tld",
            &sec_kp,
            sec_tag,
            std::slice::from_ref(&sec_dk_rr),
        );

        let other_a_rr = ParsedDnsRr {
            name: "other.sec.tld".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 66],
        };
        let other_a_sig = sign_rrset(
            "sec.tld",
            &sec_kp,
            sec_tag,
            std::slice::from_ref(&other_a_rr),
        );

        let loop1_rr = ParsedDnsRr {
            name: "loop1.sec.tld".to_owned(),
            rtype: DNS_TYPE_CNAME,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: encode_dns_name("loop2.sec.tld"),
        };
        let loop1_sig = sign_rrset("sec.tld", &sec_kp, sec_tag, std::slice::from_ref(&loop1_rr));
        let loop2_rr = ParsedDnsRr {
            name: "loop2.sec.tld".to_owned(),
            rtype: DNS_TYPE_CNAME,
            rclass: DNS_CLASS_IN,
            ttl: 300,
            rdata: encode_dns_name("loop1.sec.tld"),
        };
        let loop2_sig = sign_rrset("sec.tld", &sec_kp, sec_tag, std::slice::from_ref(&loop2_rr));

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = root_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_pkt(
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
                        encode_pkt(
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

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = tld_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_pkt(
                            &buf[..n],
                            true,
                            &[tld_dk_rr.clone(), tld_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        let ns_sec = ParsedDnsRr {
                            name: "sec.tld".to_owned(),
                            rtype: DNS_TYPE_NS,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: encode_dns_name("ns1.sec.tld"),
                        };
                        let glue_sec = ParsedDnsRr {
                            name: "ns1.sec.tld".to_owned(),
                            rtype: DNS_TYPE_A,
                            rclass: DNS_CLASS_IN,
                            ttl: 300,
                            rdata: vec![127, 0, 0, 3],
                        };
                        encode_pkt(
                            &buf[..n],
                            false,
                            &[],
                            &[ns_sec, sec_ds_rr.clone(), sec_ds_sig.clone()],
                            &[glue_sec],
                        )
                    };
                    let _ = tld_sock.send_to(&resp, peer).await;
                }
            }
        });

        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sec_sock.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp = if q.qtype == DNS_TYPE_DNSKEY {
                        encode_pkt(
                            &buf[..n],
                            true,
                            &[sec_dk_rr.clone(), sec_dk_sig.clone()],
                            &[],
                            &[],
                        )
                    } else if q.qname == "victim.sec.tld" {
                        // MITM sibling replay: validly signed other.sec.tld A with NO NSEC/NSEC3 NODATA proof!
                        encode_pkt(
                            &buf[..n],
                            true,
                            &[other_a_rr.clone(), other_a_sig.clone()],
                            &[],
                            &[],
                        )
                    } else {
                        // Signed CNAME loop: loop1.sec.tld -> loop2.sec.tld -> loop1.sec.tld
                        encode_pkt(
                            &buf[..n],
                            true,
                            &[
                                loop1_rr.clone(),
                                loop1_sig.clone(),
                                loop2_rr.clone(),
                                loop2_sig.clone(),
                            ],
                            &[],
                            &[],
                        )
                    };
                    let _ = sec_sock.send_to(&resp, peer).await;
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
        port_overrides.insert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), sec_addr.port());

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
        let recursor = SafeRustRecursor::new(rcfg).with_port_overrides(port_overrides);

        // 2a. Sibling RR replay without signed NSEC/NSEC3 NODATA -> SERVFAIL + EDE 6 + AD=0!
        let q_victim = build_iterative_edns0_query(0x6101, "victim.sec.tld", DNS_TYPE_A, true);
        let (r_victim, st_victim) = recursor
            .resolve_iterative(&q_victim, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("victim resolve failed: {e}"));
        let h_victim = parse_dns_header(&r_victim).unwrap_or_else(|| panic!("hdr victim"));
        assert_eq!(h_victim.flags & 0x000F, DNS_RCODE_SERVFAIL);
        assert_eq!(h_victim.flags & DNS_FLAG_AD, 0);
        assert!(!st_victim.dnssec_validated);
        assert_eq!(
            extract_ede_option(&r_victim).map(|e| e.info_code),
            Some(EDE_DNSSEC_BOGUS)
        );

        // 2b. Signed CNAME loop -> SERVFAIL + EDE 6 + AD=0!
        let q_loop = build_iterative_edns0_query(0x6102, "loop1.sec.tld", DNS_TYPE_A, true);
        let (r_loop, st_loop) = recursor
            .resolve_iterative(&q_loop, Some(u64::from(now_sec)))
            .await
            .unwrap_or_else(|e| panic!("loop resolve failed: {e}"));
        let h_loop = parse_dns_header(&r_loop).unwrap_or_else(|| panic!("hdr loop"));
        assert_eq!(h_loop.flags & 0x000F, DNS_RCODE_SERVFAIL);
        assert_eq!(h_loop.flags & DNS_FLAG_AD, 0);
        assert!(!st_loop.dnssec_validated);
        assert_eq!(
            extract_ede_option(&r_loop).map(|e| e.info_code),
            Some(EDE_DNSSEC_BOGUS)
        );

        // 2c. extract_ips_with_ttl_for_qname & ProtectiveDnsEngine @dns_snoop_ip isolation
        let q_partner = build_test_dns_query(0x6103, "api.partner.example", DNS_TYPE_A);
        let cname_partner = ParsedDnsRr {
            name: "api.partner.example".to_owned(),
            rtype: DNS_TYPE_CNAME,
            rclass: DNS_CLASS_IN,
            ttl: 120,
            rdata: encode_dns_name("edge.partner.example"),
        };
        let a_edge = ParsedDnsRr {
            name: "edge.partner.example".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 90,
            rdata: vec![203, 0, 113, 10],
        };
        let a_poison = ParsedDnsRr {
            name: "poison.other.example".to_owned(),
            rtype: DNS_TYPE_A,
            rclass: DNS_CLASS_IN,
            ttl: 90,
            rdata: vec![198, 51, 100, 99],
        };
        let mixed_wire = encode_pkt(
            &q_partner,
            true,
            &[cname_partner, a_edge, a_poison],
            &[],
            &[],
        );
        let parsed_answers = extract_response_answers(&mixed_wire);
        let extracted = extract_ips_with_ttl_for_qname("api.partner.example", &parsed_answers);
        assert_eq!(
            extracted,
            vec![(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 90)],
            "unrelated sibling A record must never be extracted for qname"
        );

        let mock_up = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind mock_up: {e}"));
        let mock_up_addr = mock_up.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let mixed_wire_clone = mixed_wire.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = mock_up.recv_from(&mut buf).await {
                if let Some((hdr, _)) = parse_dns_query(&buf[..n]) {
                    let reply = rewrite_dns_txid(&mixed_wire_clone, hdr.id);
                    let _ = mock_up.send_to(&reply, peer).await;
                }
            }
        });
        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let engine =
            ProtectiveDnsEngine::new(DnsProxyConfig::default(), mock_up_addr, filter, None);
        let pol = DnsClientPolicy {
            profile_id: "corp".to_owned(),
            apply_ti_blocking: false,
            block_categories: vec![],
            strip_ech: false,
            snoop_domains: vec!["api.partner.example".to_owned()],
            blocked_answer_cidrs: vec![],
            custom_allowed_domains: vec![],
            custom_blocked_domains: vec![],
        };
        let outcome = engine
            .handle_query(&q_partner, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5)), &pol)
            .await
            .unwrap_or_else(|e| panic!("engine handle_query: {e}"));
        let snoop = outcome
            .snoop_update
            .unwrap_or_else(|| panic!("expected snoop_update for api.partner.example"));
        assert_eq!(
            snoop.ips_with_ttl,
            vec![(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 90)],
            "@dns_snoop_ip must only contain IPs bound to qname/CNAME chain"
        );
    }

    #[tokio::test]
    async fn p1_dns_proxy_catch_all_hot_reload_ti_rpz_ip_and_wildcard_async_snoop() {
        use firewall_config::DnsProfileConfig;

        let mock_up = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind mock_up: {e}"));
        let mock_up_addr = mock_up.local_addr().unwrap_or_else(|e| panic!("{e}"));
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = mock_up.recv_from(&mut buf).await {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let ip = if q.qname.contains("bad-ip") {
                        Ipv4Addr::new(198, 51, 100, 66)
                    } else {
                        Ipv4Addr::new(93, 184, 216, 34)
                    };
                    let resp = build_a_response(&buf[..n], ip, 120);
                    let _ = mock_up.send_to(&resp, peer).await;
                }
            }
        });

        let snooped: Arc<Mutex<Vec<DnsSnoopUpdate>>> = Arc::new(Mutex::new(Vec::new()));
        let snooped_cb = Arc::clone(&snooped);
        let filter = Arc::new(HotDomainFilter::new(SuffixRadixSnapshot::compile(&[], &[])));
        let engine = ProtectiveDnsEngine::new(
            DnsProxyConfig::default(),
            mock_up_addr,
            filter,
            Some(Arc::new(move |upd| {
                let cb = Arc::clone(&snooped_cb);
                Box::pin(async move {
                    if let Ok(mut g) = cb.lock() {
                        g.push(upd);
                    }
                })
            })),
        );

        // 1. Hot-reload catch-all profile (`source_cidrs: []`) + wildcard snoop domain
        engine.swap_config(DnsProxyConfig {
            unbound_upstream: mock_up_addr.to_string(),
            profiles: vec![DnsProfileConfig {
                id: "catch-all-strict".to_owned(),
                source_cidrs: vec![],
                block_categories: vec!["malware".to_owned()],
                blocked_answer_cidrs: vec![],
                strip_ech_svcb: true,
                enable_dns_snoop_ip: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        engine.swap_snoop_domains(vec!["*.partner.example".to_owned()]);
        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let eff = engine.policy_for_client(client_ip, &DnsClientPolicy::default());
        assert_eq!(eff.profile_id, "catch-all-strict");
        assert!(eff.strip_ech);
        assert!(domain_matches_snoop_pattern(
            "api.partner.example.",
            "*.partner.example"
        ));
        assert!(!domain_matches_snoop_pattern(
            "evilpartner.example",
            "*.partner.example"
        ));

        let q_sub = build_test_dns_query(0x3344, "sub.api.partner.example", DNS_TYPE_A);
        let out_sub = engine
            .handle_query(&q_sub, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("handle_query sub: {e}"));
        assert!(out_sub.snoop_update.is_some());
        assert_eq!(snooped.lock().map(|g| g.len()).unwrap_or(0), 1);

        // 2. TI CIDR `rpz-ip` blocking via `swap_ti_cidrs`
        let bad_cidr: ipnet::IpNet = "198.51.100.66/32".parse().unwrap_or_else(|e| panic!("{e}"));
        engine.swap_ti_cidrs(&[bad_cidr]);
        let q_bad = build_test_dns_query(0x5566, "bad-ip.example", DNS_TYPE_A);
        let out_bad = engine
            .handle_query(&q_bad, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("handle_query rpz-ip: {e}"));
        assert_eq!(out_bad.event.action, "blocked_rpz_ip");
        let ede = extract_ede_option(&out_bad.response_wire)
            .unwrap_or_else(|| panic!("expected EDE_BLOCKED"));
        assert_eq!(ede.info_code, EDE_BLOCKED);
    }

    #[tokio::test]
    async fn enforces_bound_domain_and_url_objects_before_ti_with_allow_override() {
        let mock_up = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind mock up: {e}"));
        let mock_up_addr = mock_up
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr: {e}"));
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = mock_up.recv_from(&mut buf).await {
                let resp = build_a_response(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 60);
                let _ = mock_up.send_to(&resp, peer).await;
            }
        });

        let snap = SuffixRadixSnapshot::compile(
            &[DomainEntry {
                domain: "ti-blocked.example".to_owned(),
                feed_id: "ti-1".to_owned(),
                category: "malware".to_owned(),
            }],
            &[],
        );
        let filter = Arc::new(HotDomainFilter::new(snap));
        let engine =
            ProtectiveDnsEngine::new(DnsProxyConfig::default(), mock_up_addr, filter, None);

        engine.swap_config(DnsProxyConfig {
            unbound_upstream: mock_up_addr.to_string(),
            profiles: vec![firewall_config::DnsProfileConfig {
                id: "corp-dns".to_owned(),
                source_cidrs: vec![],
                block_categories: vec!["malware".to_owned()],
                blocked_domain_objects: vec!["social-domains".to_owned()],
                allowed_domain_objects: vec!["allow-exceptions".to_owned()],
                blocked_url_objects: vec!["blocked-urls".to_owned()],
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut dom_objs = std::collections::BTreeMap::new();
        dom_objs.insert(
            "social-domains".to_owned(),
            vec!["*.social.example".to_owned()],
        );
        dom_objs.insert(
            "allow-exceptions".to_owned(),
            vec![
                "safe.social.example".to_owned(),
                "ti-blocked.example".to_owned(),
            ],
        );
        let mut url_objs = std::collections::BTreeMap::new();
        url_objs.insert(
            "blocked-urls".to_owned(),
            vec!["https://downloads.badcdn.example/payload.exe".to_owned()],
        );
        engine.swap_l7_objects(dom_objs, url_objs);

        let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 10, 22));
        let eff = engine.policy_for_client(client_ip, &DnsClientPolicy::default());

        // 1. Blocked by Domain object -> NXDOMAIN + EDE 15
        let q1 = build_test_dns_query(0x7101, "video.social.example", DNS_TYPE_A);
        let r1 = engine
            .handle_query(&q1, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("q1: {e}"));
        assert_eq!(r1.event.action, "blocked_custom_object");
        assert_eq!(
            extract_ede_option(&r1.response_wire).map(|e| e.info_code),
            Some(EDE_BLOCKED)
        );

        // 2. Blocked by URL object host extraction -> NXDOMAIN + EDE 15
        let q2 = build_test_dns_query(0x7102, "downloads.badcdn.example", DNS_TYPE_A);
        let r2 = engine
            .handle_query(&q2, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("q2: {e}"));
        assert_eq!(r2.event.action, "blocked_custom_object");

        // 3. Allowed Domain object overrides both custom blocklist and TI blocklist
        let q3 = build_test_dns_query(0x7103, "safe.social.example", DNS_TYPE_A);
        let r3 = engine
            .handle_query(&q3, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("q3: {e}"));
        assert_eq!(r3.event.action, "allowed");

        let q4 = build_test_dns_query(0x7104, "ti-blocked.example", DNS_TYPE_A);
        let r4 = engine
            .handle_query(&q4, client_ip, &eff)
            .await
            .unwrap_or_else(|e| panic!("q4: {e}"));
        assert_eq!(r4.event.action, "allowed");
    }
}
