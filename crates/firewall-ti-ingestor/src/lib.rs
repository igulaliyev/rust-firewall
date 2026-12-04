//! `firewall-ti-ingestor` — непривилегированный P1 приёмник Threat Intelligence & GeoIP:
//! - per-hop Anti-SSRF HTTPS/1.1 клиент на `tokio-rustls` (строго TLS 1.3, `aws_lc_rs`, `<= 3` редиректа);
//! - парсеры EDL (NetSet/CIDR/CSV/JSON), STIX 2.1, MISP, RPZ/ABP/Hosts/NRD и safe-Rust бинарный `MMDB`;
//! - суффиксный `SuffixRadixSnapshot` + wait-free `HotDomainFilter` (`ArcSwap`);
//! - `Global Safety Guardrails` (`never_block_allowlist`, `max_total_cidr_elements`, `max_delta_percent` + `LKG`).

pub mod anti_ssrf_https;
pub mod domain_fst;
pub mod guardrails;
pub mod mmdb_and_feeds;

pub use anti_ssrf_https::{
    HttpsFetchOutcome, HttpsFetchRequest, MAX_TI_HTTPS_REDIRECTS, ParsedHttpsUrl,
    build_tls13_client_config, fetch_feed_https_anti_ssrf, parse_http1_response, parse_https_url,
    resolve_redirect_url,
};
pub use domain_fst::{
    DomainEntry, DomainMatch, HotDomainFilter, SuffixRadixSnapshot, normalize_domain,
};
pub use guardrails::{
    TiFeedApplyOutcome, TiGuardrailEngine, TiGuardrailsConfig, subtract_cidr_list,
};
pub use mmdb_and_feeds::{
    MmdbMetadata, MmdbReader, MmdbValue, build_minimal_ipv4_mmdb, parse_domain_feed,
    parse_edl_json, parse_edl_netset_cidr, parse_stix_or_misp_json,
};

#[derive(Debug)]
pub enum TiError {
    InvalidUrl(String),
    SsrfBlocked(String),
    Tls(String),
    Io(String),
    Protocol(String),
    Parse(String),
}

impl std::fmt::Display for TiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(m) => write!(f, "некорректный URL фида: {m}"),
            Self::SsrfBlocked(m) => write!(f, "Anti-SSRF блокировка: {m}"),
            Self::Tls(m) => write!(f, "ошибка TLS: {m}"),
            Self::Io(m) => write!(f, "ошибка I/O: {m}"),
            Self::Protocol(m) => write!(f, "ошибка HTTP-протокола: {m}"),
            Self::Parse(m) => write!(f, "ошибка разбора фида/MMDB: {m}"),
        }
    }
}

impl std::error::Error for TiError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    use firewall_diag::SsrfPolicy;
    use ipnet::{IpNet, Ipv4Net};

    use super::*;

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(v) => v,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    #[test]
    fn suffix_radix_snapshot_deduplicates_honors_never_block_and_roundtrips_binary() {
        let entries = vec![
            DomainEntry {
                domain: "evil.example".to_owned(),
                feed_id: "rpz-c2".to_owned(),
                category: "malware".to_owned(),
            },
            DomainEntry {
                domain: "sub.evil.example".to_owned(),
                feed_id: "rpz-c2".to_owned(),
                category: "malware".to_owned(),
            },
            DomainEntry {
                domain: "phish.org".to_owned(),
                feed_id: "nrd".to_owned(),
                category: "phishing".to_owned(),
            },
        ];
        let snap = SuffixRadixSnapshot::compile(
            &entries,
            &["safe.evil.example".to_owned(), "corp.internal".to_owned()],
        );
        // `sub.evil.example` схлопнут под `evil.example` -> ровно 2 уникальных записи
        assert_eq!(snap.domain_count(), 2);

        let m = snap.lookup_domain("deep.c2.evil.example.");
        assert_eq!(
            m.as_ref().map(|x| x.matched_suffix.as_str()),
            Some("evil.example")
        );
        // `never_block_domains` имеет абсолютный приоритет даже под заблокированным суффиксом!
        assert!(snap.lookup_domain("safe.evil.example").is_none());
        assert!(snap.lookup_domain("sub.safe.evil.example").is_none());

        // Бинарная сериализация + горячая подмена через ArcSwap
        let bin = snap.to_bytes();
        let restored = match SuffixRadixSnapshot::from_bytes(&bin) {
            Some(s) => s,
            None => panic!("roundtrip failed"),
        };
        assert_eq!(restored, snap);

        let filter = HotDomainFilter::default();
        assert!(filter.lookup("evil.example").is_none());
        filter.swap_snapshot(restored);
        assert!(filter.lookup("evil.example").is_some());
    }

    #[test]
    fn parses_edl_stix_misp_domain_feeds_and_safe_binary_mmdb() {
        let edl_raw = "# comment\n198.51.100.0/24\n203.0.113.7,malware\n2001:db8:bad::/48 ; note\n";
        let cidrs = parse_edl_netset_cidr(edl_raw, 100);
        assert_eq!(cidrs.len(), 3);

        let stix = br#"{
            "type": "bundle",
            "objects": [
                {"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.99']"},
                {"type":"indicator","pattern":"[domain-name:value = 'botnet.bad.test']"}
            ],
            "Event": {
                "Attribute": [
                    {"type":"ip-dst","value":"198.51.100.44|443"},
                    {"type":"domain","value":"misp-c2.bad.test"}
                ]
            }
        }"#;
        let (stix_ips, stix_doms) = match parse_stix_or_misp_json(stix, "stix", "c2", 100) {
            Ok(v) => v,
            Err(e) => panic!("stix parse: {e}"),
        };
        assert_eq!(stix_ips.len(), 2);
        assert_eq!(stix_doms.len(), 2);

        let dom_feed = "\
# hosts + abp + rpz + nrd
0.0.0.0 tracker.bad
||adware.test^$third-party
*.c2.evil.net CNAME .
fresh-nrd-2026.xyz
";
        let doms = parse_domain_feed(dom_feed, "mix", "ti", 100);
        assert_eq!(doms.len(), 4);

        // Бинарный MMDB: сборка, парсинг, lookup и выгрузка префиксов по ISO
        let n1: Ipv4Net = "198.51.100.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let n2: Ipv4Net = "203.0.113.0/24".parse().unwrap_or_else(|e| panic!("{e}"));
        let mmdb_bytes = build_minimal_ipv4_mmdb(&[(n1, "DE"), (n2, "US")]);
        let reader = match MmdbReader::parse(&mmdb_bytes) {
            Ok(r) => r,
            Err(e) => panic!("mmdb parse: {e}"),
        };
        assert_eq!(
            reader
                .lookup_country_iso(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
                .ok()
                .flatten()
                .as_deref(),
            Some("DE")
        );
        assert_eq!(
            reader
                .lookup_country_iso(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
                .ok()
                .flatten()
                .as_deref(),
            Some("US")
        );
        assert!(
            reader
                .lookup_country_iso(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .ok()
                .flatten()
                .is_none()
        );
        let mut want = BTreeSet::new();
        want.insert("DE".to_owned());
        let extracted = match reader.extract_country_cidrs(&want, 100) {
            Ok(v) => v,
            Err(e) => panic!("extract: {e}"),
        };
        assert_eq!(extracted, vec![IpNet::V4(n1)]);
    }

    #[test]
    fn guardrails_subtract_never_block_and_reject_poisoned_delta_keeping_lkg() {
        let cfg = TiGuardrailsConfig {
            max_total_cidr_elements: 100,
            max_delta_percent: 30,
            cold_start_bypass_delta: true,
            never_block_allowlist: vec![net("10.99.0.0/24"), net("1.1.1.1/32")],
            never_block_domains: vec![],
        };
        let mut eng = TiGuardrailEngine::new(cfg);

        // 1. Холодный старт: 10.99.0.0/24 обязан вычитаться из 10.99.0.0/23!
        let initial = vec![
            net("10.99.0.0/23"),
            net("198.51.100.1/32"),
            net("198.51.100.2/32"),
            net("198.51.100.3/32"),
            net("198.51.100.4/32"),
        ];
        let r1 = eng.evaluate_and_commit_feed("spamhaus", &initial);
        assert!(matches!(
            r1,
            TiFeedApplyOutcome::Applied {
                cold_start: true,
                cidr_count: 5,
                ..
            }
        ));
        let active = eng.merged_active_cidrs();
        assert!(active.contains(&net("10.99.1.0/24")));
        assert!(!active.contains(&net("10.99.0.0/24")));
        assert!(
            !active
                .iter()
                .any(|c| c.contains(&IpAddr::V4(Ipv4Addr::new(10, 99, 0, 10))))
        );

        // 2. Отравленный фид (+100% скачок > 30%) -> отклонён, LKG сохранён!
        let poisoned: Vec<IpNet> = (1..=12)
            .map(|i| net(&format!("203.0.113.{i}/32")))
            .collect();
        let r2 = eng.evaluate_and_commit_feed("spamhaus", &poisoned);
        assert!(matches!(
            r2,
            TiFeedApplyOutcome::RejectedPoisonedDelta {
                kept_lkg_count: 5,
                ..
            }
        ));
        assert_eq!(eng.merged_active_cidrs().len(), 5);
    }

    #[tokio::test]
    async fn anti_ssrf_blocks_http_scheme_and_metadata_redirect() {
        assert!(parse_https_url("http://feed.example/edl.txt").is_err());
        assert!(parse_https_url("https://user:pass@feed.example/edl.txt").is_err());

        let cur = match parse_https_url("https://cdn.example.com/list.txt") {
            Ok(v) => v,
            Err(e) => panic!("{e}"),
        };
        assert!(resolve_redirect_url(&cur, "http://169.254.169.254/latest").is_err());
        let meta_redirect = match resolve_redirect_url(&cur, "https://169.254.169.254/latest") {
            Ok(v) => v,
            Err(e) => panic!("{e}"),
        };
        let policy = SsrfPolicy::default();
        let tls_cfg = match build_tls13_client_config(rustls::RootCertStore::empty()) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        let req = HttpsFetchRequest {
            url: meta_redirect,
            etag: None,
            if_modified_since: None,
            max_redirects: 3,
            max_body_bytes: 1024 * 1024,
            timeout: std::time::Duration::from_secs(2),
        };
        let res = fetch_feed_https_anti_ssrf(&req, &policy, tls_cfg).await;
        assert!(matches!(res, Err(TiError::SsrfBlocked(_))));
    }
}
