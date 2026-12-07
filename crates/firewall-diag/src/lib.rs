//! Подсистема безопасной диагностики (`DIAG-01` Headers-Only PCAPNG, `DIAG-03` Secret Redaction,
//! Anti-SSRF, непривилегированные пробы `ping`/`tcping`, санитизированный `support-bundle` и `self-check`).

pub mod anti_ssrf;
pub mod filter_ast;
pub mod pcapng_ring;
pub mod probe;
pub mod redactor;
pub mod self_check;
pub mod support_bundle;

pub use anti_ssrf::{
    SsrfPolicy, resolve_and_pin_target, resolve_and_pin_target_async, validate_probe_ip,
};
pub use filter_ast::{DiagnosticEventMeta, FilterAst, MAX_FILTER_AST_DEPTH, MAX_FILTER_AST_NODES};
pub use pcapng_ring::{
    CaptureBannerStatus, CapturedHeaderPacket, FULL_PAYLOAD_FRAME_CAP, FullPayloadCaptureGrant,
    HeadersOnlyPcapRing, MAX_FULL_PAYLOAD_PCAP_BYTES, MAX_FULL_PAYLOAD_TTL_SECS, MAX_PCAP_PACKETS,
    MAX_PCAP_RING_BYTES, MAX_PCAP_TTL_SECS, PcapCaptureMode,
};
pub use probe::{
    ProbeResult, TracerouteHopDto, TracerouteReportDto, icmp_ping_unprivileged,
    icmp_ping_unprivileged_async, tcping_pinned, traceroute_mtr_pinned, traceroute_mtr_pinned_ip,
};
pub use redactor::{
    redact_diagnostic_value, redact_text_secrets, sanitize_ansi_and_control, sanitize_report_text,
};
pub use self_check::{
    PwruDropEvent, SelfCheckItem, SelfCheckReport, check_bridge_netfilter_disabled,
    decode_pwru_ringbuf_record, run_sysctl_self_check,
};
pub use support_bundle::{
    SanitizedSupportBundle, SupportBundleFile, SupportBundleManifest, SupportBundleManifestEntry,
    build_sanitized_support_bundle,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use firewall_crypto::CryptoPan;
    use ipnet::IpNet;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn headers_only_pcapng_strips_l7_anonymizes_ips_and_respects_ttl() {
        let cpan = match CryptoPan::from_seed(Zeroizing::new([0x5Au8; 32])) {
            Ok(c) => c,
            Err(e) => panic!("CryptoPan init failed: {e}"),
        };
        let mut ring = HeadersOnlyPcapRing::new_anonymized(4096, 60, cpan);
        // Ethernet (14) + IPv4 (20) + UDP (8) + secret L7 payload ("TOPSECRET_HTTP_COOKIE")
        let l7 = b"TOPSECRET_HTTP_COOKIE";
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = u16::try_from(20 + 8 + l7.len()).unwrap_or(28);
        let mut ip = [
            0x45, 0x00, 0x00, 0x00, 0, 1, 0, 0, 64, 17, 0x12, 0x34, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&12345u16.to_be_bytes());
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(&u16::try_from(8 + l7.len()).unwrap_or(8).to_be_bytes());
        frame.extend_from_slice(&0xABCDu16.to_be_bytes());
        frame.extend_from_slice(l7);

        let kept = match ring.push_frame(&frame, 1000) {
            Ok(n) => n,
            Err(e) => panic!("push_frame failed: {e}"),
        };
        assert_eq!(kept, 42); // Строго 14 + 20 + 8!

        let stored = match ring.packets().front() {
            Some(p) => p,
            None => panic!("expected packet in ring"),
        };
        // Исходные IP 10.0.0.2 / 1.1.1.1 заменены Crypto-PAn, а checksums обнулены!
        assert_ne!(&stored.headers_only[26..30], &[10, 0, 0, 2]);
        assert_ne!(&stored.headers_only[30..34], &[1, 1, 1, 1]);
        assert_eq!(&stored.headers_only[24..26], &[0, 0]);
        assert_eq!(&stored.headers_only[40..42], &[0, 0]);
        assert!(ring.current_bytes() >= std::mem::size_of::<CapturedHeaderPacket>() + 42);

        let pcapng = ring.export_pcapng_bytes(1010);
        assert!(pcapng.starts_with(&0x0A0D_0D0Au32.to_le_bytes()));
        assert!(!pcapng.windows(l7.len()).any(|w| w == l7));

        // Истечение TTL очищает кольцо
        let expired_export = ring.export_pcapng_bytes(1065);
        assert_eq!(ring.packet_count(), 0);
        assert_eq!(ring.current_bytes(), 0);
        assert!(expired_export.len() < pcapng.len());
    }

    #[test]
    fn diagnostic_redactor_scrubs_multiline_pem_jwt_cookie_and_lowercase_age_keys() {
        let pem_and_tokens = "\
line-ok
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0
SECRET_KEY_BODY_LINE_2
-----END OPENSSH PRIVATE KEY-----
age-secret-key-pq-1lowercaseleak
Authorization: Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhZG1pbiJ9.signature123456
Cookie: __Host-session=supersecretcookie
after-ok
";
        let redacted = redact_text_secrets(pem_and_tokens);
        assert!(!redacted.contains("SECRET_KEY_BODY_LINE_2"));
        assert!(!redacted.contains("b3BlbnNza"));
        assert!(!redacted.contains("age-secret-key-pq-1lowercaseleak"));
        assert!(!redacted.contains("eyJhbGciOiJFZERTQSJ9"));
        assert!(!redacted.contains("supersecretcookie"));
        assert!(redacted.contains("line-ok"));
        assert!(redacted.contains("after-ok"));

        // PEM-маркер не в начале строки (например YAML/лог-префикс) также обязан редактироваться!
        let prefixed_pem = "private_key: -----BEGIN PRIVATE KEY-----\nTOP_SECRET_PEM_BODY\n-----END PRIVATE KEY-----\nsafe-line\n";
        let redacted_prefixed = redact_text_secrets(prefixed_pem);
        assert!(!redacted_prefixed.contains("TOP_SECRET_PEM_BODY"));
        assert!(!redacted_prefixed.contains("BEGIN PRIVATE KEY"));
        assert!(redacted_prefixed.contains("safe-line"));

        let ansi_xss = "\x1b[31m<script>alert(1)</script>\x1b[0m";
        let safe = sanitize_report_text(ansi_xss);
        assert!(!safe.contains('\x1b'));
        assert!(!safe.contains("<script>"));
        assert!(safe.contains("&lt;script&gt;"));

        let raw = serde_json::json!({
            "node_id": "fw-1",
            "admin_password_hash": "super-secret",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "api_key": "k-999",
            "nested": {
                "bootstrap_token": "tok-123",
                "backup_line": "AGE-SECRET-KEY-PQ-1TESTSECRET"
            }
        });
        let clean = redact_diagnostic_value(&raw);
        let serialized = clean.to_string();
        assert!(!serialized.contains("super-secret"));
        assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));
        assert!(!serialized.contains("k-999"));
        assert!(!serialized.contains("tok-123"));
        assert!(!serialized.contains("AGE-SECRET-KEY-PQ-1TESTSECRET"));
        assert!(serialized.contains("fw-1"));
    }

    #[test]
    fn anti_ssrf_blocks_loopback_metadata_cgnat_nat64_6to4_teredo_v4mapped_and_mgmt() {
        let mgmt_net: IpNet = match "10.99.0.0/24".parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet: {e}"),
        };
        let policy = SsrfPolicy {
            gateway_ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))],
            vrf_mgmt_cidrs: vec![mgmt_net],
            allow_rfc1918: false,
        };

        let forbidden: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            match "::ffff:127.0.0.1".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "::127.0.0.1".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "64:ff9b::169.254.169.254".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "2002:7f00:0001::1".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "2001:0:4136:e378:8000:63bf:3fff:fdd2".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "fe80::1".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
            match "fd00::1".parse() {
                Ok(a) => a,
                Err(e) => panic!("{e}"),
            },
        ];

        for ip in forbidden {
            assert!(
                validate_probe_ip(ip, &policy).is_err(),
                "SSRF policy must block {ip}"
            );
        }

        // Внешний публичный IP допускается
        assert!(validate_probe_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &policy).is_ok());
        assert!(
            resolve_and_pin_target("localhost", 443, &policy).is_err(),
            "localhost must be blocked"
        );
        assert!(resolve_and_pin_target("localhost.", 443, &policy).is_err());
        assert!(resolve_and_pin_target("db.corp.internal.", 443, &policy).is_err());
        assert!(resolve_and_pin_target("printer.local.", 443, &policy).is_err());
    }

    #[test]
    fn support_bundle_anonymizes_and_produces_sha256_manifest() {
        let cpan = match CryptoPan::from_seed(Zeroizing::new([0x33u8; 32])) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        let doc = serde_json::json!({
            "client_ip": "192.0.2.44",
            "totp_secret": "SHOULD_VANISH",
            "expr": "a < b && c > d"
        });
        let bundle = build_sanitized_support_bundle(
            "2026-12-04T00:00:00Z",
            &[("status.json", &doc)],
            &[(
                "journal.log",
                "src=192.0.2.44\nAuthorization: Bearer topsecret\n",
            )],
            Some(&cpan),
        );
        assert_eq!(bundle.manifest.files.len(), 2);
        assert!(bundle.manifest.privacy_anonymized);
        // JSON-файл сохраняет `<` и `>` без HTML-экранирования и валидно парсится
        let parsed_json: serde_json::Value = match serde_json::from_str(&bundle.files[0].content) {
            Ok(v) => v,
            Err(e) => panic!("support bundle JSON corrupted: {e}"),
        };
        assert_eq!(parsed_json["expr"], "a < b && c > d");
        for f in &bundle.files {
            assert_eq!(f.sha256_hex.len(), 64);
            assert!(!f.content.contains("192.0.2.44"));
            assert!(!f.content.contains("SHOULD_VANISH"));
            assert!(!f.content.contains("topsecret"));
        }
    }

    #[test]
    fn diag04_full_payload_requires_fido2_and_reason_auto_expires_and_filter_ast_evaluates() {
        let mut ring = HeadersOnlyPcapRing::new(4096, 60);
        // Без Step-Up FIDO2 или без incident_reason активация FullPayload отклоняется!
        assert!(
            ring.enable_full_payload_capture(
                FullPayloadCaptureGrant {
                    incident_reason: "INC-42".to_owned(),
                    fido2_step_up_verified: false,
                    authorized_by: "admin".to_owned(),
                    ttl_secs: 60,
                    max_bytes: 1024 * 1024,
                },
                1000,
            )
            .is_err()
        );
        assert!(
            ring.enable_full_payload_capture(
                FullPayloadCaptureGrant {
                    incident_reason: "   ".to_owned(),
                    fido2_step_up_verified: true,
                    authorized_by: "admin".to_owned(),
                    ttl_secs: 60,
                    max_bytes: 1024 * 1024,
                },
                1000,
            )
            .is_err()
        );

        let banner = match ring.enable_full_payload_capture(
            FullPayloadCaptureGrant {
                incident_reason: "INC-2026-042 TLS anomaly".to_owned(),
                fido2_step_up_verified: true,
                authorized_by: "secops".to_owned(),
                ttl_secs: 60,
                max_bytes: 2 * 1024 * 1024,
            },
            1000,
        ) {
            Ok(b) => b,
            Err(e) => panic!("full payload grant failed: {e}"),
        };
        assert!(banner.full_payload_active);
        assert_eq!(banner.mode, PcapCaptureMode::FullPayload);

        // Кадр с L7-полезной нагрузкой сохраняется целиком в FullPayload
        let l7 = b"FULL_PAYLOAD_MARKER";
        let mut frame = vec![0xaa; 12];
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total = u16::try_from(20 + 8 + l7.len()).unwrap_or(28);
        let mut ip = [
            0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&[0x12, 0x34, 0x00, 0x35, 0x00, 0x1B, 0x00, 0x00]);
        frame.extend_from_slice(l7);
        let kept = match ring.push_frame(&frame, 1010) {
            Ok(n) => n,
            Err(e) => panic!("push full payload: {e}"),
        };
        assert_eq!(kept, frame.len());

        // По истечении TTL FullPayload автоматически отключается и очищает буфер!
        let after = ring.banner_status(1065);
        assert!(!after.full_payload_active);
        assert_eq!(after.mode, PcapCaptureMode::HeadersOnly);
        assert_eq!(after.packet_count, 0);

        // FilterAst: без regex и без BPF
        let ast = FilterAst::And {
            items: vec![
                FilterAst::SrcCidr {
                    cidr: "10.0.0.0/8".parse().unwrap_or_else(|e| panic!("{e}")),
                },
                FilterAst::DstPort { min: 443, max: 443 },
                FilterAst::SniSuffix {
                    suffix: "example.com".to_owned(),
                },
            ],
        };
        assert!(ast.validate().is_ok());
        assert!(ast.matches(&DiagnosticEventMeta {
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            dst_port: Some(443),
            sni: Some("api.example.com".to_owned()),
            ..Default::default()
        }));
        assert!(!ast.matches(&DiagnosticEventMeta {
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            dst_port: Some(443),
            sni: Some("api.example.com".to_owned()),
            ..Default::default()
        }));
    }

    #[test]
    fn p1_redactor_strips_ansi_before_secrets_and_anti_ssrf_blocks_zone_id_and_isatap() {
        // 1. ANSI escape внутри ключа `password\x1b[0m=secret` не должен приводить к утечке секрета!
        let ansi_leak = "line ok\npassword\x1b[0m=SuperSecret123\npsk=TopSecretPsk\nseed: my-seed-val\n    password \"bird-ao-secret\" { id 1; };\n";
        let sanitized = sanitize_report_text(ansi_leak);
        assert!(
            !sanitized.contains("SuperSecret123"),
            "leaked password: {sanitized}"
        );
        assert!(
            !sanitized.contains("TopSecretPsk"),
            "leaked psk: {sanitized}"
        );
        assert!(
            !sanitized.contains("my-seed-val"),
            "leaked seed: {sanitized}"
        );
        assert!(
            !sanitized.contains("bird-ao-secret"),
            "leaked BIRD password: {sanitized}"
        );
        assert!(sanitized.contains("line ok"));

        let json_doc = serde_json::json!({
            "password\u{001b}[31m": "HiddenPass",
            "psk": "HiddenPsk",
            "seed": "HiddenSeed",
            "log": "password\u{001b}[0m=InlineSecret"
        });
        let bundle = build_sanitized_support_bundle(
            "2026-12-05T00:00:00Z",
            &[("cfg.json", &json_doc)],
            &[("bird.log", ansi_leak)],
            None,
        );
        let cfg_text = &bundle.files[0].content;
        assert!(!cfg_text.contains("HiddenPass"), "{cfg_text}");
        assert!(!cfg_text.contains("HiddenPsk"), "{cfg_text}");
        assert!(!cfg_text.contains("HiddenSeed"), "{cfg_text}");
        assert!(!cfg_text.contains("InlineSecret"), "{cfg_text}");

        // 2. Anti-SSRF блокирует IPv6 %zone_id и ISATAP (RFC 5214)
        let strict = SsrfPolicy::default();
        assert!(resolve_and_pin_target("fe80::1%lo", 80, &strict).is_err());
        assert!(resolve_and_pin_target("2001:4860:4860::8888%eth0", 443, &strict).is_err());
        assert!(resolve_and_pin_target("2001:db8::5efe:127.0.0.1", 443, &strict).is_err());
        assert!(
            resolve_and_pin_target("2001:db8::0200:5efe:169.254.169.254", 80, &strict).is_err()
        );
        assert!(resolve_and_pin_target("2001:4860:4860::8888", 443, &strict).is_ok());
    }

    #[tokio::test]
    async fn p2_icmp_ping_unprivileged_async_enforces_ssrf_policy() {
        let strict = SsrfPolicy::default();
        let loopback_err = icmp_ping_unprivileged_async(
            "127.0.0.1",
            std::time::Duration::from_millis(200),
            &strict,
        )
        .await;
        assert!(
            loopback_err.is_err(),
            "loopback must be blocked by SSRF policy"
        );
        let meta_err = icmp_ping_unprivileged_async(
            "169.254.169.254",
            std::time::Duration::from_millis(200),
            &strict,
        )
        .await;
        assert!(
            meta_err.is_err(),
            "cloud metadata IP must be blocked by SSRF policy"
        );
    }
}
