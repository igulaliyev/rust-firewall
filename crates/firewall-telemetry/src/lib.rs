//! Телеметрия, lock-free очереди `Zero-SQLite`, CRC32C, forward-secure аудит, `Crypto-PAn` и Prometheus.

pub mod crc32c;
pub mod ebpf_rtt;
pub mod heavy_keeper;
pub mod iface_rates;
pub mod metrics;
pub mod ocsf_push_exporter;
pub mod rings;
pub mod sd_notify;
pub mod split_path_tap;
pub mod spsc_queue;
pub mod system_health;

pub use crc32c::crc32c;
pub use ebpf_rtt::{
    EbpfRttEvent, EbpfRttSample, EbpfRttTracker, MAX_PENDING_RTT_SYN_ENTRIES,
    decode_ebpf_rtt_record,
};
pub use heavy_keeper::{HeavyKeeperTopK, MAX_HEAVY_KEEPER_RAM_BYTES, TopKItem};
pub use iface_rates::{
    InterfaceCounterSnapshot, InterfaceRatePointDto, InterfaceRateTracker, InterfaceTelemetryDto,
    MAX_IFACE_RATE_SAMPLES, MAX_TRACKED_INTERFACES, MIN_RATE_DELTA_MS,
    collect_sysfs_interface_counters,
};
pub use metrics::{InterfacePrometheusMetric, TelemetryMetricsSnapshot};
pub use ocsf_push_exporter::{
    DEFAULT_DIODE_FORCE_ROTATE_SECS, DEFAULT_DIODE_IO_TIMEOUT_SECS,
    MAX_DIODE_RESPONSE_HEADER_BYTES, MockCompanionBehavior, OcsfClassUid, OcsfDiodeConfig,
    OcsfEventEnvelope, OcsfPushExporter, TelemetryDiodeError, build_diode_mtls_client_config,
    compress_ocsf_batch_zstd, validate_diode_204_response,
};
pub use rings::{
    AuditRing, AuditRingRecord, PrivacyMode, SecurityEvent, SecurityEventRing,
    load_verified_audit_jsonl, parse_telemetry_datagram,
};
pub use sd_notify::{sd_notify, sd_notify_to};
pub use split_path_tap::{
    MAX_CORRELATOR_FLOWS, MAX_SPLIT_PATH_TAP_BYTES, MAX_SPLIT_PATH_TAP_PACKETS,
    SplitPathCorrelator, SplitPathFlowRecord, SpltSample,
};
pub use spsc_queue::BoundedTelemetryQueue;
pub use system_health::{
    CoreSoftirqStat, SystemHealthSnapshot, collect_system_health, compute_softirq_percent_delta,
    parse_proc_meminfo, parse_proc_stat_per_core, parse_psi_some_avg10_x100,
    read_proc_conntrack_counts, read_proc_uptime_secs,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firewall_crypto::{AuditVerifySummary, verify_audit_chain};
    use packet_core::{DEFAULT_COMMUNITY_ID_SEED, community_id_v1};
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn crc32c_matches_castagnoli_vector_and_lockfree_queue_tracks_deltas() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        let q = BoundedTelemetryQueue::new(3);
        assert!(q.try_push(1));
        assert!(q.try_push(2));
        assert!(q.try_push(3));
        // Четвёртое и пятое события отбрасываются lock-free без блокировки (`OBS-01`)
        assert!(!q.try_push(4));
        assert!(!q.try_push(5));
        assert_eq!(q.dropped_events_total(), 2);
        assert_eq!(q.take_dropped_delta(), 2);
        assert_eq!(q.take_dropped_delta(), 0);
        assert!(!q.try_push(6));
        assert_eq!(q.dropped_events_total(), 3);
        assert_eq!(q.take_dropped_delta(), 1);
        assert_eq!(q.drain_batch(10), vec![1, 2, 3]);
    }

    #[test]
    fn audit_ring_tracks_anchor_on_overflow_and_cryptopan_recomputes_community_id()
    -> Result<(), firewall_crypto::CryptoError> {
        let dir = tempfile::tempdir()
            .map_err(|e| firewall_crypto::CryptoError::HsmError(e.to_string()))?;
        let log_path = dir.path().join("audit.jsonl");
        let root_key = Zeroizing::new([0x42u8; 32]);
        let mut ring = AuditRing::new(8, 7, root_key.clone(), Some(log_path.clone()));

        // Заполняем 12 записей (> max_entries=8), чтобы проверить обновление AuditChainAnchor!
        for i in 0u64..12 {
            ring.append_event(
                1000 + i * 100,
                u64::from(i == 2 || i == 9),
                "policy_event",
                "admin",
                &serde_json::json!({"i": i}),
            )?;
        }
        assert!(ring.verify_crc32c_all());
        assert_eq!(ring.entries().len(), 8);
        assert_eq!(ring.chain_anchor().start_seq, 4);

        // Верификация хвоста кольца через сохранённый якорь проходит строго без ошибок!
        let ring_summary: AuditVerifySummary = ring.verify_ring_chain(&root_key)?;
        assert_eq!(ring_summary.verified_entries, 8);
        assert_eq!(ring_summary.last_seq, Some(11));
        assert_eq!(ring_summary.total_dropped_reported, 1);

        // А полный JSONL-файл на диске верифицируется от seq=0 целиком
        let loaded = match load_verified_audit_jsonl(&log_path) {
            Ok(v) => v,
            Err(e) => panic!("audit jsonl verify failed: {e}"),
        };
        assert_eq!(loaded.len(), 12);
        let disk_entries: Vec<_> = loaded.into_iter().map(|r| r.entry).collect();
        let disk_summary = verify_audit_chain(&root_key, 7, &disk_entries)?;
        assert_eq!(disk_summary.verified_entries, 12);
        assert_eq!(disk_summary.total_dropped_reported, 2);

        // PrivacyMode::Anonymized анонимизирует IP И пересчитывает community_id (`OBS-05`)
        let raw_src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
        let raw_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let raw_cid = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            raw_src,
            raw_dst,
            6,
            Some(50000),
            Some(443),
        );
        let mut sec_ring = SecurityEventRing::new(32, PrivacyMode::Anonymized)?;
        sec_ring.record(SecurityEvent {
            timestamp_utc_ms: 1000,
            src_ip: raw_src,
            dst_ip: raw_dst,
            proto: 6,
            src_port: Some(50000),
            dst_port: Some(443),
            community_id: raw_cid.clone(),
            verdict: "drop".to_owned(),
            rule_id: None,
            reason: None,
            sni: None,
            alpn: None,
            ja4: None,
            ja4s: None,
            ja4x: None,
        })?;
        let snap = sec_ring.snapshot();
        assert_ne!(snap[0].src_ip, raw_src);
        assert_ne!(snap[0].dst_ip, raw_dst);
        assert_ne!(snap[0].community_id, raw_cid);
        let expected_anon_cid = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            snap[0].src_ip,
            snap[0].dst_ip,
            6,
            Some(50000),
            Some(443),
        );
        assert_eq!(snap[0].community_id, expected_anon_cid);
        Ok(())
    }

    #[test]
    fn split_path_heavy_keeper_system_health_and_strict_204_diode_validator_work() {
        // 1. Split-Path корреляция (<= 12 пакетов, <= 12288 Б) + Community ID v1 join
        let mut corr = SplitPathCorrelator::new(128);
        let src = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5));
        let dst = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let mut cid = String::new();
        for i in 0..20 {
            cid = corr.record_tap_packet(
                src,
                dst,
                6,
                Some(50000),
                Some(443),
                i % 2 == 1,
                500,
                1000 + (i as u64) * 10,
            );
        }
        assert!(corr.merge_l7_metadata(
            &cid,
            Some("api.example.com".to_owned()),
            Some("h2".to_owned()),
            Some("t13d0203h2_aabbccddeeff_112233445566".to_owned()),
            None,
            None,
        ));
        assert!(corr.merge_ctnetlink_accounting(&cid, 120_000, 980_000, 150, 700));
        let rec = corr.get(&cid).unwrap_or_else(|| panic!("missing flow"));
        assert_eq!(rec.splt.len(), MAX_SPLIT_PATH_TAP_PACKETS);
        assert!(rec.tap_bytes_accumulated <= MAX_SPLIT_PATH_TAP_BYTES);
        assert_eq!(rec.ct_bytes_reply, 980_000);

        // 2. HeavyKeeper Top-K в RAM (<= 48 МиБ)
        let mut hk = HeavyKeeperTopK::new(3, 512, 5);
        assert!(hk.estimated_ram_bytes() < MAX_HEAVY_KEEPER_RAM_BYTES);
        for _ in 0..50 {
            hk.observe("10.10.0.10", 100);
        }
        for _ in 0..10 {
            hk.observe("10.10.0.20", 100);
        }
        let top = hk.top_items();
        assert_eq!(top.first().map(|t| t.key.as_str()), Some("10.10.0.10"));

        // 3. SystemHealthSnapshot парсеры
        let stat_sample = "cpu  100 0 100 800 0 0 50 0\ncpu0 100 0 100 750 0 0 50 0\ncpu1 200 0 100 600 0 0 100 0\n";
        let cores = parse_proc_stat_per_core(stat_sample);
        assert_eq!(cores.len(), 2);
        assert_eq!(cores[0].softirq_pct_x10, 50); // 5.0%
        assert_eq!(cores[1].softirq_pct_x10, 100); // 10.0%
        assert_eq!(
            parse_proc_meminfo("MemTotal:       8000000 kB\nMemAvailable:   6000000 kB\n"),
            (8_000_000, 6_000_000)
        );
        assert_eq!(
            parse_psi_some_avg10_x100("some avg10=1.25 avg60=0.50 avg300=0.10 total=100\n"),
            125
        );

        // 4. Валидатор 204-диода (`OBS-02..03`)
        assert!(validate_diode_204_response(b"HTTP/1.1 204 No Content\r\n\r\n").is_ok());
        assert!(
            validate_diode_204_response(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .is_ok()
        );
        assert!(matches!(
            validate_diode_204_response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Err(TelemetryDiodeError::Non204Status(_))
        ));
        assert!(matches!(
            validate_diode_204_response(b"HTTP/1.1 204 No Content\r\n\r\nextra-body"),
            Err(TelemetryDiodeError::ForbiddenHeaderOrBody(_))
        ));
        assert!(matches!(
            validate_diode_204_response(
                b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            Err(TelemetryDiodeError::ForbiddenHeaderOrBody(_))
        ));
        let huge = format!(
            "HTTP/1.1 204 No Content\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(1100)
        );
        assert!(matches!(
            validate_diode_204_response(huge.as_bytes()),
            Err(TelemetryDiodeError::HeadersTooLarge(_))
        ));

        // 5. OCSF zstd roundtrip
        let batch = vec![OcsfEventEnvelope {
            class_uid: OcsfClassUid::NetworkActivity as u16,
            time_ms: 1_700_000_000_000,
            node_id: "fw-1".to_owned(),
            payload: serde_json::json!({"community_id": cid}),
        }];
        let zstd_bytes = compress_ocsf_batch_zstd(&batch).unwrap_or_else(|e| panic!("{e}"));
        let decoded = zstd::decode_all(zstd_bytes.as_slice()).unwrap_or_else(|e| panic!("{e}"));
        assert!(String::from_utf8_lossy(&decoded).contains("fw-1"));
    }

    #[tokio::test]
    async fn ocsf_push_exporter_mtls_tls13_strict_204_and_disconnect_on_violation() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use firewall_crypto::ManagementClientCa;
        use rustls::ServerConfig;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        // Генерируем самоподписанный X.509 CA + серверный сертификат `localhost` через наш firewall-crypto
        let ca = ManagementClientCa::generate("Companion-Test-CA", 1_700_000_000, 86_400 * 3650)
            .unwrap_or_else(|e| panic!("ca gen: {e}"));
        let srv_cert = ca
            .issue_server_cert("localhost", 1_700_000_000, 86_400 * 3650)
            .unwrap_or_else(|e| panic!("srv cert: {e}"));
        let cli_cert = ca
            .issue_client_cert("fw-node-a", 1_700_000_000, 86_400 * 3650)
            .unwrap_or_else(|e| panic!("cli cert: {e}"));

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .unwrap_or_else(|e| panic!("root add: {e}"));
        let client_tls = build_diode_mtls_client_config(
            roots,
            Some((
                vec![CertificateDer::from(cli_cert.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    cli_cert.private_key_pkcs8_der.to_vec(),
                )),
            )),
        )
        .unwrap_or_else(|e| panic!("client tls: {e}"));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let srv_tls = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap_or_else(|e| panic!("srv tls13: {e}"))
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        srv_cert.private_key_pkcs8_der.to_vec(),
                    )),
                )
                .unwrap_or_else(|e| panic!("srv single cert: {e}")),
        );

        let run_mock = |behavior: MockCompanionBehavior| {
            let acc = TlsAcceptor::from(Arc::clone(&srv_tls));
            async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap_or_else(|e| panic!("{e}"));
                let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
                let handled = Arc::new(AtomicUsize::new(0));
                let hc = Arc::clone(&handled);
                tokio::spawn(async move {
                    while let Ok((tcp, _)) = listener.accept().await {
                        let a = acc.clone();
                        let h = Arc::clone(&hc);
                        tokio::spawn(async move {
                            let Ok(mut tls) = a.accept(tcp).await else {
                                return;
                            };
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = tls.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                h.fetch_add(1, Ordering::SeqCst);
                                let resp: &[u8] = match behavior {
                                    MockCompanionBehavior::Strict204 => {
                                        b"HTTP/1.1 204 No Content\r\n\r\n"
                                    }
                                    MockCompanionBehavior::Status200Ok => {
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
                                    }
                                    MockCompanionBehavior::Status204WithBody => {
                                        b"HTTP/1.1 204 No Content\r\n\r\nINJECTED"
                                    }
                                    MockCompanionBehavior::Status204WithTransferEncoding => {
                                        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n"
                                    }
                                    MockCompanionBehavior::OversizedHeaders => {
                                        b"HTTP/1.1 204 No Content\r\n\r\n"
                                    }
                                };
                                let _ = tls.write_all(resp).await;
                                let _ = tls.flush().await;
                            }
                        });
                    }
                });
                (addr, handled)
            }
        };

        let batch = vec![OcsfEventEnvelope {
            class_uid: OcsfClassUid::SecurityFinding as u16,
            time_ms: 1_700_000_001_000,
            node_id: "fw-node-a".to_owned(),
            payload: serde_json::json!({"finding": "test"}),
        }];

        // Позитивный тест: 2 keep-alive пакета -> строго 204 No Content
        let (addr_ok, hits_ok) = run_mock(MockCompanionBehavior::Strict204).await;
        let mut cfg_ok = OcsfDiodeConfig::new(addr_ok, "localhost");
        cfg_ok.bind_vrf_device = None;
        let mut exp_ok = OcsfPushExporter::new(cfg_ok, Arc::clone(&client_tls));
        assert!(exp_ok.push_batch(&batch).await.is_ok());
        assert!(exp_ok.push_batch(&batch).await.is_ok());
        assert!(!exp_ok.is_channel_lost());
        assert_eq!(exp_ok.batches_sent(), 2);
        assert!(hits_ok.load(Ordering::SeqCst) >= 2);

        // Негативный тест 1: Companion VM возвращает 200 OK -> мгновенный разрыв + TELEMETRY_CHANNEL_LOST!
        let (addr_bad, _) = run_mock(MockCompanionBehavior::Status200Ok).await;
        let mut cfg_bad = OcsfDiodeConfig::new(addr_bad, "localhost");
        cfg_bad.bind_vrf_device = None;
        let mut exp_bad = OcsfPushExporter::new(cfg_bad, Arc::clone(&client_tls));
        let err = exp_bad.push_batch(&batch).await;
        assert!(matches!(err, Err(TelemetryDiodeError::Non204Status(_))));
        assert!(exp_bad.is_channel_lost());

        // Негативный тест 2: 204 с непустым телом -> ForbiddenHeaderOrBody + TELEMETRY_CHANNEL_LOST!
        let (addr_body, _) = run_mock(MockCompanionBehavior::Status204WithBody).await;
        let mut cfg_body = OcsfDiodeConfig::new(addr_body, "localhost");
        cfg_body.bind_vrf_device = None;
        let mut exp_body = OcsfPushExporter::new(cfg_body, Arc::clone(&client_tls));
        let err_body = exp_body.push_batch(&batch).await;
        assert!(matches!(
            err_body,
            Err(TelemetryDiodeError::ForbiddenHeaderOrBody(_))
        ));
        assert!(exp_body.is_channel_lost());

        // Негативный тест 3: 204 с Transfer-Encoding -> ForbiddenHeaderOrBody + TELEMETRY_CHANNEL_LOST!
        let (addr_te, _) = run_mock(MockCompanionBehavior::Status204WithTransferEncoding).await;
        let mut cfg_te = OcsfDiodeConfig::new(addr_te, "localhost");
        cfg_te.bind_vrf_device = None;
        let mut exp_te = OcsfPushExporter::new(cfg_te, client_tls);
        let err_te = exp_te.push_batch(&batch).await;
        assert!(matches!(
            err_te,
            Err(TelemetryDiodeError::ForbiddenHeaderOrBody(_))
        ));
        assert!(exp_te.is_channel_lost());
    }

    #[test]
    fn interface_rate_tracker_computes_bps_pps_debounces_and_bounds_ring() {
        let mut tracker = InterfaceRateTracker::new();
        let make_snap = |rx_b: u64, tx_b: u64, rx_p: u64, tx_p: u64| InterfaceCounterSnapshot {
            name: "eth0".to_owned(),
            ifindex: Some(2),
            mac: "02:00:00:00:00:01".to_owned(),
            operstate: "up".to_owned(),
            carrier: Some(true),
            speed_mbps: Some(1000),
            duplex: Some("full".to_owned()),
            mtu: Some(1500),
            is_virtual: false,
            rx_bytes: rx_b,
            tx_bytes: tx_b,
            rx_packets: rx_p,
            tx_packets: tx_p,
            rx_errors: 0,
            tx_errors: 0,
            rx_dropped: 1,
            tx_dropped: 2,
        };

        // Первое наблюдение устанавливает базовую точку с 0 bps/pps
        let first = tracker.ingest_snapshot(1_000, vec![make_snap(10_000, 5_000, 100, 50)]);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].rx_bps, 0);
        assert_eq!(first[0].history.len(), 1);

        // Через 100 мс (< MIN_RATE_DELTA_MS) не добавляем зашумлённую точку
        let debounced = tracker.ingest_snapshot(1_100, vec![make_snap(20_000, 10_000, 200, 100)]);
        assert_eq!(debounced[0].history.len(), 1);
        assert_eq!(debounced[0].rx_bps, 0);

        // Через 1000 мс после первой точки (+100_000 Б RX = 800_000 bps, +250 pkt = 250 pps)
        let second = tracker.ingest_snapshot(2_000, vec![make_snap(110_000, 55_000, 350, 150)]);
        assert_eq!(second[0].rx_bps, 800_000);
        assert_eq!(second[0].tx_bps, 400_000);
        assert_eq!(second[0].rx_pps, 250);
        assert_eq!(second[0].tx_pps, 100);
        assert_eq!(second[0].history.len(), 2);

        // Сброс счётчика вниз (counter reset) безопасно насыщается в 0 без underflow
        let reset = tracker.ingest_snapshot(3_000, vec![make_snap(100, 50, 1, 1)]);
        assert_eq!(reset[0].rx_bps, 0);
        assert_eq!(reset[0].tx_bps, 0);

        // Кольцо строго ограничено MAX_IFACE_RATE_SAMPLES (60)
        for i in 4u64..80u64 {
            let _ = tracker
                .ingest_snapshot(i * 1_000, vec![make_snap(i * 1000, i * 500, i * 10, i * 5)]);
        }
        let latest = tracker.latest();
        assert_eq!(latest[0].history.len(), MAX_IFACE_RATE_SAMPLES);

        // Prometheus рендер включает conntrack, XDP, IPS, nftrace и метрики интерфейсов
        let prom = TelemetryMetricsSnapshot {
            active_revision: 4,
            dropped_events_total: 2,
            audit_entries_total: 9,
            revoked_rules_total: 1,
            commit_confirm_pending: false,
            nftrace_active: true,
            uptime_secs: 3600,
            conntrack_entries: 420,
            conntrack_max: 65536,
            xdp_attached_interfaces: 2,
            xdp_pass_packets_total: 9001,
            xdp_drop_v4_packets_total: 12,
            xdp_drop_v6_packets_total: 3,
            ips_nfq_active: true,
            ips_nfq_queues: 4,
            interfaces: vec![InterfacePrometheusMetric {
                name: "wan 0\"bad".to_owned(),
                carrier_up: true,
                rx_bytes: 1234,
                tx_bytes: 5678,
                rx_packets: 10,
                tx_packets: 20,
                rx_bps: 8000,
                tx_bps: 4000,
                rx_dropped: 1,
                tx_dropped: 2,
            }],
        }
        .render_prometheus();
        assert!(prom.contains("firewall_nftrace_active 1"));
        assert!(prom.contains("firewall_conntrack_entries 420"));
        assert!(prom.contains("firewall_xdp_pass_packets_total 9001"));
        assert!(prom.contains("firewall_ips_nfq_active 1"));
        assert!(prom.contains("firewall_interface_rx_bps{interface=\"wan_0_bad\"} 8000"));
        assert!(prom.contains("firewall_interface_dropped_total{interface=\"wan_0_bad\"} 3"));
    }

    #[test]
    fn proc_uptime_and_conntrack_parsers_work() -> Result<(), std::io::Error> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("uptime"), "12345.67 98765.43\n")?;
        let nf = dir.path().join("sys/net/netfilter");
        std::fs::create_dir_all(&nf)?;
        std::fs::write(nf.join("nf_conntrack_count"), "512\n")?;
        std::fs::write(nf.join("nf_conntrack_max"), "131072\n")?;

        assert_eq!(read_proc_uptime_secs(dir.path()), 12345);
        assert_eq!(read_proc_conntrack_counts(dir.path()), (512, 131_072));
        Ok(())
    }
}
