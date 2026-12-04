//! Телеметрия, lock-free очереди `Zero-SQLite`, CRC32C, forward-secure аудит, `Crypto-PAn` и Prometheus.

pub mod crc32c;
pub mod metrics;
pub mod rings;
pub mod sd_notify;
pub mod spsc_queue;

pub use crc32c::crc32c;
pub use metrics::TelemetryMetricsSnapshot;
pub use rings::{
    AuditRing, AuditRingRecord, PrivacyMode, SecurityEvent, SecurityEventRing,
    load_verified_audit_jsonl,
};
pub use sd_notify::{sd_notify, sd_notify_to};
pub use spsc_queue::BoundedTelemetryQueue;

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
}
