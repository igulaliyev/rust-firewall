//! Телеметрия, кольца событий `Zero-SQLite`, CRC32C, forward-secure аудит, `Crypto-PAn` и Prometheus.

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
pub use sd_notify::sd_notify;
pub use spsc_queue::BoundedTelemetryQueue;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firewall_crypto::{AuditVerifySummary, verify_audit_chain};
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn crc32c_matches_castagnoli_vector_and_spsc_never_blocks_on_overflow() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        let q = BoundedTelemetryQueue::new(3);
        assert!(q.try_push(1));
        assert!(q.try_push(2));
        assert!(q.try_push(3));
        // Четвёртое событие отбрасывается без блокировки, счётчик инкрементируется (`OBS-01`)
        assert!(!q.try_push(4));
        assert!(!q.try_push(5));
        assert_eq!(q.dropped_events_total(), 2);
        assert_eq!(q.drain_batch(10), vec![1, 2, 3]);
    }

    #[test]
    fn audit_ring_verifies_crc32c_and_cryptopan_anonymizes_event_ips()
    -> Result<(), firewall_crypto::CryptoError> {
        let dir = tempfile::tempdir()
            .map_err(|e| firewall_crypto::CryptoError::HsmError(e.to_string()))?;
        let log_path = dir.path().join("audit.jsonl");
        let root_key = Zeroizing::new([0x42u8; 32]);
        let mut ring = AuditRing::new(16, 7, root_key.clone(), Some(log_path.clone()));

        ring.append_event(
            1000,
            0,
            "policy_apply",
            "admin",
            &serde_json::json!({"rev": 1}),
        )?;
        ring.append_event(
            2000,
            2,
            "rule_revoke",
            "admin",
            &serde_json::json!({"uid": 42}),
        )?;
        assert!(ring.verify_crc32c_all());

        let entries: Vec<_> = ring.entries().iter().map(|r| r.entry.clone()).collect();
        let summary: AuditVerifySummary = verify_audit_chain(&root_key, 7, &entries)?;
        assert_eq!(summary.verified_entries, 2);
        assert_eq!(summary.total_dropped_reported, 2);

        let loaded = match load_verified_audit_jsonl(&log_path) {
            Ok(v) => v,
            Err(e) => panic!("audit jsonl verify failed: {e}"),
        };
        assert_eq!(loaded.len(), 2);

        // PrivacyMode::Anonymized не хранит сырые IP (`OBS-05`)
        let raw_src = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
        let raw_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let mut sec_ring = SecurityEventRing::new(32, PrivacyMode::Anonymized)?;
        sec_ring.record(SecurityEvent {
            timestamp_utc_ms: 1000,
            src_ip: raw_src,
            dst_ip: raw_dst,
            proto: 6,
            dst_port: Some(443),
            community_id: "1:test".to_owned(),
            verdict: "drop".to_owned(),
            rule_id: None,
        })?;
        let snap = sec_ring.snapshot();
        assert_ne!(snap[0].src_ip, raw_src);
        assert_ne!(snap[0].dst_ip, raw_dst);
        Ok(())
    }
}
