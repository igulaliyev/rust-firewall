//! Подсистема безопасной диагностики (`DIAG-01` Headers-Only PCAPNG + `DIAG-03` Secret Redaction).

pub mod pcapng_ring;
pub mod redactor;

pub use pcapng_ring::{
    CapturedHeaderPacket, HeadersOnlyPcapRing, MAX_PCAP_RING_BYTES, MAX_PCAP_TTL_SECS,
};
pub use redactor::{redact_diagnostic_value, redact_text_secrets};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_only_pcapng_strips_l7_payload_and_respects_ttl() {
        let mut ring = HeadersOnlyPcapRing::new(4096, 60);
        // Ethernet (14) + IPv4 (20) + UDP (8) + secret L7 payload ("TOPSECRET_HTTP_COOKIE")
        let l7 = b"TOPSECRET_HTTP_COOKIE";
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xaa; 6]);
        frame.extend_from_slice(&[0xbb; 6]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = u16::try_from(20 + 8 + l7.len()).unwrap_or(28);
        let mut ip = [
            0x45, 0x00, 0x00, 0x00, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&12345u16.to_be_bytes());
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(&u16::try_from(8 + l7.len()).unwrap_or(8).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(l7);

        let kept = match ring.push_frame(&frame, 1000) {
            Ok(n) => n,
            Err(e) => panic!("push_frame failed: {e}"),
        };
        assert_eq!(kept, 42); // Строго 14 + 20 + 8!

        let pcapng = ring.export_pcapng_bytes(1010);
        assert!(pcapng.starts_with(&0x0A0D_0D0Au32.to_le_bytes()));
        assert!(!pcapng.windows(l7.len()).any(|w| w == l7));

        // Истечение TTL очищает кольцо
        let expired_export = ring.export_pcapng_bytes(1065);
        assert_eq!(ring.packet_count(), 0);
        assert!(expired_export.len() < pcapng.len());
    }

    #[test]
    fn diagnostic_redactor_scrubs_secrets_and_age_keys() {
        let raw = serde_json::json!({
            "node_id": "fw-1",
            "admin_password_hash": "super-secret",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "nested": {
                "bootstrap_token": "tok-123",
                "backup_line": "AGE-SECRET-KEY-PQ-1TESTSECRET"
            }
        });
        let clean = redact_diagnostic_value(&raw);
        let serialized = clean.to_string();
        assert!(!serialized.contains("super-secret"));
        assert!(!serialized.contains("JBSWY3DPEHPK3PXP"));
        assert!(!serialized.contains("tok-123"));
        assert!(!serialized.contains("AGE-SECRET-KEY-PQ-1TESTSECRET"));
        assert!(serialized.contains("fw-1"));
    }
}
