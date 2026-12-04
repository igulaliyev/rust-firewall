#![no_main]
use firewall_crypto::{
    DOMAIN_REVISION_V1, HybridKeyPair, canonicalize_json_slice, verify_envelope_bytes,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KP: OnceLock<HybridKeyPair> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if let Ok(canon) = canonicalize_json_slice(data) {
        // Инвариант идемпотентности RFC 8785 (JCS): повторная канонизация обязана давать идентичные байты!
        let second = canonicalize_json_slice(&canon);
        assert_eq!(second.ok(), Some(canon));
    }
    let kp = KP.get_or_init(|| match HybridKeyPair::generate() {
        Ok(k) => k,
        Err(e) => panic!("keygen failed: {e}"),
    });
    let _ = verify_envelope_bytes(data, DOMAIN_REVISION_V1, &kp.public_key());
});
