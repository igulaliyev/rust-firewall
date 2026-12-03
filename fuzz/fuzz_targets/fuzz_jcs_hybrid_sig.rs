#![no_main]
use firewall_crypto::{HybridKeyPair, canonicalize_json_slice, verify_envelope_bytes};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KP: OnceLock<HybridKeyPair> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = canonicalize_json_slice(data);
    let kp = KP.get_or_init(|| match HybridKeyPair::generate() {
        Ok(k) => k,
        Err(e) => panic!("keygen failed: {e}"),
    });
    let _ = verify_envelope_bytes(data, "fw.revision.v1", &kp.public_key());
});
