#![no_main]
use firewall_api::{
    P2AuthState, normalize_dpop_htu, parse_and_verify_attestation, parse_jwk_and_thumbprint,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_and_verify_attestation(data, b"{}", &[], true);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = normalize_dpop_htu(s);
        let mut st = P2AuthState::default();
        let _ = st.verify_dpop_proof(
            s,
            "GET",
            "https://firewall.local/api/v1/status",
            Some("session-token"),
            None,
            1_750_000_000,
        );
        let _ = st.register_dbsc_session("sid-1", "admin", None, s, 1_750_000_000);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(s) {
            let _ = parse_jwk_and_thumbprint(&val);
        }
    }
});
