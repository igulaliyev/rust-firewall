#![no_main]
use firewall_config::{FirewallConfig, parse_strict_json, parse_strict_yaml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_strict_json::<FirewallConfig>(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_strict_yaml::<FirewallConfig>(s);
    }
});
