#![no_main]
use firewall_config::{FirewallConfig, parse_strict_yaml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_strict_yaml::<FirewallConfig>(s);
    }
});
