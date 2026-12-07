#![no_main]
use firewall_cli::ssh_dispatch::parse_ssh_dispatch_args;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(args) = parse_ssh_dispatch_args(s) {
            assert!(!args.is_empty() && args.len() <= 32);
            for a in &args {
                assert!(!a.contains(".."));
                assert!(!a.starts_with("--broker-sock"));
                assert!(!a.starts_with("--agent-sock"));
                assert!(!a.starts_with("--bird-sock"));
                assert!(!a.starts_with("--mstpd-sock"));
                assert!(!a.starts_with("--direct-broker"));
                assert!(!a.starts_with("--luks2-header"));
            }
        }
    }
});
