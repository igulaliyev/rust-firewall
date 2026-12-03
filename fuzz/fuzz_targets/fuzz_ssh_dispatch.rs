#![no_main]
use firewall_cli::ssh_dispatch::parse_ssh_dispatch_args;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_ssh_dispatch_args(s);
    }
});
