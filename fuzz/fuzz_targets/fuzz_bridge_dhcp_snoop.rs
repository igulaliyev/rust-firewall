#![no_main]
use firewall_services::{BridgeBindingTable, parse_dhcpv4_ack_frame, parse_dhcpv6_reply_frame};
use libfuzzer_sys::fuzz_target;
use policy_ir::parse_mac_str;

fuzz_target!(|data: &[u8]| {
    let _ = parse_dhcpv4_ack_frame("eth1", data, 1_750_000_000);
    let _ = parse_dhcpv6_reply_frame("eth1", data, 1_750_000_000);
    let mut tbl = BridgeBindingTable::new();
    let _ = tbl.ingest_trusted_dhcp_frame("eth1", data, 1_750_000_000);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_mac_str(s);
    }
});
