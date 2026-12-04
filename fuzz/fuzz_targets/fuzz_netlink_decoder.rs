#![no_main]
use firewall_netlink::{
    decode_nflog_packet, decode_nftrace_event, iter_nlas, iter_nlmsgs, parse_conntrack_entry,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = iter_nlmsgs(data);
    let _ = iter_nlas(data);
    if let Some(ev) = decode_nflog_packet(data) {
        assert!(ev.l3_l4_header_only.len() <= 128);
    }
    if let Some(ev) = decode_nftrace_event(data) {
        assert!(ev.l3_l4_header_only.len() <= 128);
    }
    let _ = parse_conntrack_entry(data);
});
