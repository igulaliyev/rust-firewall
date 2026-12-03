#![no_main]
use firewall_netlink::{
    decode_nflog_packet, decode_nftrace_event, iter_nlas, iter_nlmsgs, parse_conntrack_entry,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = iter_nlmsgs(data);
    let _ = iter_nlas(data);
    let _ = decode_nflog_packet(data);
    let _ = decode_nftrace_event(data);
    let _ = parse_conntrack_entry(data);
});
