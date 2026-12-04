#![no_main]
use firewall_dns_proxy::{
    compute_dnskey_key_tag, is_in_bailiwick, parse_dnskey_rdata, parse_ds_rdata,
    parse_full_dns_packet, parse_rrsig_rdata, qname_minimisation_next_label,
    verify_ds_matches_dnskey,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_full_dns_packet(data);
    let _ = parse_dnskey_rdata(data);
    let _ = compute_dnskey_key_tag(data);
    if let Some(ds) = parse_ds_rdata(data) {
        let _ = verify_ds_matches_dnskey("example.test", &ds, data);
    }
    let _ = parse_rrsig_rdata(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = qname_minimisation_next_label("tld", s);
        let _ = is_in_bailiwick(s, "example.tld");
    }
});
