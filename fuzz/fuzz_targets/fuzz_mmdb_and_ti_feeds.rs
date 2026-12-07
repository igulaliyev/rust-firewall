#![no_main]
use std::net::{IpAddr, Ipv4Addr};

use firewall_ti_ingestor::{
    MmdbReader, SuffixRadixSnapshot, parse_domain_feed, parse_edl_json, parse_edl_netset_cidr,
    parse_stix_or_misp_json,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(reader) = MmdbReader::parse(data) {
        let _ = reader.lookup_country_iso(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
        let mut isos = std::collections::BTreeSet::new();
        isos.insert("US".to_owned());
        isos.insert("DE".to_owned());
        let _ = reader.extract_country_cidrs(&isos, 64);
    }
    let _ = SuffixRadixSnapshot::from_bytes(data);
    let _ = parse_edl_json(data, 64);
    let _ = parse_stix_or_misp_json(data, "fuzz", "ti", 64);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_edl_netset_cidr(text, 64);
        let _ = parse_domain_feed(text, "fuzz", "ti", 64);
    }
});
