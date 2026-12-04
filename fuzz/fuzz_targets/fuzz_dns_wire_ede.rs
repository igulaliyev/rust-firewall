#![no_main]
use firewall_dns_proxy::{
    EDE_BLOCKED, build_nxdomain_with_ede, extract_ede_option, extract_response_answers,
    parse_dns_header, parse_dns_query, strip_svcb_https_ech_params,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_dns_header(data);
    let _ = parse_dns_query(data);
    let _ = extract_response_answers(data);
    let _ = extract_ede_option(data);
    if let Some(nxd) = build_nxdomain_with_ede(data, EDE_BLOCKED, "fuzz") {
        let _ = extract_ede_option(&nxd);
    }
    let (stripped, mutated) = strip_svcb_https_ech_params(data);
    if mutated && let Some(hdr) = parse_dns_header(&stripped) {
        // Инвариант TLS-01: при удалении ECH флаг AD обязан быть 0!
        assert_eq!(hdr.flags & 0x0020, 0);
    }
});
