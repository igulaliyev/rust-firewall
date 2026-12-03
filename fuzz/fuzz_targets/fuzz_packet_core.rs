#![no_main]
use libfuzzer_sys::fuzz_target;
use packet_core::{HEADERS_ONLY_MAX_CAP, compute_l2_l3_l4_slice, parse_frame};

fuzz_target!(|data: &[u8]| {
    let _ = parse_frame(data);
    let _ = compute_l2_l3_l4_slice(data, HEADERS_ONLY_MAX_CAP);
});
