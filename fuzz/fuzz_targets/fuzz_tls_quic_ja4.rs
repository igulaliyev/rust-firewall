#![no_main]
use firewall_l7_guard::{
    HandshakeTransport, compute_ja4x_from_tls12_certificate_record,
    decrypt_and_parse_quic_initial, detect_non_tls_cleartext, parse_tls_client_hello_body,
    parse_tls_record_client_hello, parse_tls_record_server_hello, parse_tls_server_hello_body,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = detect_non_tls_cleartext(data);
    let _ = parse_tls_record_client_hello(data);
    let _ = parse_tls_record_server_hello(data);
    let _ = parse_tls_client_hello_body(data, HandshakeTransport::TcpTls);
    let _ = parse_tls_server_hello_body(data, HandshakeTransport::TcpTls);
    let _ = compute_ja4x_from_tls12_certificate_record(data);
    let _ = decrypt_and_parse_quic_initial(data);
});
