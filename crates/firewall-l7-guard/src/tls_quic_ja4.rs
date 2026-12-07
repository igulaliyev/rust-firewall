//! 100% Pure-Rust парсер TLS 1.2/1.3 (ClientHello/ServerHello/Certificate),
//! дешифратор `QUIC v1` (RFC 9001) и `QUIC v2` (RFC 9369) Initial пакетов на базе `aws-lc-rs`,
//! а также вычисление отпечатков `JA4`, `JA4S` и `JA4X`.

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, PaddedBlockEncryptingKey, UnboundCipherKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use serde::{Deserialize, Serialize};

/// Идентификатор версии QUIC v1 (RFC 9000/9001).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// Идентификатор версии QUIC v2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeTransport {
    TcpTls,
    Quic,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedClientHello {
    pub transport: HandshakeTransport,
    pub effective_version: u16,
    pub is_legacy_tls: bool,
    pub sni: Option<String>,
    pub alpns: Vec<String>,
    pub has_ech_extension: bool,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub ja4: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedServerHello {
    pub transport: HandshakeTransport,
    pub effective_version: u16,
    pub is_legacy_tls: bool,
    pub chosen_cipher: u16,
    pub chosen_alpn: Option<String>,
    pub extensions: Vec<u16>,
    pub ja4s: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuicInitialInspection {
    pub quic_version: u32,
    pub dcid: Vec<u8>,
    pub client_hello: ParsedClientHello,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleartextAnomaly {
    SshBanner,
    PlainHttp,
    Socks5,
    UnknownNonTls,
}

/// Проверяет, является ли первый TCP-фрагмент на TLS-порту (443/8443) не-TLS протоколом (C2/SSH/HTTP/SOCKS5)
/// или аномальной TLS-записью (`rec_len == 0`, `rec_len > 16384`, неизвестная версия `0x0305`).
#[must_use]
pub fn detect_non_tls_cleartext(payload: &[u8]) -> Option<CleartextAnomaly> {
    if payload.len() < 3 {
        return None;
    }
    // Валидный TLS Handshake record: content_type == 0x16, major == 0x03, minor in 0..=4, 1 <= rec_len <= 16384
    if payload[0] == 0x16 {
        if payload[1] != 0x03 || payload[2] > 0x04 {
            return Some(CleartextAnomaly::UnknownNonTls);
        }
        if payload.len() >= 5 {
            let rec_len = u16::from_be_bytes([payload[3], payload[4]]);
            if rec_len == 0 || rec_len > 16_384 {
                return Some(CleartextAnomaly::UnknownNonTls);
            }
        }
        return None;
    }
    if payload.starts_with(b"SSH-") {
        return Some(CleartextAnomaly::SshBanner);
    }
    if payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"CONNECT ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"PUT ")
    {
        return Some(CleartextAnomaly::PlainHttp);
    }
    if payload[0] == 0x05 && usize::from(payload[1]) + 2 == payload.len() && payload[1] > 0 {
        return Some(CleartextAnomaly::Socks5);
    }
    Some(CleartextAnomaly::UnknownNonTls)
}

/// Трёхзначный результат разбора TLS-потока: отличает неполную фрагментацию (`NeedMoreData`)
/// от обхода инспекции битым заголовком записи (`rec_len == 0`, `> 16384`, версия `0x0305` -> `Malformed`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsStreamParseResult<T> {
    Parsed(T),
    NeedMoreData,
    Malformed(&'static str),
}

/// Разбирает TLS Record (с заголовком 5 байт) и извлекает `ClientHello` с различением `Malformed`.
#[must_use]
pub fn inspect_tls_record_client_hello(
    record_stream: &[u8],
) -> TlsStreamParseResult<ParsedClientHello> {
    match inspect_tls_handshake_message(record_stream, 0x01) {
        TlsStreamParseResult::Parsed(body) => {
            match parse_tls_client_hello_body(&body, HandshakeTransport::TcpTls) {
                Some(ch) => TlsStreamParseResult::Parsed(ch),
                None => TlsStreamParseResult::Malformed("malformed_tls_client_hello_body"),
            }
        }
        TlsStreamParseResult::NeedMoreData => TlsStreamParseResult::NeedMoreData,
        TlsStreamParseResult::Malformed(r) => TlsStreamParseResult::Malformed(r),
    }
}

/// Разбирает TLS Record (с заголовком 5 байт) и извлекает `ServerHello` с различением `Malformed`.
#[must_use]
pub fn inspect_tls_record_server_hello(
    record_stream: &[u8],
) -> TlsStreamParseResult<ParsedServerHello> {
    match inspect_tls_handshake_message(record_stream, 0x02) {
        TlsStreamParseResult::Parsed(body) => {
            match parse_tls_server_hello_body(&body, HandshakeTransport::TcpTls) {
                Some(sh) => TlsStreamParseResult::Parsed(sh),
                None => TlsStreamParseResult::Malformed("malformed_tls_server_hello_body"),
            }
        }
        TlsStreamParseResult::NeedMoreData => TlsStreamParseResult::NeedMoreData,
        TlsStreamParseResult::Malformed(r) => TlsStreamParseResult::Malformed(r),
    }
}

/// Разбирает TLS Record (с заголовком 5 байт) и извлекает `ClientHello`.
#[must_use]
pub fn parse_tls_record_client_hello(record_stream: &[u8]) -> Option<ParsedClientHello> {
    match inspect_tls_record_client_hello(record_stream) {
        TlsStreamParseResult::Parsed(ch) => Some(ch),
        TlsStreamParseResult::NeedMoreData | TlsStreamParseResult::Malformed(_) => None,
    }
}

/// Разбирает TLS Record (с заголовком 5 байт) и извлекает `ServerHello`.
#[must_use]
pub fn parse_tls_record_server_hello(record_stream: &[u8]) -> Option<ParsedServerHello> {
    match inspect_tls_record_server_hello(record_stream) {
        TlsStreamParseResult::Parsed(sh) => Some(sh),
        TlsStreamParseResult::NeedMoreData | TlsStreamParseResult::Malformed(_) => None,
    }
}

/// Вычисляет `JA4X` (отпечаток цепочки X.509 из TLS 1.2 Handshake `Certificate` 0x0b).
/// Формат: `<sha256_leaf_12>_<sha256_issuer_or_chain_12>_<cert_count:02>`.
#[must_use]
pub fn compute_ja4x_from_tls12_certificate_record(record_stream: &[u8]) -> Option<String> {
    let body = extract_tls_handshake_message(record_stream, 0x0b)?;
    if body.len() < 3 {
        return None;
    }
    let total_len =
        ((usize::from(body[0]) << 16) | (usize::from(body[1]) << 8) | usize::from(body[2]))
            .min(body.len() - 3);
    let mut pos = 3usize;
    let end = 3 + total_len;
    let mut certs: Vec<&[u8]> = Vec::new();
    while pos + 3 <= end && certs.len() < 8 {
        let clen = (usize::from(body[pos]) << 16)
            | (usize::from(body[pos + 1]) << 8)
            | usize::from(body[pos + 2]);
        pos += 3;
        if clen == 0 || pos + clen > end {
            return None;
        }
        certs.push(&body[pos..pos + clen]);
        pos += clen;
    }
    let leaf = certs.first()?;
    let leaf_hash = short_sha256_12(leaf);
    let chain_hash = if certs.len() > 1 {
        let mut concat = Vec::new();
        for c in &certs[1..] {
            concat.extend_from_slice(c);
        }
        short_sha256_12(&concat)
    } else {
        "000000000000".to_owned()
    };
    Some(format!("{leaf_hash}_{chain_hash}_{:02}", certs.len()))
}

/// Трёхзначный экстрактор TLS Handshake сообщения (`0x01` CH, `0x02` SH):
/// жёстко возвращает `Malformed` при `rec_len == 0`, `rec_len > 16384`, версии `!= 0x0300..=0x0304`,
/// неверном `content_type` до завершения handshake или превышении `MAX_HANDSHAKE_BYTES`.
fn inspect_tls_handshake_message(
    stream: &[u8],
    expected_hs_type: u8,
) -> TlsStreamParseResult<Vec<u8>> {
    let mut hs_bytes = Vec::new();
    let mut pos = 0usize;
    while pos < stream.len() {
        if pos + 5 > stream.len() {
            break;
        }
        let content_type = stream[pos];
        let major = stream[pos + 1];
        let minor = stream[pos + 2];
        let rec_len = usize::from(u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]));
        if major != 0x03 || minor > 0x04 || rec_len == 0 || rec_len > 16_384 {
            return TlsStreamParseResult::Malformed("invalid_tls_record_header");
        }
        // До завершения ClientHello/ServerHello допускаем только Handshake (0x16)
        // или ChangeCipherSpec (0x14) в middlebox compat TLS 1.3 после первой записи.
        if content_type != 0x16 && !(content_type == 0x14 && !hs_bytes.is_empty()) {
            return TlsStreamParseResult::Malformed("unexpected_tls_record_content_type");
        }
        pos += 5;
        let avail = rec_len.min(stream.len() - pos);
        if content_type == 0x16 {
            hs_bytes.extend_from_slice(&stream[pos..pos + avail]);
        }
        pos += avail;
        if avail < rec_len {
            break;
        }
        // Проверяем, достаточно ли уже байт для ожидаемого handshake-сообщения, чтобы не сканировать
        // следующие зашифрованные записи ApplicationData (0x17) после ServerHello.
        if let Some(res) = scan_hs_messages(&hs_bytes, expected_hs_type) {
            return res;
        }
    }

    if let Some(res) = scan_hs_messages(&hs_bytes, expected_hs_type) {
        return res;
    }
    TlsStreamParseResult::NeedMoreData
}

fn scan_hs_messages(
    hs_bytes: &[u8],
    expected_hs_type: u8,
) -> Option<TlsStreamParseResult<Vec<u8>>> {
    let mut hpos = 0usize;
    let mut first_msg = true;
    while hpos < hs_bytes.len() {
        let hs_type = hs_bytes[hpos];
        if first_msg && expected_hs_type == 0x01 && hs_type != 0x01 {
            return Some(TlsStreamParseResult::Malformed(
                "first_c2s_handshake_not_client_hello",
            ));
        }
        first_msg = false;
        if hpos + 4 > hs_bytes.len() {
            return None;
        }
        let hs_len = (usize::from(hs_bytes[hpos + 1]) << 16)
            | (usize::from(hs_bytes[hpos + 2]) << 8)
            | usize::from(hs_bytes[hpos + 3]);
        if hs_len > crate::reassembly::MAX_HANDSHAKE_BYTES {
            return Some(TlsStreamParseResult::Malformed(
                "tls_handshake_message_oversized",
            ));
        }
        hpos += 4;
        if hpos + hs_len > hs_bytes.len() {
            return None;
        }
        if hs_type == expected_hs_type {
            return Some(TlsStreamParseResult::Parsed(
                hs_bytes[hpos..hpos + hs_len].to_vec(),
            ));
        }
        hpos += hs_len;
    }
    None
}

/// Извлекает полезную нагрузку TLS Handshake сообщения заданного типа (`0x01` CH, `0x02` SH, `0x0b` Cert),
/// склеивая фрагментированные TLS-записи одного потока.
fn extract_tls_handshake_message(stream: &[u8], expected_hs_type: u8) -> Option<Vec<u8>> {
    match inspect_tls_handshake_message(stream, expected_hs_type) {
        TlsStreamParseResult::Parsed(v) => Some(v),
        TlsStreamParseResult::NeedMoreData | TlsStreamParseResult::Malformed(_) => None,
    }
}

/// Разбирает тело TLS `ClientHello` (без 4-байтового заголовка Handshake) и вычисляет `JA4`.
#[must_use]
pub fn parse_tls_client_hello_body(
    body: &[u8],
    transport: HandshakeTransport,
) -> Option<ParsedClientHello> {
    if body.len() < 38 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    // RFC 5246 / RFC 8446: legacy_version обязан быть в 0x0300..=0x0303 (SSL 3.0..TLS 1.2);
    // фиктивные значения вроде 0x0305 отклоняются как Malformed (не позволяют обойти block_legacy_tls!).
    if !(0x0300..=0x0303).contains(&legacy_version) {
        return None;
    }
    let mut pos = 34usize; // 2 version + 32 random

    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > body.len() {
        return None;
    }

    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cs_len == 0 || cs_len % 2 != 0 || pos + cs_len > body.len() {
        return None;
    }
    let mut cipher_suites = Vec::new();
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([chunk[0], chunk[1]]);
        if !is_grease(cs) {
            cipher_suites.push(cs);
        }
    }
    pos += cs_len;

    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(comp_len)?;

    let mut sni: Option<String> = None;
    let mut alpns: Vec<String> = Vec::new();
    let mut has_ech_extension = false;
    let mut extensions: Vec<u16> = Vec::new();
    let mut signature_algorithms: Vec<u16> = Vec::new();
    let mut max_supported_ver = legacy_version;

    if pos + 2 <= body.len() {
        let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let ext_end = pos.checked_add(ext_total)?.min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let data = &body[pos..pos + ext_len];
            pos += ext_len;

            if !is_grease(ext_type) {
                extensions.push(ext_type);
            }
            match ext_type {
                0x0000 => {
                    // server_name (SNI)
                    if let Some(name) = parse_sni_extension(data) {
                        sni = Some(name);
                    }
                }
                0x000d => {
                    // signature_algorithms
                    if data.len() >= 2 {
                        let slen =
                            usize::from(u16::from_be_bytes([data[0], data[1]])).min(data.len() - 2);
                        for ch in data[2..2 + slen].chunks_exact(2) {
                            let alg = u16::from_be_bytes([ch[0], ch[1]]);
                            if !is_grease(alg) {
                                signature_algorithms.push(alg);
                            }
                        }
                    }
                }
                0x0010 => {
                    // ALPN
                    alpns = parse_alpn_extension(data);
                }
                0x002b => {
                    // supported_versions: учитываем только валидные версии TLS (0x0300..=0x0304),
                    // чтобы фиктивная версия вроде 0x0305 не могла скрыть устаревший TLS 1.0/1.1!
                    if !data.is_empty() {
                        let vlen = usize::from(data[0]).min(data.len() - 1);
                        for ch in data[1..1 + vlen].chunks_exact(2) {
                            let v = u16::from_be_bytes([ch[0], ch[1]]);
                            if !is_grease(v)
                                && (0x0300..=0x0304).contains(&v)
                                && v > max_supported_ver
                            {
                                max_supported_ver = v;
                            }
                        }
                    }
                }
                0xfe0d => {
                    // Encrypted Client Hello (ECH)
                    has_ech_extension = true;
                }
                _ => {}
            }
        }
    }

    let is_legacy_tls = max_supported_ver < 0x0303;
    let ja4 = compute_ja4(
        transport,
        max_supported_ver,
        sni.is_some(),
        &cipher_suites,
        &extensions,
        &alpns,
        &signature_algorithms,
    );

    Some(ParsedClientHello {
        transport,
        effective_version: max_supported_ver,
        is_legacy_tls,
        sni,
        alpns,
        has_ech_extension,
        cipher_suites,
        extensions,
        signature_algorithms,
        ja4,
    })
}

/// Разбирает тело TLS `ServerHello` (без 4-байтового заголовка Handshake) и вычисляет `JA4S`.
#[must_use]
pub fn parse_tls_server_hello_body(
    body: &[u8],
    transport: HandshakeTransport,
) -> Option<ParsedServerHello> {
    if body.len() < 38 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    if !(0x0300..=0x0303).contains(&legacy_version) {
        return None;
    }
    let mut pos = 34usize;
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 3 > body.len() {
        return None;
    }
    let chosen_cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // 2 cipher + 1 compression

    let mut effective_version = legacy_version;
    let mut chosen_alpn: Option<String> = None;
    let mut extensions = Vec::new();

    if pos + 2 <= body.len() {
        let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let ext_end = pos.checked_add(ext_total)?.min(body.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let data = &body[pos..pos + ext_len];
            pos += ext_len;
            extensions.push(ext_type);

            if ext_type == 0x002b && data.len() == 2 {
                let sv = u16::from_be_bytes([data[0], data[1]]);
                if !(0x0300..=0x0304).contains(&sv) {
                    return None;
                }
                effective_version = sv;
            } else if ext_type == 0x0010 {
                chosen_alpn = parse_alpn_extension(data).into_iter().next();
            }
        }
    }

    let is_legacy_tls = effective_version < 0x0303;
    let proto_ch = match transport {
        HandshakeTransport::TcpTls => 't',
        HandshakeTransport::Quic => 'q',
    };
    let ver_str = tls_version_ja4_code(effective_version);
    let alpn_code = alpn_first_last(chosen_alpn.as_deref());
    let ext_csv: String = extensions
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ext_hash = if ext_csv.is_empty() {
        "000000000000".to_owned()
    } else {
        short_sha256_12(ext_csv.as_bytes())
    };
    let ja4s = format!(
        "{proto_ch}{ver_str}{:02}{alpn_code}_{chosen_cipher:04x}_{ext_hash}",
        extensions.len().min(99)
    );

    Some(ParsedServerHello {
        transport,
        effective_version,
        is_legacy_tls,
        chosen_cipher,
        chosen_alpn,
        extensions,
        ja4s,
    })
}

/// Результат пакетной AEAD-дешифровки одного или нескольких склеенных (coalesced) QUIC Initial пакетов
/// для последующей многопакетной ресборки CRYPTO-потока (в т.ч. PQC `X25519MLKEM768`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedQuicInitial {
    pub quic_version: u32,
    pub dcid: Vec<u8>,
    pub crypto_chunks: Vec<(usize, Vec<u8>)>,
}

/// Расшифровывает все коалесцированные `QUIC v1/v2 Initial` пакеты клиента внутри одной UDP-датаграммы
/// (проходя строго через `AES-128-GCM` аутентификацию с меткой `"client in"`) и возвращает CRYPTO-чанки.
#[must_use]
pub fn decrypt_quic_initial_frames(
    udp_payload: &[u8],
    fallback_dcid: Option<&[u8]>,
) -> Option<DecryptedQuicInitial> {
    decrypt_quic_initial_frames_with_dir(udp_payload, fallback_dcid, "client in")
}

/// Расшифровывает все коалесцированные `QUIC v1/v2 Server Initial` пакеты (S2C) внутри одной UDP-датаграммы,
/// используя ключи `"server in"` от `client_initial_dcid` (RFC 9001 §5.2 / RFC 9369).
#[must_use]
pub fn decrypt_quic_server_initial_frames(
    udp_payload: &[u8],
    client_initial_dcid: &[u8],
) -> Option<DecryptedQuicInitial> {
    decrypt_quic_initial_frames_with_dir(udp_payload, Some(client_initial_dcid), "server in")
}

fn decrypt_quic_initial_frames_with_dir(
    udp_payload: &[u8],
    fallback_dcid: Option<&[u8]>,
    dir_label: &str,
) -> Option<DecryptedQuicInitial> {
    let mut offset = 0usize;
    let mut matched_version: Option<u32> = None;
    let mut matched_dcid: Option<Vec<u8>> = None;
    let mut crypto_chunks: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut authenticated_packets = 0usize;

    while offset + 24 <= udp_payload.len() {
        let slice = &udp_payload[offset..];
        let first = slice[0];
        if (first & 0xC0) != 0xC0 {
            break;
        }
        let version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
        let pkt_type = (first & 0x30) >> 4;
        let (salt, lbl_key, lbl_iv, lbl_hp) = match (version, pkt_type) {
            (QUIC_VERSION_1, 0x00) => (&QUIC_V1_INITIAL_SALT, "quic key", "quic iv", "quic hp"),
            (QUIC_VERSION_2, 0x01) => (
                &QUIC_V2_INITIAL_SALT,
                "quicv2 key",
                "quicv2 iv",
                "quicv2 hp",
            ),
            _ => break,
        };

        let mut pos = 5usize;
        let dcid_len = usize::from(*slice.get(pos)?);
        pos += 1;
        if dcid_len > 20 || pos + dcid_len >= slice.len() {
            break;
        }
        let dcid = slice[pos..pos + dcid_len].to_vec();
        pos += dcid_len;

        let scid_len = usize::from(*slice.get(pos)?);
        pos += 1;
        if scid_len > 20 || pos + scid_len >= slice.len() {
            break;
        }
        pos += scid_len;

        let Some((token_len, used)) = decode_quic_varint(&slice[pos..]) else {
            break;
        };
        pos += used;
        let Ok(token_len_usize) = usize::try_from(token_len) else {
            break;
        };
        if pos
            .checked_add(token_len_usize)
            .is_none_or(|p| p >= slice.len())
        {
            break;
        }
        pos += token_len_usize;

        let Some((pkt_len, used2)) = decode_quic_varint(&slice[pos..]) else {
            break;
        };
        pos += used2;
        let Ok(pkt_len_usize) = usize::try_from(pkt_len) else {
            break;
        };
        let pn_offset = pos;
        let Some(packet_end) = pn_offset.checked_add(pkt_len_usize) else {
            break;
        };
        if pkt_len_usize < 20 || packet_end > slice.len() {
            break;
        }

        let try_open = |key_dcid: &[u8]| -> Option<Vec<u8>> {
            let (key, iv, hp) =
                derive_quic_initial_keys(key_dcid, salt, dir_label, lbl_key, lbl_iv, lbl_hp)?;
            let sample_start = pn_offset + 4;
            if sample_start + 16 > packet_end {
                return None;
            }
            let mask = aes128_ecb_hp_mask(&hp, &slice[sample_start..sample_start + 16])?;
            let unmasked_first = first ^ (mask[0] & 0x0F);
            let pn_len = usize::from(unmasked_first & 0x03) + 1;
            if pn_offset + pn_len + 16 > packet_end {
                return None;
            }
            let mut header = slice[..pn_offset + pn_len].to_vec();
            header[0] = unmasked_first;
            let mut pn: u64 = 0;
            for i in 0..pn_len {
                let b = slice[pn_offset + i] ^ mask[1 + i];
                header[pn_offset + i] = b;
                pn = (pn << 8) | u64::from(b);
            }
            let mut nonce_bytes = iv;
            let pn_be = pn.to_be_bytes();
            for i in 0..8 {
                nonce_bytes[4 + i] ^= pn_be[i];
            }
            let mut ciphertext = slice[pn_offset + pn_len..packet_end].to_vec();
            let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
            let aead_key = LessSafeKey::new(unbound);
            let pt = aead_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&header),
                    &mut ciphertext,
                )
                .ok()?;
            Some(pt.to_vec())
        };

        // Для Server Initial ключ строго выводится из `client_initial_dcid` (fallback_dcid);
        // для Client Initial сначала пробуем DCID текущего пакета, затем закэшированный DCID потока.
        let plaintext = if dir_label == "server in" {
            fallback_dcid.and_then(try_open)
        } else {
            try_open(&dcid).or_else(|| fallback_dcid.and_then(try_open))
        };
        let Some(pt) = plaintext else {
            break;
        };

        authenticated_packets += 1;
        matched_version.get_or_insert(version);
        matched_dcid.get_or_insert(dcid);
        let chunks = extract_quic_crypto_chunks(&pt)?;
        crypto_chunks.extend(chunks);

        offset += packet_end;
    }

    if authenticated_packets == 0 {
        return None;
    }
    Some(DecryptedQuicInitial {
        quic_version: matched_version?,
        dcid: matched_dcid?,
        crypto_chunks,
    })
}

/// Дешифрует пакет `QUIC v1` (RFC 9001) или `QUIC v2` (RFC 9369) Initial на базе `aws-lc-rs`
/// и извлекает TLS `ClientHello` из CRYPTO-фреймов.
#[must_use]
pub fn decrypt_and_parse_quic_initial(udp_payload: &[u8]) -> Option<QuicInitialInspection> {
    let dec = decrypt_quic_initial_frames(udp_payload, None)?;
    let mut ordered: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    for (off, data) in dec.crypto_chunks {
        ordered.insert(off, data);
    }
    let mut crypto_stream = Vec::new();
    for (off, data) in ordered {
        if off > crypto_stream.len() {
            break;
        }
        let end = off + data.len();
        if end > crypto_stream.len() {
            crypto_stream.resize(end, 0);
        }
        crypto_stream[off..end].copy_from_slice(&data);
    }
    if crypto_stream.len() < 4 || crypto_stream[0] != 0x01 {
        return None;
    }
    let ch_len = (usize::from(crypto_stream[1]) << 16)
        | (usize::from(crypto_stream[2]) << 8)
        | usize::from(crypto_stream[3]);
    if 4 + ch_len > crypto_stream.len() {
        return None;
    }
    let client_hello =
        parse_tls_client_hello_body(&crypto_stream[4..4 + ch_len], HandshakeTransport::Quic)?;

    Some(QuicInitialInspection {
        quic_version: dec.quic_version,
        dcid: dec.dcid,
        client_hello,
    })
}

/// Ключ и nonce тега целостности `QUIC v1 Retry` (RFC 9001 §5.8).
const QUIC_V1_RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const QUIC_V1_RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Ключ и nonce тега целостности `QUIC v2 Retry` (RFC 9369 §3.3.3).
const QUIC_V2_RETRY_KEY: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const QUIC_V2_RETRY_NONCE: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

/// Разбирает серверный пакет `QUIC v1/v2 Retry` (RFC 9000 §17.2.5) и проверяет 128-битный AEAD-тег целостности
/// (`RFC 9001 §5.8` / `RFC 9369 §3.3.3`) с использованием `original_dcid`.
/// При успехе возвращает новый `SCID` сервера (который становится новым `DCID` для последующих `Initial` пакетов).
#[must_use]
pub fn parse_and_verify_quic_retry(udp_payload: &[u8], original_dcid: &[u8]) -> Option<Vec<u8>> {
    if udp_payload.len() < 7 + 16 || original_dcid.len() > 20 {
        return None;
    }
    let first = udp_payload[0];
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    let ptype = (first & 0x30) >> 4;
    let (key, nonce) = match (version, ptype) {
        (QUIC_VERSION_1, 0x03) => (&QUIC_V1_RETRY_KEY, &QUIC_V1_RETRY_NONCE),
        (QUIC_VERSION_2, 0x00) => (&QUIC_V2_RETRY_KEY, &QUIC_V2_RETRY_NONCE),
        _ => return None,
    };

    let mut pos = 5usize;
    let dcid_len = usize::from(*udp_payload.get(pos)?);
    pos += 1;
    if dcid_len > 20 || pos + dcid_len >= udp_payload.len() {
        return None;
    }
    pos += dcid_len;

    let scid_len = usize::from(*udp_payload.get(pos)?);
    pos += 1;
    if scid_len == 0 || scid_len > 20 || pos + scid_len + 16 >= udp_payload.len() {
        return None;
    }
    let new_scid = udp_payload[pos..pos + scid_len].to_vec();
    pos += scid_len;

    // RFC 9000 §17.2.5.2: Retry обязан нести непустой Retry Token и отличающийся от original_dcid новый SCID
    let tag_start = udp_payload.len() - 16;
    if pos >= tag_start || new_scid == original_dcid {
        return None;
    }

    let mut aad = Vec::with_capacity(1 + original_dcid.len() + tag_start);
    aad.push(u8::try_from(original_dcid.len()).ok()?);
    aad.extend_from_slice(original_dcid);
    aad.extend_from_slice(&udp_payload[..tag_start]);

    let mut tag_buf = udp_payload[tag_start..].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let pt = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(&aad),
            &mut tag_buf,
        )
        .ok()?;
    if !pt.is_empty() {
        return None;
    }
    Some(new_scid)
}

/// Собирает аутентичный пакет `QUIC v1/v2 Retry` с валидным 128-битным Retry Integrity Tag (для unit-тестов).
#[must_use]
pub fn build_test_quic_retry_packet(
    version: u32,
    original_dcid: &[u8],
    dcid: &[u8],
    new_scid: &[u8],
    retry_token: &[u8],
) -> Option<Vec<u8>> {
    if original_dcid.len() > 20
        || dcid.len() > 20
        || new_scid.is_empty()
        || new_scid.len() > 20
        || retry_token.is_empty()
    {
        return None;
    }
    let (first, key, nonce) = match version {
        QUIC_VERSION_1 => (0xF0u8, &QUIC_V1_RETRY_KEY, &QUIC_V1_RETRY_NONCE),
        QUIC_VERSION_2 => (0xC0u8, &QUIC_V2_RETRY_KEY, &QUIC_V2_RETRY_NONCE),
        _ => return None,
    };

    let mut pkt = Vec::with_capacity(7 + dcid.len() + new_scid.len() + retry_token.len() + 16);
    pkt.push(first);
    pkt.extend_from_slice(&version.to_be_bytes());
    pkt.push(u8::try_from(dcid.len()).ok()?);
    pkt.extend_from_slice(dcid);
    pkt.push(u8::try_from(new_scid.len()).ok()?);
    pkt.extend_from_slice(new_scid);
    pkt.extend_from_slice(retry_token);

    let mut aad = Vec::with_capacity(1 + original_dcid.len() + pkt.len());
    aad.push(u8::try_from(original_dcid.len()).ok()?);
    aad.extend_from_slice(original_dcid);
    aad.extend_from_slice(&pkt);

    let unbound = UnboundKey::new(&AES_128_GCM, key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let mut tag_buf = Vec::new();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(&aad),
            &mut tag_buf,
        )
        .ok()?;
    pkt.extend_from_slice(&tag_buf);
    Some(pkt)
}

/// Собирает валидный зашифрованный `QUIC v1` или `QUIC v2` Initial-пакет с заданным TLS Handshake
/// (используется для unit-тестов и генерации fuzz-корпуса).
#[must_use]
pub fn build_test_quic_initial_packet(
    version: u32,
    dcid: &[u8],
    tls_client_hello_handshake: &[u8],
) -> Option<Vec<u8>> {
    build_test_quic_initial_packet_at_offset(version, dcid, 1, 0, tls_client_hello_handshake)
}

/// Собирает зашифрованный `QUIC v1`/`v2` Initial-пакет с CRYPTO-фреймом на заданном `crypto_offset` и `pn`
/// (для тестирования многопакетного PQC `X25519MLKEM768` QUIC Initial).
/// Генерирует валидный зашифрованный `QUIC v1/v2 Server Initial` пакет (ключ `"server in"` от `client_initial_dcid`)
/// для unit-тестов двусторонней QUIC-инспекции.
#[must_use]
pub fn build_test_quic_server_initial_packet(
    version: u32,
    client_initial_dcid: &[u8],
    pn: u16,
    crypto_offset: u64,
    crypto_fragment: &[u8],
) -> Option<Vec<u8>> {
    build_test_quic_initial_packet_with_dir(
        version,
        client_initial_dcid,
        &[],
        "server in",
        pn,
        crypto_offset,
        crypto_fragment,
    )
}

#[must_use]
pub fn build_test_quic_initial_packet_at_offset(
    version: u32,
    dcid: &[u8],
    pn: u16,
    crypto_offset: u64,
    crypto_fragment: &[u8],
) -> Option<Vec<u8>> {
    build_test_quic_initial_packet_with_dir(
        version,
        dcid,
        dcid,
        "client in",
        pn,
        crypto_offset,
        crypto_fragment,
    )
}

fn build_test_quic_initial_packet_with_dir(
    version: u32,
    key_dcid: &[u8],
    wire_dcid: &[u8],
    dir_label: &str,
    pn: u16,
    crypto_offset: u64,
    crypto_fragment: &[u8],
) -> Option<Vec<u8>> {
    let (first_base, salt, lbl_key, lbl_iv, lbl_hp) = match version {
        QUIC_VERSION_1 => (
            0xC1u8,
            &QUIC_V1_INITIAL_SALT,
            "quic key",
            "quic iv",
            "quic hp",
        ),
        QUIC_VERSION_2 => (
            0xD1u8,
            &QUIC_V2_INITIAL_SALT,
            "quicv2 key",
            "quicv2 iv",
            "quicv2 hp",
        ),
        _ => return None,
    };
    let (key, iv, hp) =
        derive_quic_initial_keys(key_dcid, salt, dir_label, lbl_key, lbl_iv, lbl_hp)?;

    // CRYPTO frame: type=0x06, offset=varint, len=varint, data
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    encode_quic_varint(&mut plaintext, crypto_offset);
    encode_quic_varint(&mut plaintext, crypto_fragment.len() as u64);
    plaintext.extend_from_slice(crypto_fragment);
    // Дополняем PADDING (0x00) минимум до 32 байт, чтобы sample (pn_offset+4..+20) гарантированно поместился
    if plaintext.len() < 32 {
        plaintext.resize(32, 0);
    }

    let total_protected_len = 2 + plaintext.len() + 16;

    let mut header = Vec::new();
    header.push(first_base);
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(wire_dcid.len()).ok()?);
    header.extend_from_slice(wire_dcid);
    header.push(0); // scid len
    header.push(0); // token len
    encode_quic_varint(&mut header, total_protected_len as u64);
    let pn_offset = header.len();
    header.extend_from_slice(&pn.to_be_bytes());

    let mut nonce_bytes = iv;
    let pn_be = u64::from(pn).to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let mut in_out = plaintext;
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header),
            &mut in_out,
        )
        .ok()?;

    let mut packet = header;
    packet.extend_from_slice(&in_out);

    let sample_start = pn_offset + 4;
    let mask = aes128_ecb_hp_mask(&hp, &packet[sample_start..sample_start + 16])?;
    packet[0] ^= mask[0] & 0x0F;
    packet[pn_offset] ^= mask[1];
    packet[pn_offset + 1] ^= mask[2];

    Some(packet)
}

struct ExactLen(usize);
impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &aws_lc_rs::hkdf::Prk, label: &str, out: &mut [u8]) -> Option<()> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full_label.len());
    info.extend_from_slice(&(u16::try_from(out.len()).ok()?).to_be_bytes());
    info.push(u8::try_from(full_label.len()).ok()?);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context
    let slices = [info.as_slice()];
    let okm = prk.expand(&slices, ExactLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn derive_quic_initial_keys(
    dcid: &[u8],
    salt: &[u8; 20],
    dir_label: &str,
    lbl_key: &str,
    lbl_iv: &str,
    lbl_hp: &str,
) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let initial_secret = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let mut dir_in = [0u8; 32];
    hkdf_expand_label(&initial_secret, dir_label, &mut dir_in)?;
    let dir_prk = aws_lc_rs::hkdf::Prk::new_less_safe(HKDF_SHA256, &dir_in);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&dir_prk, lbl_key, &mut key)?;
    hkdf_expand_label(&dir_prk, lbl_iv, &mut iv)?;
    hkdf_expand_label(&dir_prk, lbl_hp, &mut hp)?;
    Some((key, iv, hp))
}

fn aes128_ecb_hp_mask(hp_key: &[u8; 16], sample: &[u8]) -> Option<[u8; 5]> {
    if sample.len() != 16 {
        return None;
    }
    let unbound = UnboundCipherKey::new(&AES_128, hp_key).ok()?;
    let enc = PaddedBlockEncryptingKey::ecb_pkcs7(unbound).ok()?;
    let mut buf = sample.to_vec();
    enc.encrypt(&mut buf).ok()?;
    if buf.len() < 5 {
        return None;
    }
    Some([buf[0], buf[1], buf[2], buf[3], buf[4]])
}

fn extract_quic_crypto_chunks(plaintext: &[u8]) -> Option<Vec<(usize, Vec<u8>)>> {
    let mut chunks: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let ftype = plaintext[pos];
        pos += 1;
        match ftype {
            0x00 | 0x01 => continue, // PADDING | PING
            0x02 | 0x03 => {
                // ACK / ACK_ECN (RFC 9000 §19.3): 4 varints + 2*ack_range_count varints (+ 3 ECN varints)
                let (_, u1) = decode_quic_varint(&plaintext[pos..])?;
                pos += u1;
                let (_, u2) = decode_quic_varint(&plaintext[pos..])?;
                pos += u2;
                let (ack_range_count, u3) = decode_quic_varint(&plaintext[pos..])?;
                pos += u3;
                let (_, u4) = decode_quic_varint(&plaintext[pos..])?;
                pos += u4;
                let ranges = usize::try_from(ack_range_count).ok()?;
                if ranges > 128 {
                    return None;
                }
                for _ in 0..ranges {
                    let (_, ug) = decode_quic_varint(&plaintext[pos..])?;
                    pos += ug;
                    let (_, ur) = decode_quic_varint(&plaintext[pos..])?;
                    pos += ur;
                }
                if ftype == 0x03 {
                    for _ in 0..3 {
                        let (_, ue) = decode_quic_varint(&plaintext[pos..])?;
                        pos += ue;
                    }
                }
            }
            0x06 => {
                // CRYPTO frame
                let (offset, u1) = decode_quic_varint(&plaintext[pos..])?;
                pos += u1;
                let (len, u2) = decode_quic_varint(&plaintext[pos..])?;
                pos += u2;
                let off_u = usize::try_from(offset).ok()?;
                let len_u = usize::try_from(len).ok()?;
                if off_u > 16_384 || len_u > 16_384 || pos.checked_add(len_u)? > plaintext.len() {
                    return None;
                }
                chunks.push((off_u, plaintext[pos..pos + len_u].to_vec()));
                pos += len_u;
            }
            _ => break,
        }
    }
    Some(chunks)
}

fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    match first >> 6 {
        0 => Some((u64::from(first & 0x3F), 1)),
        1 if buf.len() >= 2 => Some((u64::from(u16::from_be_bytes([first & 0x3F, buf[1]])), 2)),
        2 if buf.len() >= 4 => Some((
            u64::from(u32::from_be_bytes([first & 0x3F, buf[1], buf[2], buf[3]])),
            4,
        )),
        3 if buf.len() >= 8 => Some((
            u64::from_be_bytes([
                first & 0x3F,
                buf[1],
                buf[2],
                buf[3],
                buf[4],
                buf[5],
                buf[6],
                buf[7],
            ]),
            8,
        )),
        _ => None,
    }
}

fn encode_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        let enc = (v as u16) | 0x4000;
        out.extend_from_slice(&enc.to_be_bytes());
    } else {
        let enc = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&enc.to_be_bytes());
    }
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]])).min(data.len() - 2);
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = data[pos];
        let name_len = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0x00
            && name_len > 0
            && name_len <= 253
            && let Ok(s) = std::str::from_utf8(&data[pos..pos + name_len])
        {
            return Some(s.to_ascii_lowercase());
        }
        pos += name_len;
    }
    None
}

fn parse_alpn_extension(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if data.len() < 2 {
        return out;
    }
    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]])).min(data.len() - 2);
    let mut pos = 2usize;
    let end = 2 + list_len;
    while pos < end {
        let plen = usize::from(data[pos]);
        pos += 1;
        if plen == 0 || pos + plen > end {
            break;
        }
        if let Ok(proto) = std::str::from_utf8(&data[pos..pos + plen]) {
            out.push(proto.to_owned());
        }
        pos += plen;
    }
    out
}

fn compute_ja4(
    transport: HandshakeTransport,
    version: u16,
    has_sni: bool,
    ciphers: &[u16],
    extensions: &[u16],
    alpns: &[String],
    sig_algs: &[u16],
) -> String {
    let proto_ch = match transport {
        HandshakeTransport::TcpTls => 't',
        HandshakeTransport::Quic => 'q',
    };
    let ver_code = tls_version_ja4_code(version);
    let sni_ch = if has_sni { 'd' } else { 'i' };
    let alpn_code = alpn_first_last(alpns.first().map(String::as_str));

    let mut sorted_cs = ciphers.to_vec();
    sorted_cs.sort_unstable();
    let cs_csv: String = sorted_cs
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let cs_hash = if cs_csv.is_empty() {
        "000000000000".to_owned()
    } else {
        short_sha256_12(cs_csv.as_bytes())
    };

    let mut sorted_ext: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010)
        .collect();
    sorted_ext.sort_unstable();
    let ext_csv: String = sorted_ext
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv: String = sig_algs
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ext_sig_input = if sig_csv.is_empty() {
        ext_csv
    } else {
        format!("{ext_csv}_{sig_csv}")
    };
    let ext_hash = if ext_sig_input.is_empty() {
        "000000000000".to_owned()
    } else {
        short_sha256_12(ext_sig_input.as_bytes())
    };

    format!(
        "{proto_ch}{ver_code}{sni_ch}{:02}{:02}{alpn_code}_{cs_hash}_{ext_hash}",
        ciphers.len().min(99),
        extensions.len().min(99)
    )
}

const fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

const fn tls_version_ja4_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

fn alpn_first_last(alpn: Option<&str>) -> String {
    let Some(s) = alpn else {
        return "00".to_owned();
    };
    let b = s.as_bytes();
    if b.is_empty() {
        return "00".to_owned();
    }
    let first = if b[0].is_ascii_alphanumeric() {
        char::from(b[0])
    } else {
        '0'
    };
    let last = if b[b.len() - 1].is_ascii_alphanumeric() {
        char::from(b[b.len() - 1])
    } else {
        '0'
    };
    format!("{first}{last}")
}

fn short_sha256_12(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    let h = hex::encode(d.as_ref());
    h[..12].to_owned()
}
