//! Ограниченный по памяти и глубине safe-Rust парсер RFC 8949 CBOR / COSE_Key / WebAuthn `attestationObject`
//! (W3C WebAuthn Level 3, CTAP 2.1 `ES256`/`EdDSA` и CTAP 2.3 `ML-DSA-65` `-49`, без внешних CBOR-крейтов).

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, ML_DSA_65, ML_DSA_65_SIGNING, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use firewall_crypto::{
    extract_p256_spki_uncompressed_point, validate_sec1_uncompressed_p256_point,
    verify_x509_chain_to_trusted_roots,
};
use picky_asn1_x509::{Certificate, ExtensionView, PublicKey, oids};

use crate::auth::{COSE_ALG_ML_DSA_65, WebAuthnAlgorithm, WebAuthnCredential};

/// Максимально допустимый размер CBOR `attestationObject` (16 КиБ).
pub const MAX_ATTESTATION_OBJECT_BYTES: usize = 16_384;
/// Максимально допустимая глубина вложенности CBOR-структур.
const MAX_CBOR_DEPTH: usize = 6;
/// Максимально допустимое число элементов в одном CBOR-массиве или карте.
const MAX_CBOR_ITEMS: usize = 64;
/// OID расширения FIDO `id-fido-gen-ce-aaguid` (`1.3.6.1.4.1.45724.1.1.4`).
const OID_FIDO_GEN_CE_AAGUID: &str = "1.3.6.1.4.1.45724.1.1.4";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    Unsigned(u64),
    Negative(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Simple(u8),
}

impl CborValue {
    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(u) => i64::try_from(*u).ok(),
            Self::Negative(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            Self::Map(m) => Some(m.as_slice()),
            _ => None,
        }
    }
}

fn map_get_text<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, CborValue::Text(s) if s == key))
        .map(|(_, v)| v)
}

fn map_get_int(entries: &[(CborValue, CborValue)], key: i64) -> Option<&CborValue> {
    entries
        .iter()
        .find(|(k, _)| k.as_i64() == Some(key))
        .map(|(_, v)| v)
}

fn read_cbor_uint(data: &[u8], pos: &mut usize, add_info: u8) -> Result<u64, String> {
    match add_info {
        0..=23 => Ok(u64::from(add_info)),
        24 => {
            let b = *data
                .get(*pos)
                .ok_or_else(|| "усечённый 1-байтовый аргумент CBOR".to_owned())?;
            *pos += 1;
            Ok(u64::from(b))
        }
        25 => {
            let slice = data
                .get(*pos..*pos + 2)
                .ok_or_else(|| "усечённый 2-байтовый аргумент CBOR".to_owned())?;
            *pos += 2;
            Ok(u64::from(u16::from_be_bytes([slice[0], slice[1]])))
        }
        26 => {
            let slice = data
                .get(*pos..*pos + 4)
                .ok_or_else(|| "усечённый 4-байтовый аргумент CBOR".to_owned())?;
            *pos += 4;
            Ok(u64::from(u32::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3],
            ])))
        }
        27 => {
            let slice = data
                .get(*pos..*pos + 8)
                .ok_or_else(|| "усечённый 8-байтовый аргумент CBOR".to_owned())?;
            *pos += 8;
            Ok(u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]))
        }
        _ => Err("неподдерживаемая длина CBOR (indefinite/reserved запрещены)".to_owned()),
    }
}

fn decode_cbor_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<CborValue, String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("превышена максимальная глубина вложенности CBOR".to_owned());
    }
    let head = *data
        .get(*pos)
        .ok_or_else(|| "неожиданный конец CBOR-потока".to_owned())?;
    *pos += 1;
    let major = head >> 5;
    let add_info = head & 0x1F;

    match major {
        0 => Ok(CborValue::Unsigned(read_cbor_uint(data, pos, add_info)?)),
        1 => {
            let v = read_cbor_uint(data, pos, add_info)?;
            Ok(CborValue::Negative(-1i128 - i128::from(v)))
        }
        2 => {
            let len_u64 = read_cbor_uint(data, pos, add_info)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| "переполнение длины CBOR byte string".to_owned())?;
            if len > MAX_ATTESTATION_OBJECT_BYTES {
                return Err("CBOR byte string превышает лимит размера".to_owned());
            }
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "переполнение смещения CBOR".to_owned())?;
            let slice = data
                .get(*pos..end)
                .ok_or_else(|| "усечённый CBOR byte string".to_owned())?;
            *pos = end;
            Ok(CborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len_u64 = read_cbor_uint(data, pos, add_info)?;
            let len = usize::try_from(len_u64)
                .map_err(|_| "переполнение длины CBOR text string".to_owned())?;
            if len > MAX_ATTESTATION_OBJECT_BYTES {
                return Err("CBOR text string превышает лимит размера".to_owned());
            }
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "переполнение смещения CBOR".to_owned())?;
            let slice = data
                .get(*pos..end)
                .ok_or_else(|| "усечённый CBOR text string".to_owned())?;
            *pos = end;
            let s = std::str::from_utf8(slice)
                .map_err(|_| "невалидный UTF-8 в CBOR text string".to_owned())?;
            Ok(CborValue::Text(s.to_owned()))
        }
        4 => {
            let count_u64 = read_cbor_uint(data, pos, add_info)?;
            let count = usize::try_from(count_u64)
                .map_err(|_| "переполнение длины CBOR array".to_owned())?;
            if count > MAX_CBOR_ITEMS {
                return Err("CBOR array превышает лимит элементов".to_owned());
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(decode_cbor_item(data, pos, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let count_u64 = read_cbor_uint(data, pos, add_info)?;
            let count =
                usize::try_from(count_u64).map_err(|_| "переполнение длины CBOR map".to_owned())?;
            if count > MAX_CBOR_ITEMS {
                return Err("CBOR map превышает лимит элементов".to_owned());
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let k = decode_cbor_item(data, pos, depth + 1)?;
                let v = decode_cbor_item(data, pos, depth + 1)?;
                if entries.iter().any(|(ek, _)| ek == &k) {
                    return Err("обнаружен дубликат ключа в CBOR map".to_owned());
                }
                entries.push((k, v));
            }
            Ok(CborValue::Map(entries))
        }
        7 => match add_info {
            20..=23 => Ok(CborValue::Simple(add_info)),
            _ => Err("неподдерживаемый simple/float элемент CBOR".to_owned()),
        },
        _ => Err("неподдерживаемый major-тип CBOR (теги запрещены)".to_owned()),
    }
}

/// Результат успешной криптографической проверки WebAuthn `attestationObject`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAttestation {
    pub credential: WebAuthnCredential,
    pub rp_id_hash: [u8; 32],
    pub fmt: String,
}

fn verify_signature_by_alg(
    alg: WebAuthnAlgorithm,
    pub_key: &[u8],
    signed_data: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    let ok = match alg {
        WebAuthnAlgorithm::Es256 => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pub_key).verify(signed_data, sig)
        }
        WebAuthnAlgorithm::EdDsa => {
            UnparsedPublicKey::new(&ED25519, pub_key).verify(signed_data, sig)
        }
        WebAuthnAlgorithm::MlDsa65 => {
            if sig.len() != ML_DSA_65_SIGNING.signature_len() {
                return Err("неверная длина подписи ML-DSA-65 в attestation".to_owned());
            }
            UnparsedPublicKey::new(&ML_DSA_65, pub_key).verify(signed_data, sig)
        }
    };
    ok.map_err(|_| "криптографическая подпись WebAuthn attestation недействительна".to_owned())
}

fn parse_cose_key(
    cose_entries: &[(CborValue, CborValue)],
    allow_ml_dsa65: bool,
) -> Result<(WebAuthnAlgorithm, i64, Vec<u8>), String> {
    let kty = map_get_int(cose_entries, 1)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| "в COSE_Key отсутствует kty (1)".to_owned())?;
    let alg = map_get_int(cose_entries, 3)
        .and_then(CborValue::as_i64)
        .ok_or_else(|| "в COSE_Key отсутствует alg (3)".to_owned())?;

    match alg {
        -7 => {
            // ES256: kty=2 (EC2), crv(-1)=1 (P-256), x(-2)=32B, y(-3)=32B
            let crv = map_get_int(cose_entries, -1).and_then(CborValue::as_i64);
            let x = map_get_int(cose_entries, -2).and_then(CborValue::as_bytes);
            let y = map_get_int(cose_entries, -3).and_then(CborValue::as_bytes);
            if kty != 2 || crv != Some(1) {
                return Err("COSE_Key ES256 обязан иметь kty=2 и crv=1 (P-256)".to_owned());
            }
            let (Some(xb), Some(yb)) = (x, y) else {
                return Err("в COSE_Key ES256 отсутствуют координаты x/y".to_owned());
            };
            if xb.len() != 32 || yb.len() != 32 {
                return Err(
                    "в COSE_Key ES256 координаты x/y обязаны иметь длину 32 байта".to_owned(),
                );
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(xb);
            sec1.extend_from_slice(yb);
            validate_sec1_uncompressed_p256_point(&sec1)
                .map_err(|e| format!("COSE_Key ES256 вне кривой P-256: {e}"))?;
            Ok((WebAuthnAlgorithm::Es256, -7, sec1))
        }
        -8 => {
            // EdDSA: kty=1 (OKP), crv(-1)=6 (Ed25519), x(-2)=32B
            let crv = map_get_int(cose_entries, -1).and_then(CborValue::as_i64);
            let x = map_get_int(cose_entries, -2).and_then(CborValue::as_bytes);
            if kty != 1 || crv != Some(6) {
                return Err("COSE_Key EdDSA обязан иметь kty=1 и crv=6 (Ed25519)".to_owned());
            }
            let Some(xb) = x else {
                return Err("в COSE_Key EdDSA отсутствует координата x".to_owned());
            };
            if xb.len() != 32 || xb.iter().all(|&b| b == 0) {
                return Err("невалидный открытый ключ Ed25519 в COSE_Key".to_owned());
            }
            Ok((WebAuthnAlgorithm::EdDsa, -8, xb.to_vec()))
        }
        alg_id if alg_id == i64::from(COSE_ALG_ML_DSA_65) => {
            if !allow_ml_dsa65 {
                return Err(
                    "регистрация CTAP 2.3 ML-DSA-65 (-49) отключена политикой ctap23_mldsa65_enabled"
                        .to_owned(),
                );
            }
            // COSE AKP (kty=7, pub=-1) или совместимый OKP (kty=1, x=-2)
            let pub_bytes = if kty == 7 {
                map_get_int(cose_entries, -1).and_then(CborValue::as_bytes)
            } else if kty == 1 {
                map_get_int(cose_entries, -2).and_then(CborValue::as_bytes)
            } else {
                None
            };
            let Some(pb) = pub_bytes else {
                return Err("в COSE_Key ML-DSA-65 отсутствует публичный ключ".to_owned());
            };
            let want_len = ML_DSA_65_SIGNING.public_key_len();
            if pb.len() != want_len || pb.iter().all(|&b| b == 0) {
                return Err(format!(
                    "невалидный размер публичного ключа ML-DSA-65 в COSE_Key (ожидалось {want_len})"
                ));
            }
            Ok((
                WebAuthnAlgorithm::MlDsa65,
                i64::from(COSE_ALG_ML_DSA_65),
                pb.to_vec(),
            ))
        }
        other => Err(format!("неподдерживаемый COSE алгоритм ключа: {other}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_packed_x5c_attestation(
    x5c_chain: &[&[u8]],
    att_alg: i64,
    att_sig: &[u8],
    signed_data: &[u8],
    expected_aaguid: &[u8; 16],
    trusted_roots_der: &[Vec<u8>],
    allowed_aaguids_nonempty: bool,
    allow_ml_dsa65: bool,
    now_unix: Option<u64>,
) -> Result<(), String> {
    if x5c_chain.is_empty() || x5c_chain.len() > 5 {
        return Err("некорректная длина цепочки сертификатов аттестации x5c (1..=5)".to_owned());
    }
    if allowed_aaguids_nonempty && trusted_roots_der.is_empty() {
        return Err(
            "packed x5c при настроенном allowed_aaguids требует доверенные корневые CA (trusted_attestation_roots / FIDO MDS)"
                .to_owned(),
        );
    }
    let leaf_der = x5c_chain[0];
    if leaf_der.is_empty() || leaf_der.len() > MAX_ATTESTATION_OBJECT_BYTES {
        return Err("некорректный размер сертификата аттестации x5c".to_owned());
    }
    // Проверяем полную цепочку X.509: запрет self-signed leaf (issuer == subject), запрет CA=true на leaf,
    // срок действия notBefore/notAfter на всех звеньях и криптографическое восхождение к trusted_roots_der.
    verify_x509_chain_to_trusted_roots(x5c_chain, trusted_roots_der, now_unix)
        .map_err(|e| format!("проверка цепочки X.509 аттестации x5c: {e}"))?;

    let cert: Certificate = picky_asn1_der::from_bytes(leaf_der)
        .map_err(|e| format!("невалидный DER сертификата аттестации x5c: {e}"))?;
    if cert.basic_constraints().and_then(|bc| bc.ca()) == Some(true) {
        return Err(
            "сертификат аттестации x5c[0] не может иметь BasicConstraints CA=true".to_owned(),
        );
    }

    // Если в x5c[0] присутствует расширение id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4),
    // сверяем его с AAGUID из authData (требование W3C WebAuthn §8.2).
    // При непустом allowed_aaguids требуем обязательное наличие расширения id-fido-gen-ce-aaguid!
    let mut matched_fido_aaguid_ext = false;
    for ext in &cert.tbs_certificate.extensions.0.0 {
        let oid_str: String = (&ext.extn_id().0).into();
        if oid_str == OID_FIDO_GEN_CE_AAGUID {
            if let ExtensionView::Generic(oct) = ext.extn_value() {
                let raw = oct.0.as_slice();
                if raw.len() != 18 || raw[0] != 0x04 || raw[1] != 0x10 {
                    return Err("некорректное расширение id-fido-gen-ce-aaguid в x5c[0]".to_owned());
                }
                if &raw[2..18] != expected_aaguid {
                    return Err(
                        "AAGUID в authData не совпадает с расширением id-fido-gen-ce-aaguid в x5c[0]"
                            .to_owned(),
                    );
                }
                matched_fido_aaguid_ext = true;
            }
        }
    }
    if allowed_aaguids_nonempty && !matched_fido_aaguid_ext {
        return Err(
            "при настроенном allowed_aaguids сертификат x5c[0] обязан содержать расширение id-fido-gen-ce-aaguid"
                .to_owned(),
        );
    }

    match att_alg {
        -7 => {
            let pub_pt =
                extract_p256_spki_uncompressed_point(&cert.tbs_certificate.subject_public_key_info)
                    .map_err(|e| format!("SPKI сертификата аттестации x5c[0]: {e}"))?;
            verify_signature_by_alg(WebAuthnAlgorithm::Es256, pub_pt, signed_data, att_sig)
        }
        -8 => {
            if !cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .is_a(oids::ed25519())
            {
                return Err("x5c[0] обязан иметь алгоритм SPKI Ed25519 для alg=-8".to_owned());
            }
            let PublicKey::Ed(bs) = &cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
            else {
                return Err("x5c[0] не содержит Ed25519 SPKI для alg=-8".to_owned());
            };
            if bs.0.get_num_bits() != 32 * 8 || bs.0.get_num_unused_bits() != 0 {
                return Err("некорректный Ed25519 BIT STRING в x5c[0]".to_owned());
            }
            verify_signature_by_alg(
                WebAuthnAlgorithm::EdDsa,
                bs.0.payload_view(),
                signed_data,
                att_sig,
            )
        }
        alg_id if alg_id == i64::from(COSE_ALG_ML_DSA_65) => {
            if !allow_ml_dsa65 {
                return Err(
                    "packed x5c с алгоритмом ML-DSA-65 (-49) отключён политикой ctap23_mldsa65_enabled"
                        .to_owned(),
                );
            }
            let spki = &cert.tbs_certificate.subject_public_key_info;
            if !spki.algorithm.is_a(oids::id_mldsa_65()) {
                return Err("x5c[0] обязан иметь алгоритм SPKI id-ml-dsa-65 для alg=-49".to_owned());
            }
            let PublicKey::Mldsa(bs) = &spki.subject_public_key else {
                return Err("x5c[0] не содержит ML-DSA-65 SPKI для alg=-49".to_owned());
            };
            if bs.0.get_num_unused_bits() != 0
                || bs.0.payload_view().len() != ML_DSA_65_SIGNING.public_key_len()
            {
                return Err("некорректный ML-DSA-65 BIT STRING в x5c[0]".to_owned());
            }
            verify_signature_by_alg(
                WebAuthnAlgorithm::MlDsa65,
                bs.0.payload_view(),
                signed_data,
                att_sig,
            )
        }
        other => Err(format!(
            "неподдерживаемый алгоритм подписи packed x5c аттестации: {other}"
        )),
    }
}

/// Разбирает и криптографически верифицирует WebAuthn `attestationObject` + `clientDataJSON`
/// (совместимая обёртка без внешних доверенных корней CA — для фаззеров и self/none-аттестации).
pub fn parse_and_verify_attestation(
    attestation_object: &[u8],
    client_data_json: &[u8],
    allowed_aaguids: &[[u8; 16]],
    allow_ml_dsa65: bool,
) -> Result<ParsedAttestation, String> {
    parse_and_verify_attestation_with_roots(
        attestation_object,
        client_data_json,
        allowed_aaguids,
        &[],
        allow_ml_dsa65,
        None,
    )
}

/// Разбирает и криптографически верифицирует WebAuthn `attestationObject` + `clientDataJSON`:
/// - целостность CBOR без дубликатов ключей и indefinite lengths;
/// - флаги `authData` (`UP=1`, `UV=1`, `AT=1`, `BE=0 && BS=0` аппаратный неэкспортируемый ключ);
/// - извлечение `aaguid`, `credential_id` и `COSE_Key` (`ES256` с проверкой точки на P-256, `EdDSA`, `ML-DSA-65`);
/// - криптографическую аттестацию (`packed` full `x5c` с проверкой полной цепочки X.509 до `trusted_roots_der`
///   и срока действия `now_unix`, либо self-attestation; запрет `none`/self при непустом `allowed_aaguids`).
pub fn parse_and_verify_attestation_with_roots(
    attestation_object: &[u8],
    client_data_json: &[u8],
    allowed_aaguids: &[[u8; 16]],
    trusted_roots_der: &[Vec<u8>],
    allow_ml_dsa65: bool,
    now_unix: Option<u64>,
) -> Result<ParsedAttestation, String> {
    if attestation_object.is_empty() || attestation_object.len() > MAX_ATTESTATION_OBJECT_BYTES {
        return Err("недопустимый размер attestationObject".to_owned());
    }
    let mut pos = 0usize;
    let root = decode_cbor_item(attestation_object, &mut pos, 0)?;
    if pos != attestation_object.len() {
        return Err("лишние хвостовые байты после CBOR attestationObject".to_owned());
    }
    let root_map = root
        .as_map()
        .ok_or_else(|| "attestationObject обязан быть CBOR-картой".to_owned())?;

    let fmt = map_get_text(root_map, "fmt")
        .and_then(CborValue::as_text)
        .ok_or_else(|| "в attestationObject отсутствует поле fmt".to_owned())?
        .to_owned();
    let auth_data = map_get_text(root_map, "authData")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| "в attestationObject отсутствует поле authData".to_owned())?;
    let att_stmt = map_get_text(root_map, "attStmt")
        .and_then(CborValue::as_map)
        .ok_or_else(|| "в attestationObject отсутствует карта attStmt".to_owned())?;

    if auth_data.len() < 55 {
        return Err("усечённый authData в attestationObject (< 55 байт)".to_owned());
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[..32]);

    let flags = auth_data[32];
    let up = (flags & 0x01) != 0;
    let uv = (flags & 0x04) != 0;
    let be = (flags & 0x08) != 0;
    let bs = (flags & 0x10) != 0;
    let at = (flags & 0x40) != 0;
    let ed = (flags & 0x80) != 0;
    if !up || !uv || !at || be || bs {
        return Err(
            "флаги authData не соответствуют требованиям (требуются UP=1, UV=1, AT=1, BE=0, BS=0)"
                .to_owned(),
        );
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);

    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_id_len == 0 || cred_id_len > 512 {
        return Err("недопустимая длина credentialId в authData".to_owned());
    }
    let cose_start = 55usize
        .checked_add(cred_id_len)
        .ok_or_else(|| "переполнение смещения COSE_Key".to_owned())?;
    if cose_start >= auth_data.len() {
        return Err("усечённый credentialId или отсутствует COSE_Key в authData".to_owned());
    }
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(&auth_data[55..cose_start]);

    let mut cose_pos = cose_start;
    let cose_val = decode_cbor_item(auth_data, &mut cose_pos, 0)?;
    if ed {
        let ext_val = decode_cbor_item(auth_data, &mut cose_pos, 0)?;
        if ext_val.as_map().is_none() {
            return Err("расширения authData (ED=1) обязаны быть CBOR-картой".to_owned());
        }
    }
    if cose_pos != auth_data.len() {
        return Err("обнаружены лишние хвостовые байты в authData".to_owned());
    }
    let cose_entries = cose_val
        .as_map()
        .ok_or_else(|| "COSE_Key обязан быть CBOR-картой".to_owned())?;
    let (algorithm, cose_alg_id, public_key_bytes) = parse_cose_key(cose_entries, allow_ml_dsa65)?;

    let client_data_hash = digest::digest(&digest::SHA256, client_data_json);
    let mut signed_data = Vec::with_capacity(auth_data.len() + 32);
    signed_data.extend_from_slice(auth_data);
    signed_data.extend_from_slice(client_data_hash.as_ref());

    match fmt.as_str() {
        "packed" => {
            let att_alg = map_get_text(att_stmt, "alg")
                .and_then(CborValue::as_i64)
                .ok_or_else(|| "в packed attStmt отсутствует alg".to_owned())?;
            let att_sig = map_get_text(att_stmt, "sig")
                .and_then(CborValue::as_bytes)
                .ok_or_else(|| "в packed attStmt отсутствует sig".to_owned())?;
            if let Some(x5c_val) = map_get_text(att_stmt, "x5c") {
                let chain = x5c_val
                    .as_array()
                    .ok_or_else(|| "packed attStmt.x5c обязан быть CBOR-массивом".to_owned())?;
                if chain.is_empty() || chain.len() > 5 {
                    return Err(
                        "packed attStmt.x5c обязан содержать от 1 до 5 DER-сертификатов".to_owned(),
                    );
                }
                let mut chain_slices = Vec::with_capacity(chain.len());
                for item in chain {
                    let der = item.as_bytes().ok_or_else(|| {
                        "элемент packed attStmt.x5c не является byte string".to_owned()
                    })?;
                    chain_slices.push(der);
                }
                verify_packed_x5c_attestation(
                    &chain_slices,
                    att_alg,
                    att_sig,
                    &signed_data,
                    &aaguid,
                    trusted_roots_der,
                    !allowed_aaguids.is_empty(),
                    allow_ml_dsa65,
                    now_unix,
                )?;
            } else {
                // Self Attestation (W3C WebAuthn §8.2): aaguid обязан быть нулевым и не может
                // удовлетворять allowlist аппаратных AAGUID!
                if !allowed_aaguids.is_empty() {
                    return Err(
                        "packed self-attestation (без x5c) запрещён при настроенном allowed_aaguids"
                            .to_owned(),
                    );
                }
                if aaguid != [0u8; 16] {
                    return Err(
                        "packed self-attestation обязан иметь нулевой AAGUID (подмена AAGUID запрещена)"
                            .to_owned(),
                    );
                }
                if att_alg != cose_alg_id {
                    return Err(
                        "алгоритм packed self-attestation не совпадает с COSE_Key".to_owned()
                    );
                }
                verify_signature_by_alg(algorithm, &public_key_bytes, &signed_data, att_sig)?;
            }
        }
        "none" => {
            if !allowed_aaguids.is_empty() {
                return Err(
                    "attestation fmt='none' запрещён при настроенном белом списке allowed_aaguids"
                        .to_owned(),
                );
            }
            if !att_stmt.is_empty() {
                return Err("attestation fmt='none' обязан иметь пустой attStmt".to_owned());
            }
            if aaguid != [0u8; 16] {
                return Err("attestation fmt='none' не может объявлять ненулевой AAGUID".to_owned());
            }
        }
        other => {
            return Err(format!(
                "неподдерживаемый формат WebAuthn attestation: '{other}'"
            ));
        }
    }

    if !allowed_aaguids.is_empty() && !allowed_aaguids.contains(&aaguid) {
        return Err("AAGUID аппаратного ключа не входит в разрешённый список".to_owned());
    }

    Ok(ParsedAttestation {
        credential: WebAuthnCredential {
            credential_id_b64: cred_id_b64,
            algorithm,
            public_key_bytes,
            aaguid,
            sign_count,
        },
        rp_id_hash,
        fmt,
    })
}

/// Вспомогательный минимальный CBOR-кодировщик (для юнит-тестов и генерации тестовых `attestationObject`).
#[cfg(test)]
pub(crate) mod test_cbor_enc {
    pub(crate) fn encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
        let m = major << 5;
        if val <= 23 {
            out.push(m | (val as u8));
        } else if val <= u64::from(u8::MAX) {
            out.push(m | 24);
            out.push(val as u8);
        } else if val <= u64::from(u16::MAX) {
            out.push(m | 25);
            out.extend_from_slice(&(val as u16).to_be_bytes());
        } else if val <= u64::from(u32::MAX) {
            out.push(m | 26);
            out.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            out.push(m | 27);
            out.extend_from_slice(&val.to_be_bytes());
        }
    }

    pub(crate) fn encode_int(out: &mut Vec<u8>, v: i64) {
        if v >= 0 {
            encode_head(out, 0, v as u64);
        } else {
            encode_head(out, 1, (-1 - v) as u64);
        }
    }

    pub(crate) fn encode_bytes(out: &mut Vec<u8>, b: &[u8]) {
        encode_head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }

    pub(crate) fn encode_text(out: &mut Vec<u8>, s: &str) {
        encode_head(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
}
