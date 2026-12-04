//! Гибридная схема подписи и верификации `Ed25519 + ML-DSA-65` поверх JCS-канонизированных конвертов.
//!
//! Обязательный инвариант безопасности: подпись проверяется над сырыми байтами конверта **до**
//! вызова десериализации полезной нагрузки (`verify_before_parse`), а дайджест составного
//! открытого ключа привязывается к домену подписи (`FW-HYBRID-SIG-V2`).

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::jcs;

/// Длина открытого ключа Ed25519 в байтах.
pub const ED25519_PUBKEY_LEN: usize = 32;
/// Длина подписи Ed25519 в байтах.
pub const ED25519_SIG_LEN: usize = 64;
/// Максимальный допустимый размер сериализованного подписанного конверта (8 МиБ).
pub const MAX_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;
/// Максимальный размер закодированного Base64-заголовка конверта (256 КиБ).
const MAX_HEADER_B64_LEN: usize = 256 * 1024;

/// Разделители доменов подписи для предотвращения атак перекрёстного подсовывания конвертов.
pub const DOMAIN_REVISION_V1: &str = "FW-REVISION-V1";
pub const DOMAIN_REVOCATION_V1: &str = "FW-REVOCATION-V1";
pub const DOMAIN_RESTORE_BUNDLE_V1: &str = "FW-RESTORE-BUNDLE-V1";
pub const DOMAIN_UPDATE_MANIFEST_V1: &str = "FW-UPDATE-MANIFEST-V1";
pub const DOMAIN_SLOT_INDEX_V1: &str = "FW-SLOT-INDEX-V1";
pub const DOMAIN_PENDING_BARRIER_V1: &str = "FW-PENDING-BARRIER-V1";

/// Публичный гибридный ключ проверки (`Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicKey {
    /// Кодированный в Base64 открытый ключ Ed25519 (32 байта).
    pub ed25519_b64: String,
    /// Кодированный в Base64 открытый ключ ML-DSA-65 (1952 байта).
    pub mldsa65_b64: String,
}

impl HybridPublicKey {
    /// Декодирует байты открытых ключей с проверкой длин.
    pub fn decode(&self) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        if self.ed25519_b64.len() > 64 {
            return Err(CryptoError::MalformedEnvelope(
                "превышена длина ed25519_b64".to_owned(),
            ));
        }
        let max_ml_b64 = ML_DSA_65_SIGNING.public_key_len().div_ceil(3) * 4 + 4;
        if self.mldsa65_b64.len() > max_ml_b64 {
            return Err(CryptoError::MalformedEnvelope(
                "превышена длина mldsa65_b64".to_owned(),
            ));
        }
        let ed = B64
            .decode(&self.ed25519_b64)
            .map_err(|e| CryptoError::MalformedEnvelope(format!("ed25519 pubkey base64: {e}")))?;
        let ml = B64
            .decode(&self.mldsa65_b64)
            .map_err(|e| CryptoError::MalformedEnvelope(format!("mldsa65 pubkey base64: {e}")))?;
        if ed.len() != ED25519_PUBKEY_LEN {
            return Err(CryptoError::MalformedEnvelope(format!(
                "некорректная длина публичного ключа Ed25519: {}",
                ed.len()
            )));
        }
        if ml.len() != ML_DSA_65_SIGNING.public_key_len() {
            return Err(CryptoError::MalformedEnvelope(format!(
                "некорректная длина публичного ключа ML-DSA-65: {}",
                ml.len()
            )));
        }
        Ok((ed, ml))
    }
}

/// Экспортируемый материал пары гибридных ключей в PKCS#8 DER (приватная часть защищена `Zeroizing`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridKeyMaterial {
    pub ed25519_pkcs8_b64: Zeroizing<String>,
    pub mldsa65_pkcs8_b64: Zeroizing<String>,
}

/// Ключевая пара устройства/выпуска для гибридного подписания `Ed25519 + ML-DSA-65`.
pub struct HybridKeyPair {
    ed25519: Ed25519KeyPair,
    mldsa65: PqdsaKeyPair,
}

impl HybridKeyPair {
    /// Генерирует новую гибридную пару ключей через криптостойкий RNG `aws-lc-rs`.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ed_doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| CryptoError::SigningFailed(format!("ed25519 keygen: {e}")))?;
        let ed25519 = Ed25519KeyPair::from_pkcs8(ed_doc.as_ref())
            .map_err(|e| CryptoError::SigningFailed(format!("ed25519 load: {e}")))?;
        let mldsa65 = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|e| CryptoError::SigningFailed(format!("mldsa65 keygen: {e}")))?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Восстанавливает гибридную пару ключей из сохранённого PKCS#8-материала.
    pub fn from_material(mat: &HybridKeyMaterial) -> Result<Self, CryptoError> {
        let ed_der = Zeroizing::new(
            B64.decode(mat.ed25519_pkcs8_b64.as_str())
                .map_err(|e| CryptoError::SigningFailed(format!("ed25519 pkcs8 b64: {e}")))?,
        );
        let ml_der = Zeroizing::new(
            B64.decode(mat.mldsa65_pkcs8_b64.as_str())
                .map_err(|e| CryptoError::SigningFailed(format!("mldsa65 pkcs8 b64: {e}")))?,
        );
        let ed25519 = Ed25519KeyPair::from_pkcs8(&ed_der)
            .map_err(|e| CryptoError::SigningFailed(format!("ed25519 pkcs8: {e}")))?;
        let mldsa65 = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &ml_der)
            .map_err(|e| CryptoError::SigningFailed(format!("mldsa65 pkcs8: {e}")))?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Экспортирует приватные ключи в затираемом буфере PKCS#8 Base64.
    pub fn export_material(&self) -> Result<HybridKeyMaterial, CryptoError> {
        let ed_doc = self
            .ed25519
            .to_pkcs8v1()
            .map_err(|e| CryptoError::SigningFailed(format!("ed25519 export: {e}")))?;
        let ml_doc = self
            .mldsa65
            .to_pkcs8v1()
            .map_err(|e| CryptoError::SigningFailed(format!("mldsa65 export: {e}")))?;
        Ok(HybridKeyMaterial {
            ed25519_pkcs8_b64: Zeroizing::new(B64.encode(ed_doc.as_ref())),
            mldsa65_pkcs8_b64: Zeroizing::new(B64.encode(ml_doc.as_ref())),
        })
    }

    /// Возвращает публичный гибридный ключ.
    #[must_use]
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519_b64: B64.encode(self.ed25519.public_key().as_ref()),
            mldsa65_b64: B64.encode(self.mldsa65.public_key().as_ref()),
        }
    }

    /// Подписывает заголовок и полезную нагрузку с канонизацией по RFC 8785 (JCS).
    pub fn sign_jcs<H: Serialize, P: Serialize>(
        &self,
        domain: &str,
        header: &H,
        payload: &P,
    ) -> Result<SignedJcsEnvelope, CryptoError> {
        let header_jcs = jcs::to_canonical_bytes(header)?;
        let payload_jcs = jcs::to_canonical_bytes(payload)?;
        let max_serialized_bytes = if domain == DOMAIN_RESTORE_BUNDLE_V1 {
            crate::backup_envelope::MAX_BACKUP_BYTES
        } else {
            MAX_ENVELOPE_BYTES
        };
        let estimated_envelope_bytes = header_jcs
            .len()
            .saturating_add(payload_jcs.len())
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(8192);
        if estimated_envelope_bytes > max_serialized_bytes {
            return Err(CryptoError::MalformedEnvelope(format!(
                "оценочный размер сериализованного конверта ({estimated_envelope_bytes}) превышает предел верификации {max_serialized_bytes}"
            )));
        }
        let signing_input = build_signing_input(
            domain,
            self.ed25519.public_key().as_ref(),
            self.mldsa65.public_key().as_ref(),
            &header_jcs,
            &payload_jcs,
        )?;

        let ed_sig = self.ed25519.sign(&signing_input);
        let mut ml_sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let ml_written = self
            .mldsa65
            .sign(&signing_input, &mut ml_sig)
            .map_err(|e| CryptoError::SigningFailed(format!("mldsa65 sign: {e}")))?;
        ml_sig.truncate(ml_written);

        Ok(SignedJcsEnvelope {
            domain: domain.to_owned(),
            header_jcs_b64: B64.encode(&header_jcs),
            payload_jcs_b64: B64.encode(&payload_jcs),
            ed25519_sig_b64: B64.encode(ed_sig.as_ref()),
            mldsa65_sig_b64: B64.encode(&ml_sig),
        })
    }
}

/// Подписанный гибридный конверт, где заголовок и payload хранятся как непрозрачный base64(JCS),
/// позволяющий проверить обе криптоподписи строго до парсинга структуры payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedJcsEnvelope {
    pub domain: String,
    pub header_jcs_b64: String,
    pub payload_jcs_b64: String,
    pub ed25519_sig_b64: String,
    pub mldsa65_sig_b64: String,
}

/// Проверенные, но ещё не распарсенные байты заголовка и полезной нагрузки (RFC 8785 JCS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEnvelopeBytes {
    pub header_jcs: Vec<u8>,
    pub payload_jcs: Vec<u8>,
}

/// Проверяет обе подписи (`Ed25519` и `ML-DSA-65`) на сыром сериализованном конверте **до**
/// десериализации структур заголовка и полезной нагрузки с лимитом `MAX_ENVELOPE_BYTES` (8 МиБ).
pub fn verify_envelope_bytes(
    raw_envelope_json: &[u8],
    expected_domain: &str,
    pubkey: &HybridPublicKey,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    verify_envelope_bytes_with_limit(
        raw_envelope_json,
        expected_domain,
        pubkey,
        MAX_ENVELOPE_BYTES,
    )
}

/// Проверяет обе подписи (`Ed25519` и `ML-DSA-65`) на сыром сериализованном конверте **до**
/// десериализации структур заголовка и полезной нагрузки с явно заданным предельным размером.
pub fn verify_envelope_bytes_with_limit(
    raw_envelope_json: &[u8],
    expected_domain: &str,
    pubkey: &HybridPublicKey,
    max_bytes: usize,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    if raw_envelope_json.len() > max_bytes {
        return Err(CryptoError::MalformedEnvelope(format!(
            "размер подписанного конверта {} превышает лимит {max_bytes}",
            raw_envelope_json.len()
        )));
    }
    let val = jcs::parse_strict_json_value(raw_envelope_json, 4)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("envelope outer json: {e}")))?;
    let env: SignedJcsEnvelope = serde_json::from_value(val)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("envelope outer struct: {e}")))?;
    verify_envelope_with_limit(&env, expected_domain, pubkey, max_bytes)
}

/// Проверяет обе подписи (`Ed25519` и `ML-DSA-65`) на уже декодированной внешней обёртке,
/// не приступая к парсингу `header_jcs` и `payload_jcs` до завершения криптопроверки.
pub fn verify_envelope(
    env: &SignedJcsEnvelope,
    expected_domain: &str,
    pubkey: &HybridPublicKey,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    verify_envelope_with_limit(env, expected_domain, pubkey, MAX_ENVELOPE_BYTES)
}

fn verify_envelope_with_limit(
    env: &SignedJcsEnvelope,
    expected_domain: &str,
    pubkey: &HybridPublicKey,
    max_bytes: usize,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    if env.domain != expected_domain {
        return Err(CryptoError::MalformedEnvelope(format!(
            "неверный домен подписи: ожидался '{expected_domain}', получен '{}'",
            env.domain
        )));
    }

    let max_ed_b64 = ED25519_SIG_LEN.div_ceil(3) * 4 + 4;
    let max_ml_b64 = ML_DSA_65_SIGNING.signature_len().div_ceil(3) * 4 + 4;
    let max_payload_b64 = max_bytes.div_ceil(3) * 4 + 4;

    if env.ed25519_sig_b64.len() > max_ed_b64 {
        return Err(CryptoError::MalformedEnvelope(
            "превышена длина ed25519_sig_b64".to_owned(),
        ));
    }
    if env.mldsa65_sig_b64.len() > max_ml_b64 {
        return Err(CryptoError::MalformedEnvelope(
            "превышена длина mldsa65_sig_b64".to_owned(),
        ));
    }
    if env.header_jcs_b64.len() > MAX_HEADER_B64_LEN {
        return Err(CryptoError::MalformedEnvelope(
            "превышена длина header_jcs_b64".to_owned(),
        ));
    }
    if env.payload_jcs_b64.len() > max_payload_b64 {
        return Err(CryptoError::MalformedEnvelope(
            "превышена длина payload_jcs_b64".to_owned(),
        ));
    }

    let ed_sig = B64
        .decode(&env.ed25519_sig_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("ed25519_sig_b64: {e}")))?;
    if ed_sig.len() != ED25519_SIG_LEN {
        return Err(CryptoError::InvalidEd25519Signature);
    }

    let ml_sig = B64
        .decode(&env.mldsa65_sig_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("mldsa65_sig_b64: {e}")))?;
    if ml_sig.len() != ML_DSA_65_SIGNING.signature_len() {
        return Err(CryptoError::InvalidMlDsa65Signature);
    }

    let header_jcs = B64
        .decode(&env.header_jcs_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("header_jcs_b64: {e}")))?;
    let payload_jcs = B64
        .decode(&env.payload_jcs_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("payload_jcs_b64: {e}")))?;
    if payload_jcs.len() > max_bytes {
        return Err(CryptoError::MalformedEnvelope(
            "превышен размер декодированного payload_jcs".to_owned(),
        ));
    }

    let (ed_pub, ml_pub) = pubkey.decode()?;
    let signing_input =
        build_signing_input(&env.domain, &ed_pub, &ml_pub, &header_jcs, &payload_jcs)?;

    UnparsedPublicKey::new(&ED25519, &ed_pub)
        .verify(&signing_input, &ed_sig)
        .map_err(|_| CryptoError::InvalidEd25519Signature)?;

    UnparsedPublicKey::new(&ML_DSA_65, &ml_pub)
        .verify(&signing_input, &ml_sig)
        .map_err(|_| CryptoError::InvalidMlDsa65Signature)?;

    // Только после проверки обеих криптоподписей валидируем каноничность JCS (без дубликатов ключей и глубины > 32).
    let canon_header = jcs::canonicalize_json_slice(&header_jcs)?;
    if canon_header != header_jcs {
        return Err(CryptoError::MalformedEnvelope(
            "header_jcs не находится в канонической форме RFC 8785".to_owned(),
        ));
    }
    let canon_payload = jcs::canonicalize_json_slice(&payload_jcs)?;
    if canon_payload != payload_jcs {
        return Err(CryptoError::MalformedEnvelope(
            "payload_jcs не находится в канонической форме RFC 8785".to_owned(),
        ));
    }

    Ok(VerifiedEnvelopeBytes {
        header_jcs,
        payload_jcs,
    })
}

fn composite_pubkey_digest(ed_pub: &[u8], ml_pub: &[u8]) -> Result<[u8; 32], CryptoError> {
    let ed_len = u32::try_from(ed_pub.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный ed25519 pubkey".to_owned()))?;
    let ml_len = u32::try_from(ml_pub.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный mldsa65 pubkey".to_owned()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&ed_len.to_be_bytes());
    ctx.update(ed_pub);
    ctx.update(&ml_len.to_be_bytes());
    ctx.update(ml_pub);
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

fn build_signing_input(
    domain: &str,
    ed_pub: &[u8],
    ml_pub: &[u8],
    header_jcs: &[u8],
    payload_jcs: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let pk_digest = composite_pubkey_digest(ed_pub, ml_pub)?;
    let domain_bytes = domain.as_bytes();
    let d_len = u32::try_from(domain_bytes.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный domain".to_owned()))?;
    let h_len = u32::try_from(header_jcs.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный header".to_owned()))?;
    let p_len = u32::try_from(payload_jcs.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный payload".to_owned()))?;

    let prefix = b"FW-HYBRID-SIG-V2";
    let mut out = Vec::with_capacity(
        prefix.len() + 32 + 12 + domain_bytes.len() + header_jcs.len() + payload_jcs.len(),
    );
    out.extend_from_slice(prefix);
    out.extend_from_slice(&pk_digest);
    out.extend_from_slice(&d_len.to_be_bytes());
    out.extend_from_slice(domain_bytes);
    out.extend_from_slice(&h_len.to_be_bytes());
    out.extend_from_slice(header_jcs);
    out.extend_from_slice(&p_len.to_be_bytes());
    out.extend_from_slice(payload_jcs);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestHeader {
        rev_id: u64,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct TestPayload {
        rule: String,
    }

    #[test]
    fn hybrid_signature_rejects_tampered_payload_before_parse() -> Result<(), CryptoError> {
        let kp = HybridKeyPair::generate()?;
        let pk = kp.public_key();
        let mut env = kp.sign_jcs(
            DOMAIN_REVISION_V1,
            &TestHeader { rev_id: 42 },
            &TestPayload {
                rule: "allow-https".to_owned(),
            },
        )?;

        let verified = verify_envelope(&env, DOMAIN_REVISION_V1, &pk)?;
        let hdr: TestHeader = serde_json::from_slice(&verified.header_jcs)
            .map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
        assert_eq!(hdr.rev_id, 42);

        // Подменяем payload на заведомо невалидный JSON — должна сработать криптографическая ошибка ДО парсинга!
        env.payload_jcs_b64 = B64.encode(b"{{{{invalid-json");
        let err = verify_envelope(&env, DOMAIN_REVISION_V1, &pk);
        assert_eq!(err, Err(CryptoError::InvalidEd25519Signature));

        // Подменяем только ML-DSA-65 подпись
        let valid_env = kp.sign_jcs(
            DOMAIN_REVISION_V1,
            &TestHeader { rev_id: 42 },
            &TestPayload {
                rule: "allow-https".to_owned(),
            },
        )?;
        let mut bad_ml = valid_env.clone();
        let mut ml_raw = B64
            .decode(&bad_ml.mldsa65_sig_b64)
            .map_err(|e| CryptoError::MalformedEnvelope(e.to_string()))?;
        ml_raw[0] ^= 0xFF;
        bad_ml.mldsa65_sig_b64 = B64.encode(ml_raw);
        assert_eq!(
            verify_envelope(&bad_ml, DOMAIN_REVISION_V1, &pk),
            Err(CryptoError::InvalidMlDsa65Signature)
        );

        // Отклонение неизвестного поля в конверте
        let extra = br#"{"domain":"FW-REVISION-V1","header_jcs_b64":"","payload_jcs_b64":"","ed25519_sig_b64":"","mldsa65_sig_b64":"","evil":1}"#;
        assert!(matches!(
            verify_envelope_bytes(extra, DOMAIN_REVISION_V1, &pk),
            Err(CryptoError::MalformedEnvelope(_))
        ));

        // Подмена части составного ключа (cross-key substitution) ломает проверку Ed25519
        let kp2 = HybridKeyPair::generate()?;
        let mixed_pk = HybridPublicKey {
            ed25519_b64: pk.ed25519_b64.clone(),
            mldsa65_b64: kp2.public_key().mldsa65_b64,
        };
        assert_eq!(
            verify_envelope(&valid_env, DOMAIN_REVISION_V1, &mixed_pk),
            Err(CryptoError::InvalidEd25519Signature)
        );
        Ok(())
    }
}
