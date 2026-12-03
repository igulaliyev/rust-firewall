//! Гибридная схема подписи и верификации `Ed25519 + ML-DSA-65` поверх JCS-канонизированных конвертов.
//!
//! Обязательный инвариант безопасности: подпись проверяется над сырыми байтами конверта **до**
//! вызова десериализации полезной нагрузки (`verify_before_parse`).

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

/// Разделитель доменов подписи для предотвращения атак перекрёстного подсовывания конвертов.
pub const DOMAIN_REVISION_V1: &str = "FW-REVISION-V1";
pub const DOMAIN_REVOCATION_V1: &str = "FW-REVOCATION-V1";
pub const DOMAIN_RESTORE_BUNDLE_V1: &str = "FW-RESTORE-BUNDLE-V1";
pub const DOMAIN_UPDATE_MANIFEST_V1: &str = "FW-UPDATE-MANIFEST-V1";

/// Публичный гибридный ключ проверки (`Ed25519 + ML-DSA-65`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    /// Кодированный в Base64 открытый ключ Ed25519 (32 байта).
    pub ed25519_b64: String,
    /// Кодированный в Base64 открытый ключ ML-DSA-65 (1952 байта).
    pub mldsa65_b64: String,
}

impl HybridPublicKey {
    /// Декодирует байты открытых ключей с проверкой длин.
    pub fn decode(&self) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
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
        let signing_input = build_signing_input(domain, &header_jcs, &payload_jcs)?;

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
/// десериализации структур заголовка и полезной нагрузки.
pub fn verify_envelope_bytes(
    raw_envelope_json: &[u8],
    expected_domain: &str,
    pubkey: &HybridPublicKey,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    let env: SignedJcsEnvelope = serde_json::from_slice(raw_envelope_json)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("envelope outer json: {e}")))?;
    verify_envelope(&env, expected_domain, pubkey)
}

/// Проверяет обе подписи (`Ed25519` и `ML-DSA-65`) на уже декодированной внешней обёртке,
/// не приступая к парсингу `header_jcs` и `payload_jcs`.
pub fn verify_envelope(
    env: &SignedJcsEnvelope,
    expected_domain: &str,
    pubkey: &HybridPublicKey,
) -> Result<VerifiedEnvelopeBytes, CryptoError> {
    if env.domain != expected_domain {
        return Err(CryptoError::MalformedEnvelope(format!(
            "неверный домен подписи: ожидался '{expected_domain}', получен '{}'",
            env.domain
        )));
    }

    let header_jcs = B64
        .decode(&env.header_jcs_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("header_jcs_b64: {e}")))?;
    let payload_jcs = B64
        .decode(&env.payload_jcs_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("payload_jcs_b64: {e}")))?;
    let ed_sig = B64
        .decode(&env.ed25519_sig_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("ed25519_sig_b64: {e}")))?;
    let ml_sig = B64
        .decode(&env.mldsa65_sig_b64)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("mldsa65_sig_b64: {e}")))?;

    let (ed_pub, ml_pub) = pubkey.decode()?;
    let signing_input = build_signing_input(&env.domain, &header_jcs, &payload_jcs)?;

    UnparsedPublicKey::new(&ED25519, &ed_pub)
        .verify(&signing_input, &ed_sig)
        .map_err(|_| CryptoError::InvalidEd25519Signature)?;

    UnparsedPublicKey::new(&ML_DSA_65, &ml_pub)
        .verify(&signing_input, &ml_sig)
        .map_err(|_| CryptoError::InvalidMlDsa65Signature)?;

    Ok(VerifiedEnvelopeBytes {
        header_jcs,
        payload_jcs,
    })
}

fn build_signing_input(
    domain: &str,
    header_jcs: &[u8],
    payload_jcs: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let domain_bytes = domain.as_bytes();
    let d_len = u32::try_from(domain_bytes.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный domain".to_owned()))?;
    let h_len = u32::try_from(header_jcs.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный header".to_owned()))?;
    let p_len = u32::try_from(payload_jcs.len())
        .map_err(|_| CryptoError::MalformedEnvelope("слишком длинный payload".to_owned()))?;

    let mut out =
        Vec::with_capacity(12 + domain_bytes.len() + header_jcs.len() + payload_jcs.len());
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
        Ok(())
    }
}
