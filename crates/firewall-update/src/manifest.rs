//! Подписанные манифесты OTA-обновлений A/B образа (`Ed25519 + ML-DSA-65` JCS *до* десериализации),
//! проверка `SemVer` anti-downgrade, валидация SHA-256 дайджестов и потоковая проверка артефакта.

use std::io::Read;

use aws_lc_rs::digest;
use firewall_config::SystemSlot;
use firewall_crypto::{
    CryptoError, DOMAIN_UPDATE_MANIFEST_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope,
    verify_envelope_bytes,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifestHeader {
    pub version: String,
    pub security_epoch: u64,
    pub target_slot: SystemSlot,
    pub created_at_utc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifestPayload {
    pub image_size_bytes: u64,
    pub rootfs_sha256: String,
    pub verity_root_hash: String,
    pub uki_sha256: String,
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUpdateManifest {
    pub header: UpdateManifestHeader,
    pub payload: UpdateManifestPayload,
}

fn validate_hex_sha256(field: &str, value: &str) -> Result<(), CryptoError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CryptoError::MalformedEnvelope(format!(
            "поле {field} должно быть 64-символьным SHA-256 hex в нижнем регистре"
        )));
    }
    Ok(())
}

fn parse_strict_semver(raw: &str, label: &str) -> Result<Version, CryptoError> {
    let ver = Version::parse(raw).map_err(|e| {
        CryptoError::MalformedEnvelope(format!("некорректная SemVer версия {label}: {e}"))
    })?;
    if !ver.build.is_empty() {
        return Err(CryptoError::MalformedEnvelope(format!(
            "SemVer build-метаданные (+{}) запрещены в {label}",
            ver.build
        )));
    }
    Ok(ver)
}

pub fn sign_update_manifest(
    signer: &HybridKeyPair,
    header: &UpdateManifestHeader,
    payload: &UpdateManifestPayload,
) -> Result<Vec<u8>, CryptoError> {
    let _ = parse_strict_semver(&header.version, "манифеста")?;
    if payload.image_size_bytes == 0 {
        return Err(CryptoError::MalformedEnvelope(
            "image_size_bytes не может быть 0".to_owned(),
        ));
    }
    validate_hex_sha256("rootfs_sha256", &payload.rootfs_sha256)?;
    validate_hex_sha256("verity_root_hash", &payload.verity_root_hash)?;
    validate_hex_sha256("uki_sha256", &payload.uki_sha256)?;

    let env: SignedJcsEnvelope = signer.sign_jcs(DOMAIN_UPDATE_MANIFEST_V1, header, payload)?;
    serde_json::to_vec_pretty(&env)
        .map_err(|e| CryptoError::SigningFailed(format!("serialize manifest: {e}")))
}

/// Проверяет гибридную подпись манифеста ДО парсинга payload, валидирует дайджесты и блокирует откат
/// ниже `min_security_epoch`.
pub fn verify_update_manifest(
    manifest_bytes: &[u8],
    pubkey: &HybridPublicKey,
    min_security_epoch: u64,
) -> Result<VerifiedUpdateManifest, CryptoError> {
    verify_update_manifest_for_upgrade(manifest_bytes, pubkey, min_security_epoch, None)
}

/// Полная проверка OTA-манифеста с защитой от даунгрейда версии `SemVer` относительно `current_version`.
pub fn verify_update_manifest_for_upgrade(
    manifest_bytes: &[u8],
    pubkey: &HybridPublicKey,
    min_security_epoch: u64,
    current_version: Option<&str>,
) -> Result<VerifiedUpdateManifest, CryptoError> {
    let verified = verify_envelope_bytes(manifest_bytes, DOMAIN_UPDATE_MANIFEST_V1, pubkey)?;
    let header: UpdateManifestHeader = serde_json::from_slice(&verified.header_jcs)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("manifest header: {e}")))?;

    if header.security_epoch < min_security_epoch {
        return Err(CryptoError::RollbackEpochDetected {
            provided: header.security_epoch,
            min_required: min_security_epoch,
        });
    }

    let new_ver = parse_strict_semver(&header.version, "манифеста")?;

    if let Some(cur_str) = current_version {
        let cur_ver = parse_strict_semver(cur_str, "текущей прошивки")?;
        if new_ver < cur_ver {
            return Err(CryptoError::MalformedEnvelope(format!(
                "обнаружен даунгрейд версии OTA: {new_ver} < {cur_ver}"
            )));
        }
    }

    let payload: UpdateManifestPayload = serde_json::from_slice(&verified.payload_jcs)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("manifest payload: {e}")))?;

    if payload.image_size_bytes == 0 {
        return Err(CryptoError::MalformedEnvelope(
            "image_size_bytes не может быть 0".to_owned(),
        ));
    }
    validate_hex_sha256("rootfs_sha256", &payload.rootfs_sha256)?;
    validate_hex_sha256("verity_root_hash", &payload.verity_root_hash)?;
    validate_hex_sha256("uki_sha256", &payload.uki_sha256)?;

    Ok(VerifiedUpdateManifest { header, payload })
}

/// Потоково проверяет `SHA-256` и точный размер `expected_size` загружаемого образа обновления.
pub fn verify_stream_sha256<R: Read>(
    reader: &mut R,
    expected_hex: &str,
    expected_size: u64,
) -> Result<(), CryptoError> {
    validate_hex_sha256("expected_hex", expected_hex)?;
    let expected_bytes = hex::decode(expected_hex)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("decode expected_hex: {e}")))?;

    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CryptoError::BackupEnvelopeError(format!("чтение потока OTA: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_size {
            return Err(CryptoError::MalformedEnvelope(format!(
                "размер образа OTA превышает заявленный {expected_size} байт"
            )));
        }
        ctx.update(&buf[..n]);
    }

    if total != expected_size {
        return Err(CryptoError::MalformedEnvelope(format!(
            "несовпадение размера образа OTA: получено {total}, ожидалось {expected_size}"
        )));
    }

    let actual = ctx.finish();
    if !bool::from(actual.as_ref().ct_eq(expected_bytes.as_slice())) {
        return Err(CryptoError::MalformedEnvelope(
            "несовпадение SHA-256 контрольной суммы образа OTA".to_owned(),
        ));
    }
    Ok(())
}
