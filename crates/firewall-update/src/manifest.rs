//! Подписанные манифесты OTA-обновлений A/B образа (`Ed25519 + ML-DSA-65` JCS *до* десериализации).

use firewall_config::SystemSlot;
use firewall_crypto::{
    CryptoError, DOMAIN_UPDATE_MANIFEST_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope,
    verify_envelope_bytes,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifestHeader {
    pub version: String,
    pub security_epoch: u64,
    pub target_slot: SystemSlot,
    pub created_at_utc: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

pub fn sign_update_manifest(
    signer: &HybridKeyPair,
    header: &UpdateManifestHeader,
    payload: &UpdateManifestPayload,
) -> Result<Vec<u8>, CryptoError> {
    let env: SignedJcsEnvelope = signer.sign_jcs(DOMAIN_UPDATE_MANIFEST_V1, header, payload)?;
    serde_json::to_vec_pretty(&env)
        .map_err(|e| CryptoError::SigningFailed(format!("serialize manifest: {e}")))
}

/// Проверяет гибридную подпись манифеста ДО парсинга payload и блокирует откат ниже `min_security_epoch`.
pub fn verify_update_manifest(
    manifest_bytes: &[u8],
    pubkey: &HybridPublicKey,
    min_security_epoch: u64,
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
    let payload: UpdateManifestPayload = serde_json::from_slice(&verified.payload_jcs)
        .map_err(|e| CryptoError::MalformedEnvelope(format!("manifest payload: {e}")))?;

    Ok(VerifiedUpdateManifest { header, payload })
}
