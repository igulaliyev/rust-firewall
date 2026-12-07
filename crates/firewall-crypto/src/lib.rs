//! Криптографический контур шлюза:
//! - RFC 8785 (JCS) канонизация JSON со строгим запретом дубликатов ключей и глубины > 32;
//! - гибридные подписи `Ed25519 + ML-DSA-65` с привязкой составного ключа и проверкой до парсинга;
//! - forward-secure `Hash-Chain` аудита на `HMAC-SHA256` с якорной верификацией хвоста;
//! - двухслойные DR-архивы (`Signed Restore Bundle` + AEAD `ChaCha20-Poly1305` внутри `C2SP age v1.3+` `age1pq1...`);
//! - сохраняющая префиксы псевдонимизация `Crypto-PAn` с разделением ключей v4/v6 по HKDF;
//! - аппаратный модуль `TPM 2.0` (`tss-esapi`, `CFB AES-128` сессии, реальный `PolicyAuthorize`, EK pinning);
//! - встроенный TPM-backed `Management Client CA` (X.509 v3 + `RFC 8705 x5t#S256`) и `DeviceKeyStore`.

#[cfg(all(feature = "appliance-release", feature = "dev-mock-hsm"))]
compile_error!("feature `dev-mock-hsm` is strictly forbidden when `appliance-release` is enabled");

pub mod backup_envelope;
pub mod crypto_pan;
pub mod error;
pub mod hash_chain;
pub mod hsm;
pub mod hybrid_sig;
pub mod jcs;
pub mod pki;

pub use backup_envelope::{
    EncryptedSecretsEnvelope, MAX_BACKUP_BYTES, RESTORE_SCHEMA_VERSION_V1, RestoreBundleHeader,
    RestoreBundlePayload, RestoreVerifyPolicy, SignedRestoreBundle, decrypt_age_layer_offline,
    decrypt_secrets_bundle, encrypt_secrets_bundle, parse_pqc_only_recipients, seal_dr_backup,
    verify_and_open_restore_bundle, verify_and_open_restore_bundle_with_policy,
};
pub use crypto_pan::CryptoPan;
pub use error::CryptoError;
pub use hash_chain::{
    AuditChainAnchor, AuditChainEntry, AuditRatchet, AuditVerifySummary, verify_audit_chain,
    verify_audit_chain_from_seq,
};
#[cfg(any(test, feature = "dev-mock-hsm"))]
pub use hsm::mock_hsm::InMemoryHsm;
#[cfg(feature = "tpm2")]
pub use hsm::tpm2_backend::Tpm2Hsm;
pub use hsm::{
    HardwareSecurityModule, LUKS2_HEADER_WIPE_BYTES, NV_INDEX_BACKUP_GENERATION,
    NV_INDEX_BOOT_AUDIT_EPOCH, NV_INDEX_REVISION_EPOCH, NV_INDEX_REVOCATION_EPOCH,
    NV_INDEX_SHRED_GENERATION, PERSISTENT_POLICY_AUTH_KEY, PERSISTENT_SEALING_PARENT, SealedBlob,
    Tpm2Endpoint, verify_tpm_ek_cert_against_roots, wipe_luks2_header_area,
};
pub use hybrid_sig::{
    DOMAIN_PENDING_BARRIER_V1, DOMAIN_RESTORE_BUNDLE_V1, DOMAIN_REVISION_V1, DOMAIN_REVOCATION_V1,
    DOMAIN_SLOT_INDEX_V1, DOMAIN_UPDATE_MANIFEST_V1, HybridKeyMaterial, HybridKeyPair,
    HybridPublicKey, MAX_ENVELOPE_BYTES, SignedJcsEnvelope, VerifiedEnvelopeBytes, verify_envelope,
    verify_envelope_bytes, verify_envelope_bytes_with_limit,
};
pub use jcs::{
    MAX_JCS_DEPTH, canonicalize_json_slice, parse_strict_json_value, to_canonical_bytes,
    value_to_canonical_bytes,
};
pub use pki::{
    DeviceKeyStore, IssuedClientCert, ManagementClientCa, SealedClientCa, VerifiedClientCert,
    compute_rfc8705_x5t_s256, extract_p256_spki_uncompressed_point,
    generate_self_signed_tls_server_cert, parse_pem_or_der_cert_bundle,
    validate_sec1_uncompressed_p256_point, verify_x509_cert_signed_by_issuer,
    verify_x509_cert_validity, verify_x509_chain_to_trusted_roots,
};
