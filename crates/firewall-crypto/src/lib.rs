//! Криптографический контур шлюза:
//! - RFC 8785 (JCS) канонизация JSON;
//! - гибридные подписи `Ed25519 + ML-DSA-65` с проверкой до парсинга;
//! - forward-secure `Hash-Chain` аудита на `HMAC-SHA256`;
//! - двухслойные DR-архивы (`Signed Restore Bundle` внутри `C2SP age v1.3+` `age1pq1...`);
//! - сохраняющая префиксы псевдонимизация `Crypto-PAn`;
//! - аппаратный модуль `TPM 2.0` (`tss-esapi`, `CFB AES-128` сессии).

#[cfg(all(feature = "appliance-release", feature = "dev-mock-hsm"))]
compile_error!("feature `dev-mock-hsm` is strictly forbidden when `appliance-release` is enabled");

pub mod backup_envelope;
pub mod crypto_pan;
pub mod error;
pub mod hash_chain;
pub mod hsm;
pub mod hybrid_sig;
pub mod jcs;

pub use backup_envelope::{
    RestoreBundleHeader, RestoreBundlePayload, SignedRestoreBundle, decrypt_age_layer_offline,
    parse_pqc_only_recipients, seal_dr_backup, verify_and_open_restore_bundle,
};
pub use crypto_pan::CryptoPan;
pub use error::CryptoError;
pub use hash_chain::{AuditChainEntry, AuditRatchet, AuditVerifySummary, verify_audit_chain};
#[cfg(any(test, feature = "dev-mock-hsm"))]
pub use hsm::mock_hsm::InMemoryHsm;
#[cfg(feature = "tpm2")]
pub use hsm::tpm2_backend::Tpm2Hsm;
pub use hsm::{HardwareSecurityModule, SealedBlob, Tpm2Endpoint};
pub use hybrid_sig::{
    DOMAIN_RESTORE_BUNDLE_V1, DOMAIN_REVISION_V1, DOMAIN_REVOCATION_V1, DOMAIN_UPDATE_MANIFEST_V1,
    HybridKeyMaterial, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope, VerifiedEnvelopeBytes,
    verify_envelope, verify_envelope_bytes,
};
pub use jcs::{canonicalize_json_slice, to_canonical_bytes, value_to_canonical_bytes};
