//! Двухслойный DR-бэкап: внутренний `Signed Restore Bundle` (Ed25519 + ML-DSA-65)
//! внутри внешнего стандартного контейнера `C2SP age v1.3+` (`age1pq1...` `mlkem768x25519`).

use std::io::{Read as _, Write as _};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hybrid_sig::{
    DOMAIN_RESTORE_BUNDLE_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope, verify_envelope,
};

/// Метаданные анти-отката внутреннего подписанного конверта `Signed Restore Bundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreBundleHeader {
    pub cluster_id: String,
    pub node_id: String,
    pub security_epoch: u64,
    pub backup_generation: u64,
    pub schema_version: u32,
    pub created_at_utc: String,
}

/// Полезная нагрузка полного атомарного бэкапа (`Core Config + Secrets`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreBundlePayload {
    /// Канонический срез конфигурации (JSON/JCS представление).
    pub core_config_json: serde_json::Value,
    /// Запечатанный или зашифрованный блок секретов узла (может быть `None` в `Sanitized` экспорте).
    pub secrets_bundle: Option<serde_json::Value>,
}

/// Внутренний слой бэкапа (передаётся на шлюз после локальной офлайн-расшифровки `age1pq1...`).
pub type SignedRestoreBundle = SignedJcsEnvelope;

/// Валидирует список получателей `age` и возвращает типизированные PQC-ключи (`age1pq1...`).
///
/// Категорически отклоняет классические ключи `age1...` (`ClassicAgeRecipientForbidden`),
/// защищая от атак *Harvest Now, Decrypt Later*.
pub fn parse_pqc_only_recipients(
    recipient_pubkeys: &[String],
) -> Result<Vec<age::pq::Recipient>, CryptoError> {
    if recipient_pubkeys.is_empty() {
        return Err(CryptoError::BackupEnvelopeError(
            "список получателей age1pq1... не может быть пустым".to_owned(),
        ));
    }

    let mut parsed = Vec::with_capacity(recipient_pubkeys.len());
    for raw in recipient_pubkeys {
        let trimmed = raw.trim();
        if trimmed.starts_with("age1") && !trimmed.starts_with("age1pq1") {
            return Err(CryptoError::ClassicAgeRecipientForbidden);
        }
        let recipient: age::pq::Recipient = trimmed.parse().map_err(|err| {
            CryptoError::BackupEnvelopeError(format!("некорректный PQC-ключ age1pq1: {err}"))
        })?;
        parsed.push(recipient);
    }
    Ok(parsed)
}

/// Формирует внутренний `Signed Restore Bundle` и заворачивает его во внешний `C2SP age v1.3+` (`age1pq1...`).
pub fn seal_dr_backup(
    signer: &HybridKeyPair,
    header: &RestoreBundleHeader,
    payload: &RestoreBundlePayload,
    pqc_recipients: &[String],
) -> Result<Vec<u8>, CryptoError> {
    let recipients = parse_pqc_only_recipients(pqc_recipients)?;
    let inner_bundle = signer.sign_jcs(DOMAIN_RESTORE_BUNDLE_V1, header, payload)?;
    let inner_json = serde_json::to_vec(&inner_bundle)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("сериализация inner bundle: {e}")))?;

    let recipient_refs: Vec<&dyn age::Recipient> = recipients
        .iter()
        .map(|r| r as &dyn age::Recipient)
        .collect();
    let encryptor = age::Encryptor::with_recipients(recipient_refs.into_iter())
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age encryptor init: {e}")))?;

    let mut age_ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut age_ciphertext)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age wrap_output: {e}")))?;
    writer
        .write_all(&inner_json)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age write_all: {e}")))?;
    writer
        .finish()
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age finish: {e}")))?;

    Ok(age_ciphertext)
}

/// Снимает внешний слой `C2SP age` офлайн на рабочей станции администратора ключом `AGE-SECRET-KEY-PQ-1...`,
/// не передавая приватный ключ шифрования на межсетевой экран.
pub fn decrypt_age_layer_offline(
    age_ciphertext: &[u8],
    pq_identity_secret: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let identity: age::pq::Identity = pq_identity_secret.trim().parse().map_err(|err| {
        CryptoError::BackupEnvelopeError(format!(
            "ожидался постквантовый приватный ключ AGE-SECRET-KEY-PQ-1...: {err}"
        ))
    })?;

    let decryptor = age::Decryptor::new(age_ciphertext)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age decryptor: {e}")))?;

    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age decrypt: {e}")))?;

    let mut inner_bytes = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut inner_bytes)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age read plaintext: {e}")))?;

    Ok(inner_bytes)
}

/// Проверяет гибридную подпись `Ed25519 + ML-DSA-65` внутреннего `Signed Restore Bundle` **до**
/// парсинга конфигурации и блокирует откат ниже `min_tpm_security_epoch`.
pub fn verify_and_open_restore_bundle(
    inner_bundle_json: &[u8],
    device_pubkey: &HybridPublicKey,
    min_tpm_security_epoch: u64,
) -> Result<(RestoreBundleHeader, RestoreBundlePayload), CryptoError> {
    let outer: SignedRestoreBundle = serde_json::from_slice(inner_bundle_json).map_err(|e| {
        CryptoError::BackupEnvelopeError(format!("внешний JSON SignedRestoreBundle: {e}"))
    })?;

    // Сначала проверяем обе криптографические подписи над сырыми JCS-байтами!
    let verified = verify_envelope(&outer, DOMAIN_RESTORE_BUNDLE_V1, device_pubkey)?;

    let header: RestoreBundleHeader =
        serde_json::from_slice(&verified.header_jcs).map_err(|e| {
            CryptoError::BackupEnvelopeError(format!("заголовок RestoreBundleHeader: {e}"))
        })?;

    if header.security_epoch < min_tpm_security_epoch {
        return Err(CryptoError::RollbackEpochDetected {
            provided: header.security_epoch,
            min_required: min_tpm_security_epoch,
        });
    }

    let payload: RestoreBundlePayload =
        serde_json::from_slice(&verified.payload_jcs).map_err(|e| {
            CryptoError::BackupEnvelopeError(format!("полезная нагрузка RestoreBundlePayload: {e}"))
        })?;

    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret as _;
    use serde_json::json;

    use super::*;

    #[test]
    fn dr_backup_enforces_age1pq_only_and_epoch_anti_rollback() -> Result<(), CryptoError> {
        // Классический ключ X25519 должен жёстко отклоняться
        let classic =
            vec!["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".to_owned()];
        assert_eq!(
            parse_pqc_only_recipients(&classic),
            Err(CryptoError::ClassicAgeRecipientForbidden)
        );

        let pq_id = age::pq::Identity::generate();
        let pq_pub = pq_id.to_public().to_string();
        assert!(pq_pub.starts_with("age1pq1"));

        let signer = HybridKeyPair::generate()?;
        let header = RestoreBundleHeader {
            cluster_id: "cluster-prod-01".to_owned(),
            node_id: "fw-a".to_owned(),
            security_epoch: 7,
            backup_generation: 15,
            schema_version: 1,
            created_at_utc: "2026-12-03T19:00:00Z".to_owned(),
        };
        let payload = RestoreBundlePayload {
            core_config_json: json!({ "hostname": "fw-a" }),
            secrets_bundle: Some(json!({ "wg_key": "sealed" })),
        };

        let ciphertext = seal_dr_backup(&signer, &header, &payload, &[pq_pub])?;
        let inner = decrypt_age_layer_offline(&ciphertext, pq_id.to_string().expose_secret())?;

        let (h_ok, p_ok) = verify_and_open_restore_bundle(&inner, &signer.public_key(), 7)?;
        assert_eq!(h_ok, header);
        assert_eq!(p_ok, payload);

        // Попытка отката на архив с security_epoch=7 при min_tpm_security_epoch=8 блокируется
        let rollback = verify_and_open_restore_bundle(&inner, &signer.public_key(), 8);
        assert_eq!(
            rollback,
            Err(CryptoError::RollbackEpochDetected {
                provided: 7,
                min_required: 8
            })
        );
        Ok(())
    }
}
