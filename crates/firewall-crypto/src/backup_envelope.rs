//! Двухслойный DR-бэкап: внутренний `Signed Restore Bundle` (Ed25519 + ML-DSA-65)
//! с опциональным AEAD-шифрованием блока секретов (`ChaCha20-Poly1305` с AAD = `header_jcs`)
//! внутри внешнего стандартного контейнера `C2SP age v1.3+` (`age1pq1...` `mlkem768x25519`).

use std::io::{Read as _, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hybrid_sig::{
    DOMAIN_RESTORE_BUNDLE_V1, HybridKeyPair, HybridPublicKey, SignedJcsEnvelope,
    verify_envelope_bytes_with_limit,
};
use crate::jcs;

/// Максимальный допустимый размер расшифрованного DR-архива (16 МиБ, защита от zip/age-бомб).
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;
/// Поддерживаемая версия схемы DR-конверта.
pub const RESTORE_SCHEMA_VERSION_V1: u32 = 1;

/// Метаданные анти-отката внутреннего подписанного конверта `Signed Restore Bundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBundleHeader {
    pub cluster_id: String,
    pub node_id: String,
    pub security_epoch: u64,
    pub backup_generation: u64,
    pub schema_version: u32,
    pub created_at_utc: String,
}

/// Зашифрованный блок секретов (`ChaCha20-Poly1305` с AAD = `JCS(RestoreBundleHeader)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSecretsEnvelope {
    pub alg: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Полезная нагрузка полного атомарного бэкапа (`Core Config + Secrets`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreBundlePayload {
    /// Канонический срез конфигурации (JSON/JCS представление).
    pub core_config_json: serde_json::Value,
    /// AEAD-зашифрованный (`ChaCha20-Poly1305`) блок секретов узла (`None` в `Sanitized` экспорте).
    pub secrets_bundle: Option<EncryptedSecretsEnvelope>,
}

/// Политика строгой верификации DR-архива (анти-откат эпохи/поколения + привязка кластера и узла).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreVerifyPolicy {
    pub min_tpm_security_epoch: u64,
    pub min_backup_generation: u64,
    pub expected_cluster_id: Option<String>,
    pub expected_node_id: Option<String>,
    /// Разрешает восстановление на заменённом железе (RMA) с другим `node_id` (по умолчанию `false`).
    pub allow_rma_node_remap: bool,
}

impl RestoreVerifyPolicy {
    /// Создаёт минимальную fail-closed политику с порогом `security_epoch` (`allow_rma_node_remap = false`).
    #[must_use]
    pub fn with_min_epoch(min_tpm_security_epoch: u64) -> Self {
        Self {
            min_tpm_security_epoch,
            min_backup_generation: 0,
            expected_cluster_id: None,
            expected_node_id: None,
            allow_rma_node_remap: false,
        }
    }

    /// Явно разрешает или запрещает RMA-перенос на узел с другим `node_id`.
    #[must_use]
    pub fn with_rma_node_remap(mut self, allow: bool) -> Self {
        self.allow_rma_node_remap = allow;
        self
    }
}

/// Внутренний слой бэкапа (передаётся на шлюз после локальной офлайн-расшифровки `age1pq1...`).
pub type SignedRestoreBundle = SignedJcsEnvelope;

/// Шифрует `secrets_bundle` алгоритмом `ChaCha20-Poly1305` с привязкой к каноническому `RestoreBundleHeader` (AAD).
pub fn encrypt_secrets_bundle(
    header: &RestoreBundleHeader,
    secrets: &serde_json::Value,
    key_bytes: &[u8; 32],
) -> Result<EncryptedSecretsEnvelope, CryptoError> {
    let aad = jcs::to_canonical_bytes(header)?;
    let plaintext = Zeroizing::new(jcs::value_to_canonical_bytes(secrets)?);

    let mut nonce_raw = [0u8; 12];
    aws_lc_rs::rand::fill(&mut nonce_raw)
        .map_err(|_| CryptoError::BackupEnvelopeError("сбой RNG для nonce AEAD".to_owned()))?;

    let key = Key::from(*key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce = Nonce::from(nonce_raw);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| {
            CryptoError::BackupEnvelopeError("сбой шифрования secrets_bundle AEAD".to_owned())
        })?;

    Ok(EncryptedSecretsEnvelope {
        alg: "chacha20-poly1305-v1".to_owned(),
        nonce_b64: B64.encode(nonce_raw),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

/// Расшифровывает `EncryptedSecretsEnvelope` с обязательной проверкой AAD = `JCS(RestoreBundleHeader)`.
pub fn decrypt_secrets_bundle(
    header: &RestoreBundleHeader,
    env: &EncryptedSecretsEnvelope,
    key_bytes: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if env.alg != "chacha20-poly1305-v1" {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "неподдерживаемый алгоритм secrets_bundle: '{}'",
            env.alg
        )));
    }
    let nonce_vec = B64
        .decode(&env.nonce_b64)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("secrets nonce base64: {e}")))?;
    if nonce_vec.len() != 12 {
        return Err(CryptoError::BackupEnvelopeError(
            "ожидался 12-байтный nonce ChaCha20-Poly1305".to_owned(),
        ));
    }
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce_vec);

    let ciphertext = B64
        .decode(&env.ciphertext_b64)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("secrets ciphertext base64: {e}")))?;
    let aad = jcs::to_canonical_bytes(header)?;

    let key = Key::from(*key_bytes);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce = Nonce::from(nonce_arr);

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| {
            CryptoError::BackupEnvelopeError(
                "ошибка аутентификации AEAD secrets_bundle (подмена заголовка или ключа)"
                    .to_owned(),
            )
        })?;

    Ok(Zeroizing::new(plaintext))
}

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
    if header.schema_version != RESTORE_SCHEMA_VERSION_V1 {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "неподдерживаемая schema_version DR-бэкапа: {}",
            header.schema_version
        )));
    }
    let recipients = parse_pqc_only_recipients(pqc_recipients)?;
    let inner_bundle = signer.sign_jcs(DOMAIN_RESTORE_BUNDLE_V1, header, payload)?;
    let inner_json = Zeroizing::new(serde_json::to_vec(&inner_bundle).map_err(|e| {
        CryptoError::BackupEnvelopeError(format!("сериализация inner bundle: {e}"))
    })?);
    if inner_json.len() > MAX_BACKUP_BYTES {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "размер DR-бэкапа {} превышает лимит {MAX_BACKUP_BYTES}",
            inner_json.len()
        )));
    }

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
        .write_all(inner_json.as_slice())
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
    if age_ciphertext.len() > MAX_BACKUP_BYTES + (1024 * 1024) {
        return Err(CryptoError::BackupEnvelopeError(
            "размер зашифрованного age-архива превышает допустимый предел".to_owned(),
        ));
    }
    let identity: age::pq::Identity = pq_identity_secret.trim().parse().map_err(|err| {
        CryptoError::BackupEnvelopeError(format!(
            "ожидался постквантовый приватный ключ AGE-SECRET-KEY-PQ-1...: {err}"
        ))
    })?;

    let decryptor = age::Decryptor::new(age_ciphertext)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age decryptor: {e}")))?;

    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age decrypt: {e}")))?;

    let mut bounded = reader.take((MAX_BACKUP_BYTES + 1) as u64);
    let mut inner_bytes = Zeroizing::new(Vec::new());
    bounded
        .read_to_end(&mut inner_bytes)
        .map_err(|e| CryptoError::BackupEnvelopeError(format!("age read plaintext: {e}")))?;

    if inner_bytes.len() > MAX_BACKUP_BYTES {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "расшифрованный DR-архив превышает лимит {MAX_BACKUP_BYTES} байт"
        )));
    }

    Ok(inner_bytes)
}

/// Проверяет гибридную подпись `Ed25519 + ML-DSA-65` внутреннего `Signed Restore Bundle` **до**
/// парсинга конфигурации и блокирует откат ниже `min_tpm_security_epoch`.
pub fn verify_and_open_restore_bundle(
    inner_bundle_json: &[u8],
    device_pubkey: &HybridPublicKey,
    min_tpm_security_epoch: u64,
) -> Result<(RestoreBundleHeader, RestoreBundlePayload), CryptoError> {
    verify_and_open_restore_bundle_with_policy(
        inner_bundle_json,
        device_pubkey,
        &RestoreVerifyPolicy::with_min_epoch(min_tpm_security_epoch),
    )
}

/// Проверяет подпись `Ed25519 + ML-DSA-65`, схему, анти-откат (`security_epoch`, `backup_generation`),
/// а также привязку `cluster_id` (в заголовке и теле конфигурации) и `node_id` (если не RMA).
pub fn verify_and_open_restore_bundle_with_policy(
    inner_bundle_json: &[u8],
    device_pubkey: &HybridPublicKey,
    policy: &RestoreVerifyPolicy,
) -> Result<(RestoreBundleHeader, RestoreBundlePayload), CryptoError> {
    if inner_bundle_json.len() > MAX_BACKUP_BYTES {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "размер SignedRestoreBundle {} превышает лимит {MAX_BACKUP_BYTES}",
            inner_bundle_json.len()
        )));
    }

    // Сначала проверяем обе криптографические подписи и каноничность JCS над сырыми байтами!
    // Лимит согласован с `MAX_BACKUP_BYTES` (16 МиБ), чтобы крупные DR-бэкапы (8..16 МиБ) восстанавливались.
    let verified = verify_envelope_bytes_with_limit(
        inner_bundle_json,
        DOMAIN_RESTORE_BUNDLE_V1,
        device_pubkey,
        MAX_BACKUP_BYTES,
    )?;

    let header: RestoreBundleHeader =
        serde_json::from_slice(&verified.header_jcs).map_err(|e| {
            CryptoError::BackupEnvelopeError(format!("заголовок RestoreBundleHeader: {e}"))
        })?;

    if header.schema_version != RESTORE_SCHEMA_VERSION_V1 {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "неподдерживаемая schema_version DR-бэкапа: {}",
            header.schema_version
        )));
    }

    if header.security_epoch < policy.min_tpm_security_epoch {
        return Err(CryptoError::RollbackEpochDetected {
            provided: header.security_epoch,
            min_required: policy.min_tpm_security_epoch,
        });
    }

    if header.backup_generation < policy.min_backup_generation {
        return Err(CryptoError::RollbackEpochDetected {
            provided: header.backup_generation,
            min_required: policy.min_backup_generation,
        });
    }

    if let Some(expected_cluster) = &policy.expected_cluster_id
        && &header.cluster_id != expected_cluster
    {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "несоответствие cluster_id DR-бэкапа: ожидался '{expected_cluster}', получен '{}'",
            header.cluster_id
        )));
    }

    if !policy.allow_rma_node_remap
        && let Some(expected_node) = &policy.expected_node_id
        && &header.node_id != expected_node
    {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "несоответствие node_id DR-бэкапа (RMA remap выключен): ожидался '{expected_node}', получен '{}'",
            header.node_id
        )));
    }

    let payload: RestoreBundlePayload =
        serde_json::from_slice(&verified.payload_jcs).map_err(|e| {
            CryptoError::BackupEnvelopeError(format!("полезная нагрузка RestoreBundlePayload: {e}"))
        })?;

    // Проверяем согласованность cluster_id между заголовком и телом core_config_json (если задан в конфиге).
    let body_cluster = payload
        .core_config_json
        .get("cluster_shared")
        .and_then(|cs| cs.get("cluster_id"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            payload
                .core_config_json
                .get("cluster_id")
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| {
            payload
                .core_config_json
                .get("ha")
                .and_then(|ha| ha.get("cluster_id"))
                .and_then(serde_json::Value::as_str)
        });
    if let Some(cfg_cluster) = body_cluster
        && cfg_cluster != header.cluster_id
    {
        return Err(CryptoError::BackupEnvelopeError(format!(
            "рассогласование cluster_id между заголовком ('{}') и core_config_json ('{cfg_cluster}')",
            header.cluster_id
        )));
    }

    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret as _;
    use serde_json::json;

    use super::*;

    #[test]
    fn dr_backup_enforces_age1pq_only_aead_and_policy_checks() -> Result<(), CryptoError> {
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

        // AEAD-шифрование secrets_bundle с привязкой к header_jcs
        let aead_key = [0x5Au8; 32];
        let enc_secrets =
            encrypt_secrets_bundle(&header, &json!({ "wg_key": "super-secret" }), &aead_key)?;
        let dec_raw = decrypt_secrets_bundle(&header, &enc_secrets, &aead_key)?;
        assert_eq!(dec_raw.as_slice(), br#"{"wg_key":"super-secret"}"#);

        // Изменение security_epoch в заголовке ломает AAD
        let mut wrong_header = header.clone();
        wrong_header.security_epoch = 8;
        assert!(decrypt_secrets_bundle(&wrong_header, &enc_secrets, &aead_key).is_err());

        let payload = RestoreBundlePayload {
            core_config_json: json!({ "hostname": "fw-a", "cluster_id": "cluster-prod-01" }),
            secrets_bundle: Some(enc_secrets),
        };

        let ciphertext = seal_dr_backup(&signer, &header, &payload, &[pq_pub])?;
        let inner = decrypt_age_layer_offline(&ciphertext, pq_id.to_string().expose_secret())?;

        // По умолчанию `with_min_epoch` имеет `allow_rma_node_remap == false`.
        let default_pol = RestoreVerifyPolicy::with_min_epoch(7);
        assert!(!default_pol.allow_rma_node_remap);
        assert!(default_pol.with_rma_node_remap(true).allow_rma_node_remap);

        let strict_policy = RestoreVerifyPolicy {
            min_tpm_security_epoch: 7,
            min_backup_generation: 15,
            expected_cluster_id: Some("cluster-prod-01".to_owned()),
            expected_node_id: Some("fw-a".to_owned()),
            allow_rma_node_remap: false,
        };
        let (h_ok, p_ok) = verify_and_open_restore_bundle_with_policy(
            &inner,
            &signer.public_key(),
            &strict_policy,
        )?;
        assert_eq!(h_ok, header);
        assert_eq!(p_ok, payload);

        // Проверяем восстановление DR-бэкапа размером > 8 МиБ (между MAX_ENVELOPE_BYTES и MAX_BACKUP_BYTES)
        let big_blob = "A".repeat(6_500_000);
        let big_payload = RestoreBundlePayload {
            core_config_json: json!({
                "hostname": "fw-a",
                "cluster_id": "cluster-prod-01",
                "padding": big_blob
            }),
            secrets_bundle: None,
        };
        let big_inner = signer.sign_jcs(DOMAIN_RESTORE_BUNDLE_V1, &header, &big_payload)?;
        let big_inner_json =
            serde_json::to_vec(&big_inner).map_err(|e| CryptoError::InvalidJson(e.to_string()))?;
        assert!(big_inner_json.len() > crate::MAX_ENVELOPE_BYTES);
        assert!(big_inner_json.len() <= MAX_BACKUP_BYTES);
        let (big_h, _) = verify_and_open_restore_bundle_with_policy(
            &big_inner_json,
            &signer.public_key(),
            &strict_policy,
        )?;
        assert_eq!(big_h, header);

        // Откат backup_generation отклоняется
        let mut gen_policy = strict_policy.clone();
        gen_policy.min_backup_generation = 16;
        assert_eq!(
            verify_and_open_restore_bundle_with_policy(&inner, &signer.public_key(), &gen_policy),
            Err(CryptoError::RollbackEpochDetected {
                provided: 15,
                min_required: 16
            })
        );

        // Несовпадение node_id при выключенном RMA remap отклоняется
        let mut node_policy = strict_policy;
        node_policy.expected_node_id = Some("fw-b".to_owned());
        assert!(
            verify_and_open_restore_bundle_with_policy(&inner, &signer.public_key(), &node_policy)
                .is_err()
        );

        // Откат security_epoch отклоняется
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
