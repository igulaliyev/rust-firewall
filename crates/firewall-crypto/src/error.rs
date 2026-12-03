//! Типы ошибок криптоконтура `firewall-crypto`.

use core::fmt;

/// Ошибки криптографических операций, верификации конвертов, JCS и HSM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Некорректный или неподдерживаемый формат входного JSON / JCS.
    InvalidJson(String),
    /// Число с плавающей точкой не является конечным (NaN / Infinity запрещены в JCS).
    NonFiniteNumber,
    /// Нарушен формат подписанного конверта или доменная привязка.
    MalformedEnvelope(String),
    /// Подпись Ed25519 не прошла проверку.
    InvalidEd25519Signature,
    /// Подпись ML-DSA-65 не прошла проверку.
    InvalidMlDsa65Signature,
    /// Ошибка при формировании подписи.
    SigningFailed(String),
    /// Попытка использовать классического получателя `age1...` вместо постквантового `age1pq1...`.
    ClassicAgeRecipientForbidden,
    /// Ошибка формата или расшифровки C2SP age / Signed Restore Bundle.
    BackupEnvelopeError(String),
    /// Обнаружен откат `security_epoch` или `backup_generation` ниже минимально допустимого в TPM NV.
    RollbackEpochDetected { provided: u64, min_required: u64 },
    /// Нарушение целостности forward-secure цепочки аудита `Hash-Chain`.
    AuditChainBroken { seq: u64, reason: String },
    /// Ошибка взаимодействия с аппаратным модулем TPM 2.0 / HSM.
    HsmError(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "ошибка JSON/JCS: {msg}"),
            Self::NonFiniteNumber => write!(
                f,
                "неконечное число (NaN/Infinity) запрещено в RFC 8785 JCS"
            ),
            Self::MalformedEnvelope(msg) => {
                write!(f, "некорректный криптографический конверт: {msg}")
            }
            Self::InvalidEd25519Signature => write!(f, "подпись Ed25519 не прошла верификацию"),
            Self::InvalidMlDsa65Signature => write!(f, "подпись ML-DSA-65 не прошла верификацию"),
            Self::SigningFailed(msg) => write!(f, "ошибка формирования подписи: {msg}"),
            Self::ClassicAgeRecipientForbidden => {
                write!(
                    f,
                    "классические получатели age1... запрещены; требуется постквантовый age1pq1..."
                )
            }
            Self::BackupEnvelopeError(msg) => write!(f, "ошибка DR-конверта: {msg}"),
            Self::RollbackEpochDetected {
                provided,
                min_required,
            } => write!(
                f,
                "обнаружена попытка отката security_epoch: получено {provided}, минимум {min_required}"
            ),
            Self::AuditChainBroken { seq, reason } => {
                write!(f, "нарушена целостность Hash-Chain на seq={seq}: {reason}")
            }
            Self::HsmError(msg) => write!(f, "ошибка TPM 2.0 / HSM: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}
