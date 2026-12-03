//! Типы ошибок конфигурации и атомарного хранилища ревизий.

use core::fmt;

use firewall_crypto::CryptoError;

/// Ошибки парсинга, крипто-валидации, колец ревизий и оверлея отзыва.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Превышен допустимый размер входного YAML/JSON документа.
    InputTooLarge { actual: usize, max: usize },
    /// Обнаружены запрещённые конструкции YAML (anchors `&`, aliases `*`, merge keys `<<`, кастомные теги `!`).
    YamlAnchorOrAliasForbidden(String),
    /// Превышена максимальная глубина вложенности структуры конфигурации (`> 16`).
    MaxNestingExceeded { depth: usize, max: usize },
    /// Синтаксическая или схемная ошибка YAML/JSON.
    ParseFailed(String),
    /// Ошибка криптографической подписи, JCS или защиты от отката эпохи.
    Crypto(CryptoError),
    /// Ошибка атомарной работы с файловой системой хранилища ревизий.
    StorageIo(String),
    /// Ни один из локальных кандидатов (`Active`, `LKG-1..4`, `Golden`) не прошёл проверку.
    SafeRecoveryLockdownTriggered(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { actual, max } => {
                write!(f, "размер конфигурации {actual} байт превышает лимит {max}")
            }
            Self::YamlAnchorOrAliasForbidden(tok) => {
                write!(
                    f,
                    "запрещённая YAML-конструкция '{tok}' (anchors/aliases/tags отключены)"
                )
            }
            Self::MaxNestingExceeded { depth, max } => {
                write!(
                    f,
                    "превышена максимальная глубина вложенности {depth} (лимит {max})"
                )
            }
            Self::ParseFailed(msg) => write!(f, "ошибка разбора конфигурации: {msg}"),
            Self::Crypto(err) => write!(f, "ошибка криптографии конфигурации: {err}"),
            Self::StorageIo(msg) => write!(f, "ошибка ввода-вывода хранилища ревизий: {msg}"),
            Self::SafeRecoveryLockdownTriggered(msg) => {
                write!(f, "переход в Safe Recovery Lockdown (forwarding=0): {msg}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<CryptoError> for ConfigError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}
