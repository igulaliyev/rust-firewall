//! Ошибки оркестратора политики `firewall-agent`.

use std::fmt;
use std::io;

use firewall_config::ConfigError;
use firewall_crypto::CryptoError;
use firewall_netlink::NetlinkError;
use policy_ir::ValidationError;

#[derive(Debug)]
pub enum AgentError {
    Io(io::Error),
    Config(ConfigError),
    Crypto(CryptoError),
    Validation(Vec<ValidationError>),
    CanaryFailed(Vec<String>),
    Netlink(NetlinkError),
    Broker(String),
    SagaState(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ошибка ввода-вывода агента: {e}"),
            Self::Config(e) => write!(f, "ошибка конфигурации: {e}"),
            Self::Crypto(e) => write!(f, "криптографическая ошибка: {e}"),
            Self::Validation(errs) => {
                write!(f, "ошибки валидации политики ({}): ", errs.len())?;
                for (i, e) in errs.iter().enumerate() {
                    if i > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{}: {}", e.path, e.message)?;
                }
                Ok(())
            }
            Self::CanaryFailed(reasons) => {
                write!(f, "Canary-проверка провалена: {}", reasons.join("; "))
            }
            Self::Netlink(e) => write!(f, "Netlink ошибка датаплейна: {e}"),
            Self::Broker(msg) => write!(f, "ошибка привилегированного брокера: {msg}"),
            Self::SagaState(msg) => write!(f, "ошибка Barrier-First Saga: {msg}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<io::Error> for AgentError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ConfigError> for AgentError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<CryptoError> for AgentError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<NetlinkError> for AgentError {
    fn from(value: NetlinkError) -> Self {
        Self::Netlink(value)
    }
}
