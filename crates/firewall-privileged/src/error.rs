//! Ошибки привилегированного брокера `firewall-privileged`.

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum PrivilegedError {
    Io(io::Error),
    Netlink(firewall_netlink::NetlinkError),
    UnauthorizedPeer { uid: u32, allowed: Vec<u32> },
    InvalidRequest(String),
    RateLimited(String),
}

impl fmt::Display for PrivilegedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O ошибка брокера: {e}"),
            Self::Netlink(e) => write!(f, "Netlink ошибка брокера: {e}"),
            Self::UnauthorizedPeer { uid, allowed } => write!(
                f,
                "отказано SO_PEERCRED: клиент UID={uid}, разрешённые UID={allowed:?}"
            ),
            Self::InvalidRequest(msg) => write!(f, "некорректный запрос к брокеру: {msg}"),
            Self::RateLimited(msg) => write!(f, "превышен лимит запросов к брокеру: {msg}"),
        }
    }
}

impl std::error::Error for PrivilegedError {}

impl From<io::Error> for PrivilegedError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<firewall_netlink::NetlinkError> for PrivilegedError {
    fn from(value: firewall_netlink::NetlinkError) -> Self {
        Self::Netlink(value)
    }
}
