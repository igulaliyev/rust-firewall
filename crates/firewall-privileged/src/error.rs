//! Ошибки привилегированного брокера `firewall-privileged`.

use std::fmt;
use std::io;

#[derive(Debug)]
pub enum PrivilegedError {
    Io(io::Error),
    Netlink(firewall_netlink::NetlinkError),
    UnauthorizedPeer { uid: u32, expected: u32 },
    InvalidRequest(String),
}

impl fmt::Display for PrivilegedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O ошибка брокера: {e}"),
            Self::Netlink(e) => write!(f, "Netlink ошибка брокера: {e}"),
            Self::UnauthorizedPeer { uid, expected } => write!(
                f,
                "отказано SO_PEERCRED: клиент UID={uid}, ожидался UID={expected}"
            ),
            Self::InvalidRequest(msg) => write!(f, "некорректный запрос к брокеру: {msg}"),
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
