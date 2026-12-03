//! Ошибки чисто Rust реализации Netlink data plane.

use std::fmt;
use std::io;

/// Ошибка уровня Netlink / компиляции правил `nf_tables` / `ctnetlink` / `rtnetlink`.
#[derive(Debug)]
pub enum NetlinkError {
    Io(io::Error),
    KernelAck {
        code: i32,
        extack_msg: Option<String>,
        seq: u32,
    },
    InvalidWire(&'static str),
    CompileError(String),
}

impl fmt::Display for NetlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Netlink I/O ошибка: {e}"),
            Self::KernelAck {
                code,
                extack_msg,
                seq,
            } => {
                if let Some(msg) = extack_msg {
                    write!(f, "Netlink ACK seq={seq} errno={code}: {msg}")
                } else {
                    write!(f, "Netlink ACK seq={seq} errno={code}")
                }
            }
            Self::InvalidWire(reason) => write!(f, "некорректный wire-формат Netlink: {reason}"),
            Self::CompileError(msg) => write!(f, "ошибка компиляции Netlink-плана: {msg}"),
        }
    }
}

impl std::error::Error for NetlinkError {}

impl From<io::Error> for NetlinkError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
