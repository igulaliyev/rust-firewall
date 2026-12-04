//! Безопасная реализация `sd_notify` (`READY=1`, `WATCHDOG=1`) поверх `UnixDatagram`
//! с поддержкой как файловых сокетов, так и абстрактных Linux-сокетов (`@name`).

use std::os::unix::net::{SocketAddr, UnixDatagram};

/// Отправляет состояние (`READY=1`, `WATCHDOG=1`, `STATUS=...`) в сокет `NOTIFY_SOCKET`, если он задан systemd.
pub fn sd_notify(state: &str) -> std::io::Result<bool> {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    sd_notify_to(&sock_path, state)
}

/// Отправляет уведомление в явно указанный адрес сокета (`@abstract` или `/path/to/sock`).
pub fn sd_notify_to(sock_path: &str, state: &str) -> std::io::Result<bool> {
    if sock_path.is_empty() {
        return Ok(false);
    }
    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt as _;
            let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
            sock.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(true);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = abstract_name;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "abstract unix sockets are only supported on Linux",
            ));
        }
    }
    let addr = SocketAddr::from_pathname(sock_path)?;
    sock.send_to_addr(state.as_bytes(), &addr)?;
    Ok(true)
}
