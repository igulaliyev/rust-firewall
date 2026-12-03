//! Минимальная безопасная реализация `sd_notify` (`READY=1`, `WATCHDOG=1`) поверх UnixDatagram.

use std::os::unix::net::UnixDatagram;

/// Отправляет состояние (`READY=1`, `WATCHDOG=1`, `STATUS=...`) в сокет `NOTIFY_SOCKET`, если он задан systemd.
pub fn sd_notify(state: &str) -> std::io::Result<bool> {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    if sock_path.is_empty() {
        return Ok(false);
    }
    let sock = UnixDatagram::unbound()?;
    sock.send_to(state.as_bytes(), &sock_path)?;
    Ok(true)
}
