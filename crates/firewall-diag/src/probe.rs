//! Безопасные диагностические пробы (`ping` без `CAP_NET_RAW` через `SOCK_DGRAM` + `tcping`
//! по закреплённому IP после `anti_ssrf::resolve_and_pin_target`).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrV4, SocketAddrV6, SocketFlags, SocketType,
    connect, ipproto, recv, send, socket_with,
};
use serde::{Deserialize, Serialize};

use crate::anti_ssrf::{SsrfPolicy, resolve_and_pin_target, resolve_and_pin_target_async};

/// Минимальный и максимальный допустимый таймаут диагностических проб.
pub const MIN_PROBE_TIMEOUT_MS: u64 = 100;
pub const MAX_PROBE_TIMEOUT_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub target_ip: IpAddr,
    pub target_port: Option<u16>,
    pub reachable: bool,
    pub rtt_ms: u64,
    pub detail: String,
}

/// Выполняет непривилегированный (`0-cap`, `SOCK_DGRAM` `IPPROTO_ICMP`/`IPPROTO_ICMPV6`) ping
/// со строгой предварительной фильтрацией `SsrfPolicy` и закреплением IP.
pub fn icmp_ping_unprivileged(
    host: &str,
    timeout: Duration,
    policy: &SsrfPolicy,
) -> Result<ProbeResult, String> {
    let pinned = resolve_and_pin_target(host, 1, policy)?;
    icmp_ping_pinned_addr(pinned, timeout)
}

/// Асинхронный вариант `icmp_ping_unprivileged` (DNS-разрешение через `resolve_and_pin_target_async`,
/// блокирующий `SOCK_DGRAM` ICMP вынесен в `tokio::task::spawn_blocking`).
pub async fn icmp_ping_unprivileged_async(
    host: &str,
    timeout: Duration,
    policy: &SsrfPolicy,
) -> Result<ProbeResult, String> {
    let pinned = resolve_and_pin_target_async(host, 1, policy).await?;
    tokio::task::spawn_blocking(move || icmp_ping_pinned_addr(pinned, timeout))
        .await
        .map_err(|e| format!("icmp ping task failed: {e}"))?
}

fn icmp_ping_pinned_addr(pinned: SocketAddr, timeout: Duration) -> Result<ProbeResult, String> {
    let clamped = clamp_timeout(timeout);
    let started = Instant::now();

    let (fd, is_v4) = match pinned.ip() {
        IpAddr::V4(v4) => {
            let fd = socket_with(
                AddressFamily::INET,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                Some(ipproto::ICMP),
            )
            .map_err(|e| {
                format!("SOCK_DGRAM IPPROTO_ICMP unavailable (check ping_group_range): {e}")
            })?;
            set_socket_timeout(&fd, Timeout::Recv, Some(clamped))
                .map_err(|e| format!("SO_RCVTIMEO: {e}"))?;
            set_socket_timeout(&fd, Timeout::Send, Some(clamped))
                .map_err(|e| format!("SO_SNDTIMEO: {e}"))?;
            connect(&fd, &SocketAddrV4::new(v4, 0))
                .map_err(|e| format!("ICMP connect {v4}: {e}"))?;
            (fd, true)
        }
        IpAddr::V6(v6) => {
            let fd = socket_with(
                AddressFamily::INET6,
                SocketType::DGRAM,
                SocketFlags::CLOEXEC,
                Some(ipproto::ICMPV6),
            )
            .map_err(|e| format!("SOCK_DGRAM IPPROTO_ICMPV6 unavailable: {e}"))?;
            set_socket_timeout(&fd, Timeout::Recv, Some(clamped))
                .map_err(|e| format!("SO_RCVTIMEO: {e}"))?;
            set_socket_timeout(&fd, Timeout::Send, Some(clamped))
                .map_err(|e| format!("SO_SNDTIMEO: {e}"))?;
            connect(&fd, &SocketAddrV6::new(v6, 0, 0, 0))
                .map_err(|e| format!("ICMPv6 connect {v6}: {e}"))?;
            (fd, false)
        }
    };

    // Ограниченный Echo Request (16 байт: 8 байт заголовка + 8 байт метки)
    let mut pkt = [0u8; 16];
    pkt[0] = if is_v4 { 8 } else { 128 }; // Echo Request
    pkt[1] = 0; // code
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes()); // seq = 1
    let tag = b"FWDIAG01";
    pkt[8..16].copy_from_slice(tag);

    send(&fd, &pkt, SendFlags::empty()).map_err(|e| format!("ICMP send failed: {e}"))?;

    let mut reply = [0u8; 128];
    match recv(&fd, &mut reply, RecvFlags::empty()) {
        Ok((n, _)) if n >= 16 => {
            let expected_reply_type = if is_v4 { 0 } else { 129 };
            let rtt_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if reply[0] == expected_reply_type && &reply[8..16] == tag {
                Ok(ProbeResult {
                    target_ip: pinned.ip(),
                    target_port: None,
                    reachable: true,
                    rtt_ms,
                    detail: "icmp echo reply received".to_owned(),
                })
            } else {
                Ok(ProbeResult {
                    target_ip: pinned.ip(),
                    target_port: None,
                    reachable: false,
                    rtt_ms,
                    detail: format!("unexpected icmp type {}", reply[0]),
                })
            }
        }
        Ok((n, _)) => Ok(ProbeResult {
            target_ip: pinned.ip(),
            target_port: None,
            reachable: false,
            rtt_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            detail: format!("truncated icmp reply ({n} bytes)"),
        }),
        Err(e) => Ok(ProbeResult {
            target_ip: pinned.ip(),
            target_port: None,
            reachable: false,
            rtt_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            detail: format!("icmp recv timeout/error: {e}"),
        }),
    }
}

/// Выполняет ограниченный по времени TCP handshake (`tcping`) строго на закреплённый IP после `SsrfPolicy`
/// без отправки и чтения каких-либо L7-данных.
pub async fn tcping_pinned(
    host: &str,
    port: u16,
    timeout: Duration,
    policy: &SsrfPolicy,
) -> Result<ProbeResult, String> {
    let pinned: SocketAddr = resolve_and_pin_target_async(host, port, policy).await?;
    let clamped = clamp_timeout(timeout);
    let started = Instant::now();

    match tokio::time::timeout(clamped, tokio::net::TcpStream::connect(pinned)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(ProbeResult {
                target_ip: pinned.ip(),
                target_port: Some(port),
                reachable: true,
                rtt_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                detail: "tcp handshake succeeded".to_owned(),
            })
        }
        Ok(Err(e)) => Ok(ProbeResult {
            target_ip: pinned.ip(),
            target_port: Some(port),
            reachable: false,
            rtt_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            detail: format!("tcp connect error: {e}"),
        }),
        Err(_) => Ok(ProbeResult {
            target_ip: pinned.ip(),
            target_port: Some(port),
            reachable: false,
            rtt_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            detail: "tcp connect timeout".to_owned(),
        }),
    }
}

fn clamp_timeout(timeout: Duration) -> Duration {
    timeout.clamp(
        Duration::from_millis(MIN_PROBE_TIMEOUT_MS),
        Duration::from_millis(MAX_PROBE_TIMEOUT_MS),
    )
}
