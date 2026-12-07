//! Безопасные диагностические пробы (`ping` без `CAP_NET_RAW` через `SOCK_DGRAM` + `tcping`
//! по закреплённому IP после `anti_ssrf::resolve_and_pin_target`).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_ip_ttl, set_ipv6_unicast_hops, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrV4, SocketAddrV6, SocketFlags, SocketType,
    connect, ipproto, recv, recvfrom, send, sendto, socket_with,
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

/// Строка отчёта чистого Rust Traceroute / MTR по одному значению TTL / Hop Limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracerouteHopDto {
    pub ttl: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_ip: Option<IpAddr>,
    pub sent: u8,
    pub received: u8,
    pub loss_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rtt_ms: Option<u64>,
    pub reached_target: bool,
    pub detail: String,
}

/// Полный результат Zero-Shell Traceroute / MTR (`Looking Glass`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracerouteReportDto {
    pub target: String,
    pub resolved_ip: IpAddr,
    pub mode: String,
    pub max_hops: u8,
    pub probes_per_hop: u8,
    pub reached: bool,
    pub hops: Vec<TracerouteHopDto>,
}

/// Вычисляет контрольную сумму RFC 1071 для ICMPv4 Echo Request (для `SOCK_RAW`).
fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmp_echo_packet(is_v4: bool, ident: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = if is_v4 { 8 } else { 128 };
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"FWTRMTR1");
    if is_v4 {
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    pkt
}

/// Разбирает сырой входящий IPv4/ICMP пакет (`SOCK_RAW` `IPPROTO_ICMP`) и проверяет соответствие `(ident, seq)`.
fn match_raw_icmpv4_reply(
    buf: &[u8],
    expected_ident: u16,
    expected_seq: u16,
) -> Option<(bool, &'static str)> {
    if buf.len() < 20 || (buf[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(buf[0] & 0x0F) * 4;
    if ihl < 20 || buf.len() < ihl + 8 {
        return None;
    }
    let icmp = &buf[ihl..];
    let icmp_type = icmp[0];
    match icmp_type {
        // Echo Reply
        0 => {
            let id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if id == expected_ident && seq == expected_seq {
                Some((true, "echo_reply"))
            } else {
                None
            }
        }
        // Time Exceeded (11) or Destination Unreachable (3) — embedded original IPv4 + 8 bytes ICMP
        11 | 3 => {
            if icmp.len() < 8 + 20 {
                return None;
            }
            let inner = &icmp[8..];
            let inner_ihl = usize::from(inner[0] & 0x0F) * 4;
            if inner_ihl < 20 || inner.len() < inner_ihl + 8 || inner[9] != 1 {
                return None;
            }
            let inner_icmp = &inner[inner_ihl..];
            let id = u16::from_be_bytes([inner_icmp[4], inner_icmp[5]]);
            let seq = u16::from_be_bytes([inner_icmp[6], inner_icmp[7]]);
            if id == expected_ident && seq == expected_seq {
                let reason = if icmp_type == 11 {
                    "time_exceeded"
                } else {
                    "dest_unreachable"
                };
                Some((icmp_type == 3, reason))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Разбирает сырой входящий ICMPv6 пакет (`SOCK_RAW` `IPPROTO_ICMPV6`, без внешнего IPv6 заголовка).
fn match_raw_icmpv6_reply(
    icmp: &[u8],
    expected_ident: u16,
    expected_seq: u16,
) -> Option<(bool, &'static str)> {
    if icmp.len() < 8 {
        return None;
    }
    match icmp[0] {
        // Echo Reply
        129 => {
            let id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            if id == expected_ident && seq == expected_seq {
                Some((true, "echo_reply"))
            } else {
                None
            }
        }
        // Time Exceeded (3) or Destination Unreachable (1) — embedded original IPv6 (40B) + 8B ICMPv6
        3 | 1 => {
            if icmp.len() < 8 + 40 + 8 {
                return None;
            }
            let inner = &icmp[8..];
            if inner[6] != 58 {
                return None;
            }
            let inner_icmp = &inner[40..];
            let id = u16::from_be_bytes([inner_icmp[4], inner_icmp[5]]);
            let seq = u16::from_be_bytes([inner_icmp[6], inner_icmp[7]]);
            if id == expected_ident && seq == expected_seq {
                let reason = if icmp[0] == 3 {
                    "time_exceeded"
                } else {
                    "dest_unreachable"
                };
                Some((icmp[0] == 1, reason))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Выполняет синхронный Zero-Shell Traceroute/MTR к уже проверенному `SsrfPolicy` IP-адресу.
/// При наличии `CAP_NET_RAW` (в `firewall-privileged`) использует `SOCK_RAW` для точного чтения
/// промежуточных `ICMP Time Exceeded`; в непривилегированном режиме автоматически переходит на `SOCK_DGRAM`.
pub fn traceroute_mtr_pinned_ip(
    target_ip: IpAddr,
    target_label: &str,
    max_hops: u8,
    probes_per_hop: u8,
    timeout_ms: u64,
) -> Result<TracerouteReportDto, String> {
    let clamped_hops = max_hops.clamp(1, 30);
    let clamped_probes = probes_per_hop.clamp(1, 3);
    let probe_timeout = Duration::from_millis(timeout_ms.clamp(100, 1_500));
    let deadline = Instant::now() + Duration::from_secs(12);
    let is_v4 = target_ip.is_ipv4();
    let ident: u16 = u16::try_from(std::process::id() & 0xFFFF).unwrap_or(0x4657) ^ 0x4657;

    let (fd, is_raw, mode_str) = match target_ip {
        IpAddr::V4(_) => {
            if let Ok(raw_fd) = socket_with(
                AddressFamily::INET,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(ipproto::ICMP),
            ) {
                (raw_fd, true, "raw_icmp")
            } else {
                let dgram_fd = socket_with(
                    AddressFamily::INET,
                    SocketType::DGRAM,
                    SocketFlags::CLOEXEC,
                    Some(ipproto::ICMP),
                )
                .map_err(|e| format!("ICMP socket unavailable: {e}"))?;
                (dgram_fd, false, "dgram_unprivileged")
            }
        }
        IpAddr::V6(_) => {
            if let Ok(raw_fd) = socket_with(
                AddressFamily::INET6,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(ipproto::ICMPV6),
            ) {
                (raw_fd, true, "raw_icmpv6")
            } else {
                let dgram_fd = socket_with(
                    AddressFamily::INET6,
                    SocketType::DGRAM,
                    SocketFlags::CLOEXEC,
                    Some(ipproto::ICMPV6),
                )
                .map_err(|e| format!("ICMPv6 socket unavailable: {e}"))?;
                (dgram_fd, false, "dgram_unprivileged")
            }
        }
    };

    set_socket_timeout(&fd, Timeout::Recv, Some(probe_timeout))
        .map_err(|e| format!("SO_RCVTIMEO: {e}"))?;
    set_socket_timeout(&fd, Timeout::Send, Some(probe_timeout))
        .map_err(|e| format!("SO_SNDTIMEO: {e}"))?;

    let mut hops = Vec::new();
    let mut overall_reached = false;
    let mut seq_counter: u16 = 1;
    let mut rx_buf = [0u8; 512];

    for ttl in 1..=clamped_hops {
        if Instant::now() >= deadline {
            break;
        }
        if is_v4 {
            set_ip_ttl(&fd, u32::from(ttl)).map_err(|e| format!("IP_TTL({ttl}): {e}"))?;
        } else {
            set_ipv6_unicast_hops(&fd, Some(ttl))
                .map_err(|e| format!("IPV6_UNICAST_HOPS({ttl}): {e}"))?;
        }

        let mut hop_ip: Option<IpAddr> = None;
        let mut rtts: Vec<u64> = Vec::new();
        let mut hop_reached = false;
        let mut detail = "timeout".to_owned();

        for _ in 0..clamped_probes {
            if Instant::now() >= deadline {
                break;
            }
            let seq = seq_counter;
            seq_counter = seq_counter.wrapping_add(1).max(1);
            let pkt = build_icmp_echo_packet(is_v4, ident, seq);
            let started = Instant::now();
            let send_res = match target_ip {
                IpAddr::V4(v4) => sendto(&fd, &pkt, SendFlags::empty(), &SocketAddrV4::new(v4, 0)),
                IpAddr::V6(v6) => sendto(
                    &fd,
                    &pkt,
                    SendFlags::empty(),
                    &SocketAddrV6::new(v6, 0, 0, 0),
                ),
            };
            if let Err(e) = send_res {
                detail = format!("send error: {e}");
                continue;
            }

            let probe_deadline = started + probe_timeout;
            while Instant::now() < probe_deadline {
                match recvfrom(&fd, &mut rx_buf, RecvFlags::empty()) {
                    Ok((n, _, peer_any)) => {
                        let rtt_ms =
                            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let peer_ip = peer_any
                            .and_then(|a| SocketAddr::try_from(a).ok())
                            .map(|s| s.ip());
                        if is_raw {
                            let matched = if is_v4 {
                                match_raw_icmpv4_reply(&rx_buf[..n], ident, seq)
                            } else {
                                match_raw_icmpv6_reply(&rx_buf[..n], ident, seq)
                            };
                            if let Some((reached_flag, kind)) = matched {
                                hop_ip = hop_ip.or(peer_ip);
                                rtts.push(rtt_ms);
                                detail = kind.to_owned();
                                if reached_flag || peer_ip == Some(target_ip) {
                                    hop_reached = true;
                                }
                                break;
                            }
                        } else if n >= 16 && &rx_buf[8..16] == b"FWTRMTR1" {
                            let expected_type = if is_v4 { 0 } else { 129 };
                            if rx_buf[0] == expected_type {
                                hop_ip = peer_ip.or(Some(target_ip));
                                rtts.push(rtt_ms);
                                detail = "echo_reply".to_owned();
                                hop_reached = true;
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let received = u8::try_from(rtts.len()).unwrap_or(clamped_probes);
        let loss_pct = if clamped_probes == 0 {
            100
        } else {
            u8::try_from(
                (u16::from(clamped_probes.saturating_sub(received)) * 100)
                    / u16::from(clamped_probes),
            )
            .unwrap_or(100)
        };
        let min_rtt_ms = rtts.iter().copied().min();
        let max_rtt_ms = rtts.iter().copied().max();
        let avg_rtt_ms = if rtts.is_empty() {
            None
        } else {
            let sum: u64 = rtts.iter().copied().sum();
            Some(sum / (rtts.len() as u64))
        };

        hops.push(TracerouteHopDto {
            ttl,
            hop_ip,
            sent: clamped_probes,
            received,
            loss_pct,
            min_rtt_ms,
            avg_rtt_ms,
            max_rtt_ms,
            reached_target: hop_reached,
            detail,
        });
        if hop_reached {
            overall_reached = true;
            break;
        }
    }

    Ok(TracerouteReportDto {
        target: target_label.to_owned(),
        resolved_ip: target_ip,
        mode: mode_str.to_owned(),
        max_hops: clamped_hops,
        probes_per_hop: clamped_probes,
        reached: overall_reached,
        hops,
    })
}

/// Асинхронный Zero-Shell Traceroute / MTR со строгой Anti-SSRF валидацией `SsrfPolicy`.
pub async fn traceroute_mtr_pinned(
    host: &str,
    max_hops: u8,
    probes_per_hop: u8,
    timeout_ms: u64,
    policy: &SsrfPolicy,
) -> Result<TracerouteReportDto, String> {
    let pinned = resolve_and_pin_target_async(host, 33434, policy).await?;
    let label = host.trim().to_owned();
    tokio::task::spawn_blocking(move || {
        traceroute_mtr_pinned_ip(pinned.ip(), &label, max_hops, probes_per_hop, timeout_ms)
    })
    .await
    .map_err(|e| format!("traceroute task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_icmpv4_parser_matches_echo_and_time_exceeded_packets() {
        let echo_req = build_icmp_echo_packet(true, 0x1234, 7);
        // Synthetic IPv4 header (20B) + ICMP Echo Reply
        let mut reply_pkt = vec![
            0x45, 0, 0, 36, 0, 0, 0, 0, 64, 1, 0, 0, 1, 1, 1, 1, 10, 0, 0, 1,
        ];
        let mut echo_rep = echo_req;
        echo_rep[0] = 0; // Echo Reply
        reply_pkt.extend_from_slice(&echo_rep);
        assert_eq!(
            match_raw_icmpv4_reply(&reply_pkt, 0x1234, 7),
            Some((true, "echo_reply"))
        );
        assert_eq!(match_raw_icmpv4_reply(&reply_pkt, 0x1234, 8), None);

        // Synthetic IPv4 header + ICMP Time Exceeded (type 11) embedding original IPv4 + echo_req
        let mut te_pkt = vec![
            0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 254, 10, 0, 0, 1,
        ];
        te_pkt.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
        te_pkt.extend_from_slice(&[
            0x45, 0, 0, 36, 0, 0, 0, 0, 1, 1, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1,
        ]);
        te_pkt.extend_from_slice(&echo_req[..8]);
        assert_eq!(
            match_raw_icmpv4_reply(&te_pkt, 0x1234, 7),
            Some((false, "time_exceeded"))
        );
    }

    #[tokio::test]
    async fn traceroute_rejects_loopback_under_default_ssrf_policy() {
        let err = traceroute_mtr_pinned("127.0.0.1", 4, 1, 200, &SsrfPolicy::default()).await;
        assert!(err.is_err(), "SSRF policy must reject loopback target");
    }
}
