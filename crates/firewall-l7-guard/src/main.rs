//! Демон `firewall-l7-guard` (`0` Linux capabilities): принимает открытые `NFQUEUE` FD по `SCM_RIGHTS`
//! от `firewall-privileged` и запускает inline-инспекцию TLS/QUIC/JA4+ с отправкой вердиктов.

use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use firewall_config::{IpsConfig, IpsEngine, IpsFailMode, IpsProfileConfig};
use firewall_l7_guard::{InspectionPacket, L7GuardEngine, try_emit_event_nonblocking};
use firewall_netlink::NfqSocket;
use firewall_ti_ingestor::HotDomainFilter;
use packet_core::{PROTO_TCP, PROTO_UDP, parse_ipv4, parse_ipv6, parse_tcp, parse_udp};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

fn main() {
    let handoff_sock = std::env::var_os("FIREWALL_L7_GUARD_HANDOFF_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-l7-guard/nfq-handoff.sock"));
    let event_sock = std::env::var_os("FIREWALL_TELEMETRY_L7_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/l7-guard.sock"));

    if let Some(parent) = handoff_sock.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&handoff_sock);
    let Ok(listener) = UnixListener::bind(&handoff_sock) else {
        eprintln!(
            "firewall-l7-guard: не удалось привязать {}",
            handoff_sock.display()
        );
        return;
    };

    eprintln!(
        "firewall-l7-guard listening for SCM_RIGHTS NFQUEUE handoff at {}",
        handoff_sock.display()
    );

    if let Ok((stream, _)) = listener.accept() {
        let mut tag_buf = [0u8; 64];
        let mut iov = [IoSliceMut::new(&mut tag_buf)];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
        let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
        if let Ok(msg) = recvmsg(stream.as_fd(), &mut iov, &mut anc, RecvFlags::empty()) {
            let mut fds: Vec<OwnedFd> = Vec::new();
            for cmsg in anc.drain() {
                if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
                    fds.extend(iter);
                }
            }
            let qids: Vec<u16> = tag_buf[..msg.bytes]
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();

            if let Some((fd, qid)) = fds.into_iter().zip(qids).next() {
                run_nfq_loop(NfqSocket::from_owned_fd(fd, qid), &event_sock);
            }
        }
    }
}

fn run_nfq_loop(mut nfq: NfqSocket, event_sock: &std::path::Path) {
    let filter = Arc::new(HotDomainFilter::default());
    let mut engine = L7GuardEngine::new(IpsConfig::default(), filter);
    let default_profile = IpsProfileConfig {
        id: "default-l7".to_owned(),
        engine: IpsEngine::L7Guard,
        fail_mode: IpsFailMode::Closed,
        enforce_protocol_on_port: true,
        block_tls_ech: false,
        force_no_fastpath: false,
    };

    while let Ok(pkt) = nfq.recv_packet() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let Some((src_ip, dst_ip, l4_proto, ttl, l4_slice)) = extract_l3(&pkt.payload) else {
            let _ = nfq.send_verdict_with_mark(
                pkt.packet_id,
                firewall_netlink::NfqVerdict::Accept,
                None,
            );
            continue;
        };
        let (src_port, dst_port, tcp_seq, app_payload) = match l4_proto {
            PROTO_TCP => match parse_tcp(l4_slice) {
                Ok(t) => (t.src_port, t.dst_port, t.seq, &l4_slice[t.header_len..]),
                Err(_) => {
                    let _ = nfq.send_verdict_with_mark(
                        pkt.packet_id,
                        firewall_netlink::NfqVerdict::Accept,
                        None,
                    );
                    continue;
                }
            },
            PROTO_UDP => match parse_udp(l4_slice) {
                Ok(u) => (u.src_port, u.dst_port, 0, &l4_slice[8..]),
                Err(_) => {
                    let _ = nfq.send_verdict_with_mark(
                        pkt.packet_id,
                        firewall_netlink::NfqVerdict::Accept,
                        None,
                    );
                    continue;
                }
            },
            _ => {
                let _ = nfq.send_verdict_with_mark(
                    pkt.packet_id,
                    firewall_netlink::NfqVerdict::Accept,
                    None,
                );
                continue;
            }
        };

        let ct_id = pkt
            .ct
            .as_ref()
            .and_then(|c| c.ct_id)
            .unwrap_or(pkt.packet_id);
        let is_reply_dir = pkt
            .ct
            .as_ref()
            .and_then(|c| c.src_ip)
            .is_some_and(|orig_src| orig_src != src_ip);

        let dec = engine.inspect_packet(
            &InspectionPacket {
                ct_id,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                l4_proto,
                ttl,
                tcp_seq,
                is_reply_dir,
                is_egress_wan: true,
                current_mark: pkt.mark,
                payload: app_payload,
                now_unix,
            },
            &default_profile,
        );
        if let Some(ev) = &dec.event {
            let _ = try_emit_event_nonblocking(event_sock, ev);
        }
        let _ = nfq.send_verdict_with_mark(pkt.packet_id, dec.verdict, dec.set_mark);
    }
}

fn extract_l3(raw: &[u8]) -> Option<(IpAddr, IpAddr, u8, u8, &[u8])> {
    let version = raw.first()? >> 4;
    match version {
        4 => {
            let v4 = parse_ipv4(raw).ok()?;
            Some((
                IpAddr::V4(v4.src_ip),
                IpAddr::V4(v4.dst_ip),
                v4.protocol,
                v4.ttl,
                &raw[v4.header_len..],
            ))
        }
        6 => {
            let v6 = parse_ipv6(raw).ok()?;
            Some((
                IpAddr::V6(v6.src_ip),
                IpAddr::V6(v6.dst_ip),
                v6.upper_layer_proto,
                v6.hop_limit,
                &raw[v6.header_len..],
            ))
        }
        _ => None,
    }
}
