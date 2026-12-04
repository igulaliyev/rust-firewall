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
use firewall_ti_ingestor::{HotDomainFilter, SuffixRadixSnapshot};
use packet_core::{
    PROTO_TCP, PROTO_UDP, parse_ipv4_nfq_slice, parse_ipv6_nfq_slice, parse_tcp, parse_udp,
};
use rustix::net::sockopt::socket_peercred;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

fn main() -> std::process::ExitCode {
    let handoff_sock = std::env::var_os("FIREWALL_L7_GUARD_HANDOFF_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-l7-guard/nfq-handoff.sock"));
    let event_sock = std::env::var_os("FIREWALL_TELEMETRY_L7_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/l7-guard.sock"));
    let ti_snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));
    let cfg_path = std::env::var_os("FIREWALL_L7_GUARD_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/l7-guard-config.json"));

    if let Some(parent) = handoff_sock.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&handoff_sock);
    let Ok(listener) = UnixListener::bind(&handoff_sock) else {
        eprintln!(
            "firewall-l7-guard: не удалось привязать {}",
            handoff_sock.display()
        );
        return std::process::ExitCode::FAILURE;
    };

    let shared_filter = Arc::new(HotDomainFilter::default());
    try_reload_ti_snapshot(&ti_snapshot_path, &shared_filter);
    let bg_filter = Arc::clone(&shared_filter);
    let bg_ti_path = ti_snapshot_path.clone();
    std::thread::spawn(move || {
        let mut last_mtime = None;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if let Ok(meta) = std::fs::metadata(&bg_ti_path)
                && let Ok(mt) = meta.modified()
                && last_mtime != Some(mt)
            {
                try_reload_ti_snapshot(&bg_ti_path, &bg_filter);
                last_mtime = Some(mt);
            }
        }
    });

    eprintln!(
        "firewall-l7-guard listening for SCM_RIGHTS NFQUEUE handoff at {}",
        handoff_sock.display()
    );

    let ips_cfg: IpsConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    // Принимаем SCM_RIGHTS только от root (uid=0, firewall-privileged) и запускаем по воркеру на КАЖДУЮ очередь!
    for incoming in listener.incoming().flatten() {
        let Ok(cred) = socket_peercred(&incoming) else {
            continue;
        };
        let peer_uid = cred.uid.as_raw();
        let allow_self = std::env::var_os("FW_ALLOW_CURRENT_EUID").is_some()
            && peer_uid == rustix::process::geteuid().as_raw();
        if peer_uid != 0 && !allow_self {
            eprintln!("firewall-l7-guard: отклонён handoff от неавторизованного UID={peer_uid}");
            continue;
        }
        let mut tag_buf = [0u8; 64];
        let mut iov = [IoSliceMut::new(&mut tag_buf)];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
        let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
        if let Ok(msg) = recvmsg(incoming.as_fd(), &mut iov, &mut anc, RecvFlags::empty()) {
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

            let mut handles = Vec::new();
            for (fd, qid) in fds.into_iter().zip(qids) {
                let filt = Arc::clone(&shared_filter);
                let cfg_clone = ips_cfg.clone();
                let ev_sock = event_sock.clone();
                handles.push(std::thread::spawn(move || {
                    run_nfq_loop(NfqSocket::from_owned_fd(fd, qid), &ev_sock, cfg_clone, filt);
                }));
            }
            for h in handles {
                let _ = h.join();
            }
            break;
        }
    }
    std::process::ExitCode::SUCCESS
}

fn try_reload_ti_snapshot(path: &std::path::Path, filter: &HotDomainFilter) {
    if let Ok(bytes) = std::fs::read(path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        filter.swap_snapshot(snap);
    }
}

fn run_nfq_loop(
    mut nfq: NfqSocket,
    event_sock: &std::path::Path,
    ips_cfg: IpsConfig,
    filter: Arc<HotDomainFilter>,
) {
    let default_profile = ips_cfg
        .profiles
        .first()
        .cloned()
        .unwrap_or_else(|| IpsProfileConfig {
            id: "default-l7".to_owned(),
            engine: IpsEngine::L7Guard,
            fail_mode: IpsFailMode::Closed,
            enforce_protocol_on_port: true,
            block_tls_ech: false,
            force_no_fastpath: false,
        });
    let fail_verdict = match default_profile.fail_mode {
        IpsFailMode::Closed => firewall_netlink::NfqVerdict::Drop,
        IpsFailMode::OpenWithAlert => firewall_netlink::NfqVerdict::Accept,
    };
    let mut engine = L7GuardEngine::new(ips_cfg, filter);

    while let Ok(pkt) = nfq.recv_packet() {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let Some((src_ip, dst_ip, l4_proto, ttl, l4_slice)) = extract_l3(&pkt.payload) else {
            let _ = nfq.send_verdict_with_mark(pkt.packet_id, fail_verdict, None);
            continue;
        };
        let (src_port, dst_port, tcp_seq, app_payload) = match l4_proto {
            PROTO_TCP => match parse_tcp(l4_slice) {
                Ok(t) => (t.src_port, t.dst_port, t.seq, &l4_slice[t.header_len..]),
                Err(_) => {
                    let _ = nfq.send_verdict_with_mark(pkt.packet_id, fail_verdict, None);
                    continue;
                }
            },
            PROTO_UDP => match parse_udp(l4_slice) {
                Ok(u) => (u.src_port, u.dst_port, 0, &l4_slice[8..]),
                Err(_) => {
                    let _ = nfq.send_verdict_with_mark(pkt.packet_id, fail_verdict, None);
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
            let (v4, l4_slice) = parse_ipv4_nfq_slice(raw).ok()?;
            Some((
                IpAddr::V4(v4.src_ip),
                IpAddr::V4(v4.dst_ip),
                v4.protocol,
                v4.ttl,
                l4_slice,
            ))
        }
        6 => {
            let (v6, l4_slice) = parse_ipv6_nfq_slice(raw).ok()?;
            Some((
                IpAddr::V6(v6.src_ip),
                IpAddr::V6(v6.dst_ip),
                v6.upper_layer_proto,
                v6.hop_limit,
                l4_slice,
            ))
        }
        _ => None,
    }
}
