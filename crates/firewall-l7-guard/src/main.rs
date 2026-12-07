//! Демон `firewall-l7-guard` (`0` Linux capabilities): принимает открытые `NFQUEUE` FD по `SCM_RIGHTS`
//! от `firewall-privileged` и запускает inline-инспекцию TLS/QUIC/JA4+ с отправкой вердиктов.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};

use firewall_config::{IpsConfig, IpsFailMode};
use firewall_l7_guard::{InspectionPacket, ShardedL7Guard, try_emit_event_nonblocking};
use firewall_netlink::NfqSocket;
use firewall_ti_ingestor::{HotDomainFilter, SuffixRadixSnapshot};
use packet_core::{
    PROTO_TCP, PROTO_UDP, parse_ipv4_nfq_slice, parse_ipv6_nfq_slice, parse_tcp, parse_udp,
};
use rustix::net::sockopt::socket_peercred;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use serde::Deserialize;

#[derive(Deserialize)]
struct TiJa4SnapshotFile {
    #[serde(default)]
    ja4: Vec<String>,
}

#[derive(Deserialize)]
struct L7ObjectsSnapshotFile {
    #[serde(default)]
    domains: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    urls: BTreeMap<String, Vec<String>>,
}

fn try_reload_l7_objects(path: &std::path::Path, guard: &ShardedL7Guard) {
    if let Ok(bytes) = std::fs::read(path)
        && let Ok(parsed) = serde_json::from_slice::<L7ObjectsSnapshotFile>(&bytes)
    {
        guard.reload_l7_objects(parsed.domains, parsed.urls);
    }
}

fn try_reload_ja4_snapshot(path: &std::path::Path, guard: &ShardedL7Guard) {
    if let Ok(bytes) = std::fs::read(path)
        && let Ok(parsed) = serde_json::from_slice::<TiJa4SnapshotFile>(&bytes)
    {
        guard.reload_blocked_ja4(parsed.ja4.into_iter().collect());
    }
}

fn reconcile_active_queues_to_desired(
    active_queues: &Mutex<BTreeMap<u16, Arc<AtomicBool>>>,
    desired: &BTreeSet<u16>,
) {
    let mut guard = active_queues
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let to_stop: Vec<u16> = guard
        .keys()
        .copied()
        .filter(|qid| !desired.contains(qid))
        .collect();
    for qid in to_stop {
        if let Some(flag) = guard.remove(&qid) {
            flag.store(true, Ordering::Release);
        }
    }
}

fn desired_queues_from_ips_cfg(cfg: &IpsConfig) -> BTreeSet<u16> {
    if !cfg.enabled {
        return BTreeSet::new();
    }
    let (start, end) = cfg.l7_guard_nfq_range;
    if start > end {
        return BTreeSet::new();
    }
    (start..=end).collect()
}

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
    let ti_ja4_path = std::env::var_os("FIREWALL_TI_JA4_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            ti_snapshot_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-ti/ja4.json"),
                |p| p.join("ja4.json"),
            )
        });
    let cfg_path = std::env::var_os("FIREWALL_L7_GUARD_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-config/l7-guard-config.json"));
    let l7_objects_path = std::env::var_os("FIREWALL_L7_OBJECTS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            cfg_path.parent().map_or_else(
                || PathBuf::from("/run/firewall-config/l7-objects.json"),
                |p| p.join("l7-objects.json"),
            )
        });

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
    let _ = listener.set_nonblocking(true);

    let shared_filter = Arc::new(HotDomainFilter::default());
    try_reload_ti_snapshot(&ti_snapshot_path, &shared_filter);
    let ips_cfg: IpsConfig = std::fs::read(&cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let shared_guard = Arc::new(ShardedL7Guard::new(ips_cfg, Arc::clone(&shared_filter)));
    try_reload_ja4_snapshot(&ti_ja4_path, &shared_guard);
    try_reload_l7_objects(&l7_objects_path, &shared_guard);
    let fatal_worker_error = Arc::new(AtomicBool::new(false));
    let active_queues: Arc<Mutex<BTreeMap<u16, Arc<AtomicBool>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    // Выделенный неблокирующий поток отправки телеметрии (во избежание сисколлов send_to в NFQUEUE-петле)
    let (ev_tx, ev_rx) = std::sync::mpsc::sync_channel::<firewall_l7_guard::L7GuardEvent>(2048);
    let telemetry_sock_bg = event_sock.clone();
    std::thread::spawn(move || {
        while let Ok(ev) = ev_rx.recv() {
            let _ = try_emit_event_nonblocking(&telemetry_sock_bg, &ev);
        }
    });

    let bg_filter = Arc::clone(&shared_filter);
    let bg_guard = Arc::clone(&shared_guard);
    let bg_queues = Arc::clone(&active_queues);
    let bg_ti_path = ti_snapshot_path.clone();
    let bg_ja4_path = ti_ja4_path.clone();
    let bg_cfg_path = cfg_path.clone();
    let bg_l7_obj_path = l7_objects_path.clone();
    std::thread::spawn(move || {
        let mut last_ti_mtime = None;
        let mut last_ja4_mtime = None;
        let mut last_cfg_mtime = None;
        let mut last_obj_mtime = None;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if let Ok(meta) = std::fs::metadata(&bg_ti_path)
                && let Ok(mt) = meta.modified()
                && last_ti_mtime != Some(mt)
            {
                try_reload_ti_snapshot(&bg_ti_path, &bg_filter);
                last_ti_mtime = Some(mt);
            }
            if let Ok(meta) = std::fs::metadata(&bg_ja4_path)
                && let Ok(mt) = meta.modified()
                && last_ja4_mtime != Some(mt)
            {
                try_reload_ja4_snapshot(&bg_ja4_path, &bg_guard);
                last_ja4_mtime = Some(mt);
            }
            if let Ok(meta) = std::fs::metadata(&bg_l7_obj_path)
                && let Ok(mt) = meta.modified()
                && last_obj_mtime != Some(mt)
            {
                try_reload_l7_objects(&bg_l7_obj_path, &bg_guard);
                last_obj_mtime = Some(mt);
            }
            if let Ok(meta) = std::fs::metadata(&bg_cfg_path)
                && let Ok(mt) = meta.modified()
                && last_cfg_mtime != Some(mt)
                && let Ok(bytes) = std::fs::read(&bg_cfg_path)
                && let Ok(new_cfg) = serde_json::from_slice::<IpsConfig>(&bytes)
            {
                let desired = desired_queues_from_ips_cfg(&new_cfg);
                reconcile_active_queues_to_desired(&bg_queues, &desired);
                bg_guard.reload_config(new_cfg);
                last_cfg_mtime = Some(mt);
            }
        }
    });

    eprintln!(
        "firewall-l7-guard listening for SCM_RIGHTS NFQUEUE handoff at {}",
        handoff_sock.display()
    );

    // Постоянно слушаем handoff-сокет: при расширении диапазона очередей запускаем новые воркеры,
    // при фатальной ошибке любого воркера немедленно выходим с `ExitCode::FAILURE` (чтобы systemd перезапустил демон).
    loop {
        if fatal_worker_error.load(Ordering::Acquire) {
            eprintln!(
                "firewall-l7-guard: фатальная ошибка NFQUEUE-воркера, завершаем процесс с FAILURE"
            );
            return std::process::ExitCode::FAILURE;
        }
        let incoming = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(_) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        let _ = incoming.set_nonblocking(false);
        let _ = incoming.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let Ok(cred) = socket_peercred(&incoming) else {
            continue;
        };
        let peer_uid = cred.uid.as_raw();
        #[cfg(all(debug_assertions, not(feature = "appliance-release")))]
        let allow_self = std::env::var_os("FW_ALLOW_CURRENT_EUID").is_some()
            && peer_uid == rustix::process::geteuid().as_raw();
        #[cfg(not(all(debug_assertions, not(feature = "appliance-release"))))]
        let allow_self = false;
        if peer_uid != 0 && !allow_self {
            eprintln!("firewall-l7-guard: отклонён handoff от неавторизованного UID={peer_uid}");
            continue;
        }
        let mut tag_buf = [0u8; 256];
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
            let payload = &tag_buf[..msg.bytes];
            if fds.is_empty() && payload.starts_with(b"SYNC") {
                let desired: BTreeSet<u16> = payload[4..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                reconcile_active_queues_to_desired(&active_queues, &desired);
                continue;
            }
            let qids: Vec<u16> = payload
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();

            // Обновляем IPS-конфиг перед запуском воркеров
            if let Ok(bytes) = std::fs::read(&cfg_path)
                && let Ok(new_cfg) = serde_json::from_slice::<IpsConfig>(&bytes)
            {
                shared_guard.reload_config(new_cfg);
            }

            for (fd, qid) in fds.into_iter().zip(qids) {
                let stop_flag = Arc::new(AtomicBool::new(false));
                let inserted = {
                    let mut guard = active_queues
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let std::collections::btree_map::Entry::Vacant(entry) = guard.entry(qid) {
                        entry.insert(Arc::clone(&stop_flag));
                        true
                    } else {
                        false
                    }
                };
                if !inserted {
                    continue;
                }
                let guard_ref = Arc::clone(&shared_guard);
                let worker_ev_tx = ev_tx.clone();
                let fatal_ref = Arc::clone(&fatal_worker_error);
                let active_ref = Arc::clone(&active_queues);
                std::thread::spawn(move || {
                    let outcome = run_nfq_loop_interruptible(
                        NfqSocket::from_owned_fd(fd, qid),
                        &worker_ev_tx,
                        guard_ref,
                        &stop_flag,
                    );
                    if let Ok(mut g) = active_ref.lock() {
                        g.remove(&qid);
                    }
                    if outcome.is_err() {
                        fatal_ref.store(true, Ordering::Release);
                    }
                });
            }
        }
    }
}

fn try_reload_ti_snapshot(path: &std::path::Path, filter: &HotDomainFilter) {
    if let Ok(bytes) = std::fs::read(path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        filter.swap_snapshot(snap);
    }
}

fn run_nfq_loop_interruptible(
    mut nfq: NfqSocket,
    ev_tx: &std::sync::mpsc::SyncSender<firewall_l7_guard::L7GuardEvent>,
    guard: Arc<ShardedL7Guard>,
    stop: &AtomicBool,
) -> Result<(), String> {
    loop {
        let pkt = match nfq.recv_packet_interruptible(stop) {
            Ok(Some(p)) => p,
            Ok(None) => {
                let _ = nfq.unbind_queue();
                return Ok(());
            }
            Err(e) => {
                eprintln!(
                    "firewall-l7-guard: фатальная ошибка recv_packet на очереди {} (пережито ENOBUFS={}): {e}",
                    nfq.queue_id(),
                    nfq.enobufs_count()
                );
                return Err(e.to_string());
            }
        };
        let profile = guard.default_profile();
        let fail_verdict = match profile.fail_mode {
            IpsFailMode::Closed => firewall_netlink::NfqVerdict::Drop,
            IpsFailMode::OpenWithAlert => firewall_netlink::NfqVerdict::Accept,
        };
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        let Some((wire_src_ip, wire_dst_ip, l4_proto, ttl, l4_slice)) = extract_l3(&pkt.payload)
        else {
            let _ = nfq.send_verdict_with_mark(pkt.packet_id, fail_verdict, None);
            continue;
        };
        let (wire_src_port, wire_dst_port, tcp_seq, app_payload) = match l4_proto {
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

        // 1. Никогда не подставляем монотонно растущий `pkt.packet_id` вместо `ct_id`!
        let ct_id = pkt.ct.as_ref().and_then(|c| c.ct_id).unwrap_or(0);
        // 2. Определяем точное направление через ядерный `NFQA_CT_INFO` (`>= 3` == `IP_CT_IS_REPLY`),
        //    с резервной проверкой по `CTA_TUPLE_ORIG` (защищает от Hairpin/SNAT/DNAT асимметрии!).
        let is_reply_dir = pkt.ct_info.map_or_else(
            || {
                pkt.ct
                    .as_ref()
                    .and_then(|c| c.src_ip)
                    .is_some_and(|orig_src| orig_src != wire_src_ip)
            },
            |ci| ci >= 3,
        );
        // 3. Канонизируем `(src_ip, dst_ip, src_port, dst_port)` по `CTA_TUPLE_ORIG` (при наличии),
        //    чтобы даже при SNAT/DNAT с трансляцией порта C2S и S2C попадали в один `FlowTrackKey`!
        let (src_ip, dst_ip, src_port, dst_port) = if let Some(ct) = pkt.ct.as_ref()
            && let (Some(os), Some(od), Some(osp), Some(odp)) =
                (ct.src_ip, ct.dst_ip, ct.src_port, ct.dst_port)
        {
            if is_reply_dir {
                (od, os, odp, osp)
            } else {
                (os, od, osp, odp)
            }
        } else {
            (wire_src_ip, wire_dst_ip, wire_src_port, wire_dst_port)
        };
        // 4. Сохраняем ВСЕ биты `ct mark` (Multi-WAN, QoS, `MARK_IPS_NO_FASTPATH`, `MARK_IPS_DEEP_DPI_REQ`)!
        let current_mark = pkt.ct.as_ref().and_then(|c| c.mark).unwrap_or(pkt.mark) | pkt.mark;
        // 5. Сохраняем реальный пост-DNAT серверный порт (для `never_bypass_ports` и `enforce_protocol_on_port`).
        let wire_server_port = if is_reply_dir {
            wire_src_port
        } else {
            wire_dst_port
        };

        let dec = guard.inspect_packet_with_wire_server_port(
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
                current_mark,
                payload: app_payload,
                now_unix,
            },
            &profile,
            Some(wire_server_port),
        );
        if let Some(ev) = dec.event {
            let _ = ev_tx.try_send(ev);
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
