//! P1 Enterprise привилегированные операции брокера:
//! - передача открытых `NFQUEUE` сокетов непривилегированному `firewall-l7-guard` через 100% safe `SCM_RIGHTS` (`IPS-01`);
//! - настройка `WireGuard` (`GENL`), `TC` + 7-уровневой `RPDB`;
//! - адресный сброс `conntrack` по маске `CTA_MARK` (`Multi-WAN`) и списку CIDR (`EDL`/`Posture`);
//! - `HA Promote` с фильтрацией отозванных/карантинных сессий, снятием `IPS_BYPASS` при `IPS_DEEP_DPI_REQ`
//!   и per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` строго для `TCP_CONNTRACK_ESTABLISHED`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use firewall_netlink::uapi::{
    MARK_IPS_BYPASS, MARK_IPS_DEEP_DPI_REQ, META_IPS_VERDICT_PENDING, TCP_CONNTRACK_ESTABLISHED,
};
use firewall_netlink::{
    ConntrackEntrySummary, CtNetlinkClient, GenlClient, NflogRawEvent, NfqSocket, NftNetlinkClient,
    RtNetlinkClient, TcNetlinkClient, WgDeviceNetlinkSpec, XfrmNetlinkClient, XfrmPolicySpec,
    build_seven_tier_rpdb, build_tc_plan, encode_dai_v4_key, encode_ndp_v6_key,
};
use firewall_services::{
    BindingSyncDiff, Bird2ControlClient, BridgeBindingTable, IpsecXfrmConnSpec, KeaControlClient,
    MstpdControlClient, StrongSwanViciClient, ViciSectionItem,
};
use ipnet::IpNet;
use policy_ir::{CtRuleLabel, PolicyIr};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::sockopt::socket_peercred;
use rustix::net::{
    AddressFamily as RustixAf, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrV6, SocketFlags, SocketType,
    ipproto, recvmsg, sendmsg, sendto, socket_with,
};

use crate::error::PrivilegedError;
use crate::p2_ops::{
    load_tc_egress_edt_prog, load_tc_ingress_policer_prog, load_tc_rtt_telemetry_prog,
};

/// Максимум файловых дескрипторов в одном `SCM_RIGHTS` сообщении.
pub const MAX_SCM_RIGHTS_FDS: usize = 16;

/// Максимальное суммарное число `NFQUEUE` очередей IPS (передаются пачками по `MAX_SCM_RIGHTS_FDS`).
pub const MAX_NFQ_QUEUES_TOTAL: usize = 64;

/// Отправляет массив файловых дескрипторов поверх `UnixStream` через `SCM_RIGHTS` (100% без `unsafe`).
pub fn send_scm_rights_fds(
    sock: &StdUnixStream,
    tag: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<(), PrivilegedError> {
    if fds.is_empty() || fds.len() > MAX_SCM_RIGHTS_FDS {
        return Err(PrivilegedError::InvalidRequest(format!(
            "количество передаваемых FD ({}) вне допустимого диапазона 1..={MAX_SCM_RIGHTS_FDS}",
            fds.len()
        )));
    }
    let payload = if tag.is_empty() { b"NFQ" } else { tag };
    let iov = [IoSlice::new(payload)];
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
    let mut anc = SendAncillaryBuffer::new(&mut cmsg_space);
    if !anc.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(PrivilegedError::InvalidRequest(
            "недостаточно места в cmsg буфере для SCM_RIGHTS".to_owned(),
        ));
    }
    sendmsg(sock.as_fd(), &iov, &mut anc, SendFlags::NOSIGNAL).map_err(std::io::Error::from)?;
    Ok(())
}

/// Принимает файловые дескрипторы поверх `UnixStream` через `SCM_RIGHTS` и выставляет `FD_CLOEXEC`
/// на каждом полученном `OwnedFd` (100% без `unsafe`).
pub fn recv_scm_rights_fds(
    sock: &StdUnixStream,
    max_tag_len: usize,
) -> Result<(Vec<u8>, Vec<OwnedFd>), PrivilegedError> {
    let mut tag_buf = vec![0u8; max_tag_len.clamp(16, 4096)];
    let mut iov = [IoSliceMut::new(&mut tag_buf)];
    let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(16))];
    let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
    let msg = recvmsg(sock.as_fd(), &mut iov, &mut anc, RecvFlags::empty())
        .map_err(std::io::Error::from)?;
    tag_buf.truncate(msg.bytes);

    let mut received = Vec::new();
    for cmsg in anc.drain() {
        if let RecvAncillaryMessage::ScmRights(iter) = cmsg {
            for fd in iter {
                let _ = fcntl_setfd(&fd, FdFlags::CLOEXEC);
                received.push(fd);
            }
        }
    }
    Ok((tag_buf, received))
}

/// Отфильтрованная и очищенная запись conntrack, готовая к инъекции при `HA Promote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedHaPromoteItem {
    pub entry: ConntrackEntrySummary,
    pub sanitized_mark: u32,
    pub set_tcp_be_liberal: bool,
}

/// Итоговый отчёт санитарного фильтра `HA Promote`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HaPromoteFilterReport {
    pub accepted: Vec<SanitizedHaPromoteItem>,
    pub dropped_revoked: usize,
    pub dropped_quarantined: usize,
    pub dropped_malformed: usize,
    pub cleared_bypass_for_dpi: usize,
}

/// Детерминированный санитарный фильтр при промоуте `Standby -> Active` (`HA-03/HA-05/IPS-05`):
/// 1. Строго валидирует оба кортежа `CTA_TUPLE_ORIG`/`CTA_TUPLE_REPLY` через `parse_tuple_strict`
///    и пересобирает их канонически (исключает NLA-smuggling).
/// 2. Отбрасывает сессии с IP из `revoked_cidrs` или `revoked_labels` (`RevocationOverlayV1`).
/// 3. Отбрасывает сессии с IP из `quarantine_cidrs` (`@posture_quarantine`).
/// 4. Снимает временный бит `META_IPS_VERDICT_PENDING`, и если у сессии установлен `MARK_IPS_DEEP_DPI_REQ`,
///    принудительно сбрасывает `MARK_IPS_BYPASS` (исключает обход глубокого DPI после failover).
/// 5. Выставляет `set_tcp_be_liberal = true` СТРОГО на записях `TCP` в состоянии `TCP_CONNTRACK_ESTABLISHED`
///    (глобальный `nf_conntrack_tcp_be_liberal` остаётся `0`!).
#[must_use]
pub fn filter_and_sanitize_ha_promote_entries(
    entries: &[ConntrackEntrySummary],
    revoked_cidrs: &[IpNet],
    quarantine_cidrs: &[IpNet],
    revoked_labels: &[CtRuleLabel],
) -> HaPromoteFilterReport {
    let mut report = HaPromoteFilterReport::default();
    let revoked_label_set: std::collections::BTreeSet<[u8; 16]> =
        revoked_labels.iter().map(|lbl| lbl.to_be_bytes()).collect();
    let revoked_ip_set = policy_ir::IpIntervalSet::from_ip_nets(revoked_cidrs);
    let quarantine_ip_set = policy_ir::IpIntervalSet::from_ip_nets(quarantine_cidrs);

    for entry in entries {
        let Ok(orig) = firewall_netlink::parse_tuple_strict(entry.family, &entry.tuple_orig_raw)
        else {
            report.dropped_malformed += 1;
            continue;
        };
        let Ok(reply) = firewall_netlink::parse_tuple_strict(entry.family, &entry.tuple_reply_raw)
        else {
            report.dropped_malformed += 1;
            continue;
        };
        if orig.l4_proto != reply.l4_proto
            || entry.src_ip.is_some_and(|ip| ip != orig.src_ip)
            || entry.dst_ip.is_some_and(|ip| ip != orig.dst_ip)
            || entry.reply_src_ip.is_some_and(|ip| ip != reply.src_ip)
            || entry.reply_dst_ip.is_some_and(|ip| ip != reply.dst_ip)
            || entry.l4_proto.is_some_and(|p| p != orig.l4_proto)
            || entry.src_port.is_some_and(|p| p != orig.src_port)
            || entry.dst_port.is_some_and(|p| p != orig.dst_port)
            || entry.zone_raw.as_ref().is_some_and(|z| z.len() != 2)
        {
            report.dropped_malformed += 1;
            continue;
        }

        let matches_revoked_label = entry
            .labels
            .is_some_and(|raw| revoked_label_set.contains(&raw));
        let all_ips = [
            Some(orig.src_ip),
            Some(orig.dst_ip),
            Some(reply.src_ip),
            Some(reply.dst_ip),
            entry.src_ip,
            entry.dst_ip,
            entry.reply_src_ip,
            entry.reply_dst_ip,
        ];
        let matches_revoked_ip = all_ips
            .into_iter()
            .flatten()
            .any(|ip| revoked_ip_set.contains(ip));
        if matches_revoked_label || matches_revoked_ip {
            report.dropped_revoked += 1;
            continue;
        }

        let matches_quarantine = all_ips
            .into_iter()
            .flatten()
            .any(|ip| quarantine_ip_set.contains(ip));
        if matches_quarantine {
            report.dropped_quarantined += 1;
            continue;
        }

        let mut sanitized_mark = entry.mark.unwrap_or(0) & !META_IPS_VERDICT_PENDING;
        if (sanitized_mark & MARK_IPS_DEEP_DPI_REQ) != 0 && (sanitized_mark & MARK_IPS_BYPASS) != 0
        {
            sanitized_mark &= !MARK_IPS_BYPASS;
            report.cleared_bypass_for_dpi += 1;
        }

        let set_tcp_be_liberal =
            orig.l4_proto == 6 && entry.tcp_state == Some(TCP_CONNTRACK_ESTABLISHED);

        let mut canonical_entry = entry.clone();
        canonical_entry.src_ip = Some(orig.src_ip);
        canonical_entry.dst_ip = Some(orig.dst_ip);
        canonical_entry.reply_src_ip = Some(reply.src_ip);
        canonical_entry.reply_dst_ip = Some(reply.dst_ip);
        canonical_entry.l4_proto = Some(orig.l4_proto);
        canonical_entry.src_port = Some(orig.src_port);
        canonical_entry.dst_port = Some(orig.dst_port);
        canonical_entry.tuple_orig_raw = firewall_netlink::encode_canonical_ct_tuple(&orig);
        canonical_entry.tuple_reply_raw = firewall_netlink::encode_canonical_ct_tuple(&reply);

        report.accepted.push(SanitizedHaPromoteItem {
            entry: canonical_entry,
            sanitized_mark,
            set_tcp_be_liberal,
        });
    }

    report
}

/// Открывает `NFQUEUE` сокеты в привилегированном брокере и передаёт их по `SCM_RIGHTS`
/// в слушающий UDS `handoff_socket` непривилегированного `firewall-l7-guard` (проверяя `SO_PEERCRED`).
pub fn exec_open_nfqueue_sockets(
    queue_ids: &[u16],
    copy_range: u32,
    queue_maxlen: u32,
    handoff_socket: &str,
    allowed_uids: &[u32],
) -> Result<usize, PrivilegedError> {
    if queue_ids.is_empty() || queue_ids.len() > MAX_NFQ_QUEUES_TOTAL {
        return Err(PrivilegedError::InvalidRequest(format!(
            "недопустимое число NFQUEUE очередей: {} (разрешено 1..={MAX_NFQ_QUEUES_TOTAL})",
            queue_ids.len()
        )));
    }
    let path = PathBuf::from(handoff_socket);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PrivilegedError::InvalidRequest(
            "handoff_socket обязан быть абсолютным путём без '..'".to_owned(),
        ));
    }

    // Сначала проверяем доступность и `SO_PEERCRED` целевого сокета до открытия очередей в ядре.
    let first_stream = StdUnixStream::connect(&path)?;
    let peer = socket_peercred(&first_stream).map_err(std::io::Error::from)?;
    let peer_uid = peer.uid.as_raw();
    if !allowed_uids.contains(&peer_uid) {
        return Err(PrivilegedError::UnauthorizedPeer {
            uid: peer_uid,
            allowed: allowed_uids.to_vec(),
        });
    }

    let mut owned_fds = Vec::with_capacity(queue_ids.len());
    let mut opened_qids = Vec::with_capacity(queue_ids.len());
    for &qid in queue_ids {
        match NfqSocket::open_and_bind(qid, copy_range, queue_maxlen) {
            Ok(sock) => {
                owned_fds.push(sock.into_owned_fd());
                opened_qids.push(qid);
            }
            // -EBUSY (-16): очередь уже привязана и обслуживается активным `firewall-l7-guard`
            Err(firewall_netlink::NetlinkError::KernelAck { code: -16, .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }

    if owned_fds.is_empty() {
        let _ = send_nfqueue_desired_sync(queue_ids, handoff_socket, allowed_uids);
        return Ok(0);
    }

    let total_sent = owned_fds.len();
    let mut first_opt = Some(first_stream);
    let mut idx = 0usize;
    while idx < total_sent {
        let end = (idx + MAX_SCM_RIGHTS_FDS).min(total_sent);
        let stream = match first_opt.take() {
            Some(s) => s,
            None => {
                let s = StdUnixStream::connect(&path)?;
                let p = socket_peercred(&s).map_err(std::io::Error::from)?;
                if !allowed_uids.contains(&p.uid.as_raw()) {
                    return Err(PrivilegedError::UnauthorizedPeer {
                        uid: p.uid.as_raw(),
                        allowed: allowed_uids.to_vec(),
                    });
                }
                s
            }
        };
        let mut tag = Vec::with_capacity((end - idx) * 2);
        for &qid in &opened_qids[idx..end] {
            tag.extend_from_slice(&qid.to_be_bytes());
        }
        let borrowed: Vec<BorrowedFd<'_>> =
            owned_fds[idx..end].iter().map(OwnedFd::as_fd).collect();
        send_scm_rights_fds(&stream, &tag, &borrowed)?;
        idx = end;
    }
    if owned_fds.len() < queue_ids.len() {
        let _ = send_nfqueue_desired_sync(queue_ids, handoff_socket, allowed_uids);
    }
    Ok(total_sent)
}

/// Отправляет 0-FD управляющий кадр `b"SYNC" || desired_qids_be16...` в `firewall-l7-guard`
/// с проверкой `SO_PEERCRED`, чтобы воркеры лишних очередей освободили свои NFQUEUE FD при сужении диапазона/отключении IPS.
pub fn send_nfqueue_desired_sync(
    desired_queue_ids: &[u16],
    handoff_socket: &str,
    allowed_uids: &[u32],
) -> Result<(), PrivilegedError> {
    if desired_queue_ids.len() > MAX_NFQ_QUEUES_TOTAL {
        return Err(PrivilegedError::InvalidRequest(format!(
            "слишком много целевых NFQUEUE очередей: {} > {MAX_NFQ_QUEUES_TOTAL}",
            desired_queue_ids.len()
        )));
    }
    let path = PathBuf::from(handoff_socket);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PrivilegedError::InvalidRequest(
            "handoff_socket обязан быть абсолютным путём без '..'".to_owned(),
        ));
    }
    let stream = StdUnixStream::connect(&path)?;
    let peer = socket_peercred(&stream).map_err(std::io::Error::from)?;
    let peer_uid = peer.uid.as_raw();
    if !allowed_uids.contains(&peer_uid) {
        return Err(PrivilegedError::UnauthorizedPeer {
            uid: peer_uid,
            allowed: allowed_uids.to_vec(),
        });
    }
    let mut payload = Vec::with_capacity(4 + desired_queue_ids.len() * 2);
    payload.extend_from_slice(b"SYNC");
    for &qid in desired_queue_ids {
        payload.extend_from_slice(&qid.to_be_bytes());
    }
    let iov = [IoSlice::new(&payload)];
    let mut cmsg_space = [MaybeUninit::uninit(); 1];
    let mut anc = SendAncillaryBuffer::new(&mut cmsg_space);
    sendmsg(stream.as_fd(), &iov, &mut anc, SendFlags::NOSIGNAL).map_err(std::io::Error::from)?;
    Ok(())
}

pub fn exec_configure_wireguard(spec: &WgDeviceNetlinkSpec) -> Result<(), PrivilegedError> {
    let mut genl = GenlClient::open()?;
    genl.set_wireguard_device(spec)?;
    Ok(())
}

fn resolve_ifindex_with_sysfs(ifname: &str, provided: &BTreeMap<String, i32>) -> Option<i32> {
    if let Some(&idx) = provided.get(ifname)
        && idx > 0
    {
        return Some(idx);
    }
    std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
        .ok()
        .and_then(|raw| raw.trim().parse::<i32>().ok())
        .filter(|&idx| idx > 0)
}

pub fn exec_apply_tc_and_rpdb(
    ir: &PolicyIr,
    iface_indices: &BTreeMap<String, i32>,
) -> Result<(usize, usize), PrivilegedError> {
    let (rpdb_n, tc_n, _rtt_fds) = exec_apply_tc_and_rpdb_ext(ir, iface_indices)?;
    Ok((rpdb_n, tc_n))
}

/// Хендл прикреплённой eBPF-программы TC RTT (`(ifname, prog_fd, ringbuf_fd)`).
pub type TcRttAttachHandle = (String, OwnedFd, OwnedFd);

/// Применяет 7-уровневую `RPDB`, `TC QoS` (включая IFB download-policing и eBPF `load_tc_ingress_policer_prog`),
/// `L2 Storm Control`, `Port Mirroring` (уникальные приоритеты `200..=249` для множественных сессий на одном порту)
/// и возвращает `(ifname, rtt_prog_fd, rtt_ringbuf_fd)` для фонового `RingBufConsumer` (`OBS-04`).
pub fn exec_apply_tc_and_rpdb_ext(
    ir: &PolicyIr,
    iface_indices: &BTreeMap<String, i32>,
) -> Result<(usize, usize, Vec<TcRttAttachHandle>), PrivilegedError> {
    let rpdb = build_seven_tier_rpdb(&ir.network, &ir.routing);
    let mut rt = RtNetlinkClient::open()?;
    rt.reconcile_multi_wan_rpdb(&ir.network, &ir.routing)?;

    let tc_plan = build_tc_plan(&ir.qos, &ir.mirroring, &ir.l2_storm_control);
    let mut tc = TcNetlinkClient::open()?;
    let mut applied_filters = 0usize;
    let mut rtt_handles: Vec<(String, OwnedFd, OwnedFd)> = Vec::new();

    // 0. Определяем все затронутые интерфейсы и идемпотентно пересоздаём `clsact` (удаляем устаревшие фильтры).
    let mut touched_ifindices: BTreeSet<i32> = BTreeSet::new();
    for (ifname, _) in &tc_plan.qdiscs {
        if let Some(idx) = resolve_ifindex_with_sysfs(ifname, iface_indices) {
            touched_ifindices.insert(idx);
        }
    }
    if ir.ebpf.tc_rtt_telemetry_enabled {
        for ifname in &ir.ebpf.tc_rtt_interfaces {
            if let Some(idx) = resolve_ifindex_with_sysfs(ifname, iface_indices) {
                touched_ifindices.insert(idx);
            }
        }
    }
    for &ifidx in &touched_ifindices {
        tc.reset_clsact(ifidx)?;
    }

    // 1. QoS qdiscs (`cake`, `htb` + `fq_codel`, P2 `HighSpeedEdt` `fq` + `tc-bpf EDT`),
    //    `act_ctinfo` и download-шейпинг (`ingress_kbps` -> IFB + `act_mirred` / `load_tc_ingress_policer_prog`)
    for q in &ir.qos.interfaces {
        if let Some(ifidx) = resolve_ifindex_with_sysfs(&q.interface, iface_indices) {
            match q.profile {
                firewall_config::QosProfileKind::FairAqm => tc.apply_cake_qdisc(ifidx, q)?,
                firewall_config::QosProfileKind::SlaHierarchical => {
                    tc.apply_htb_sla_qdisc(ifidx, q)?;
                }
                firewall_config::QosProfileKind::HighSpeedEdt => {
                    tc.apply_fq_root_qdisc(ifidx)?;
                    let pacing_gap_ns = if q.egress_kbps > 0 {
                        12_000_000_000u64 / u64::from(q.egress_kbps)
                    } else {
                        0
                    };
                    if let Ok((edt_prog, _pacing_map)) = load_tc_egress_edt_prog(pacing_gap_ns) {
                        tc.attach_tc_bpf_filter(
                            ifidx,
                            true,
                            firewall_netlink::TC_PREF_QOS_CTINFO_BASE,
                            edt_prog.as_raw_fd(),
                            "fw_tc_edt",
                        )?;
                        applied_filters += 1;
                    }
                }
            }
            if let Some(in_kbps) = q.ingress_kbps {
                tc.add_qos_ctinfo_filter(
                    ifidx,
                    q.vrf_ct_zone,
                    firewall_netlink::TC_PREF_QOS_CTINFO_BASE,
                )?;
                applied_filters += 1;

                match q.profile {
                    firewall_config::QosProfileKind::FairAqm
                    | firewall_config::QosProfileKind::SlaHierarchical => {
                        let ifb_name = format!("ifb{ifidx}");
                        if let Ok(ifb_idx) = rt.ensure_ifb(&ifb_name)
                            && let Ok(ifb_u32) = u32::try_from(ifb_idx)
                        {
                            let mut in_q = q.clone();
                            in_q.egress_kbps = in_kbps;
                            in_q.ingress_kbps = None;
                            match q.profile {
                                firewall_config::QosProfileKind::FairAqm => {
                                    let _ = tc.apply_cake_qdisc(ifb_idx, &in_q);
                                }
                                firewall_config::QosProfileKind::SlaHierarchical => {
                                    let _ = tc.apply_htb_sla_qdisc(ifb_idx, &in_q);
                                }
                                firewall_config::QosProfileKind::HighSpeedEdt => {}
                            }
                            tc.add_matchall_mirred_filter(
                                ifidx,
                                ifb_u32,
                                false,
                                firewall_netlink::TC_PREF_QOS_CTINFO_BASE + 1,
                                true,
                            )?;
                            applied_filters += 1;
                        }
                    }
                    firewall_config::QosProfileKind::HighSpeedEdt => {
                        let max_pkt_bytes = in_kbps.saturating_mul(125).clamp(1500, 65_535);
                        if let Ok((policer_prog, _policer_map)) =
                            load_tc_ingress_policer_prog(max_pkt_bytes)
                        {
                            tc.attach_tc_bpf_filter(
                                ifidx,
                                false,
                                firewall_netlink::TC_PREF_QOS_CTINFO_BASE + 1,
                                policer_prog.as_raw_fd(),
                                "fw_tc_policer",
                            )?;
                            applied_filters += 1;
                        }
                    }
                }
            }
        }
    }

    // 2. L2 Storm Control (`pref 150..=152`: `cls_flower` + `act_police` PPS)
    for sc in &ir.l2_storm_control.interfaces {
        if let Some(ifidx) = resolve_ifindex_with_sysfs(&sc.interface, iface_indices) {
            applied_filters += tc.add_storm_control_filters(ifidx, sc)?;
        }
    }

    // 3. Port Mirroring: TX-only mirror ingress drop (`pref 100`), RSPAN/ERSPAN loop-skip (`pref 100..=101`)
    //    и `act_mirred` (`pref 200..=249` с раздельными приоритетами для множественных сессий на одном порту)
    let dst_map: BTreeMap<&str, &firewall_config::MirrorDestinationConfig> = ir
        .mirroring
        .destinations
        .iter()
        .map(|d| (d.id.as_str(), d))
        .collect();
    for dst in &ir.mirroring.destinations {
        let resolved_if = dst.interface.clone().or_else(|| {
            if dst.kind == firewall_config::MirrorDestinationKind::MirrorVlan {
                Some(format!("{}.{}", dst.parent.as_deref()?, dst.vlan_id?))
            } else {
                None
            }
        });
        if let Some(ifname) = resolved_if.as_deref()
            && let Some(ifidx) = resolve_ifindex_with_sysfs(ifname, iface_indices)
        {
            tc.add_mirror_ingress_drop(ifidx)?;
            applied_filters += 1;
        }
    }
    let mut rspan_skipped: BTreeSet<(i32, u16)> = BTreeSet::new();
    let mut erspan_skipped: BTreeSet<i32> = BTreeSet::new();
    let mut next_mirror_prio: BTreeMap<(i32, bool), u16> = BTreeMap::new();
    let max_mirror_prio = firewall_netlink::TC_PREF_EBPF_TELEMETRY_BASE.saturating_sub(1);
    for sess in &ir.mirroring.sessions {
        let Some(dst) = dst_map.get(sess.destination.as_str()) else {
            continue;
        };
        let resolved_dst_if = dst.interface.clone().or_else(|| {
            if dst.kind == firewall_config::MirrorDestinationKind::MirrorVlan {
                Some(format!("{}.{}", dst.parent.as_deref()?, dst.vlan_id?))
            } else {
                None
            }
        });
        let Some(dst_ifname) = resolved_dst_if.as_deref() else {
            continue;
        };
        let Some(dst_ifidx) = resolve_ifindex_with_sysfs(dst_ifname, iface_indices) else {
            continue;
        };
        let Ok(dst_u32) = u32::try_from(dst_ifidx) else {
            continue;
        };
        for src in &sess.sources {
            if let Some(src_ifidx) = resolve_ifindex_with_sysfs(&src.interface, iface_indices) {
                match dst.kind {
                    firewall_config::MirrorDestinationKind::MirrorVlan => {
                        if let Some(vid) = dst.vlan_id
                            && rspan_skipped.insert((src_ifidx, vid))
                        {
                            let _ = tc.add_rspan_loop_skip(
                                src_ifidx,
                                vid,
                                firewall_netlink::TC_PREF_LOOP_SKIP_BASE,
                            );
                            applied_filters += 1;
                        }
                    }
                    firewall_config::MirrorDestinationKind::Erspan => {
                        if erspan_skipped.insert(src_ifidx) {
                            let _ = tc.add_erspan_loop_skip(
                                src_ifidx,
                                firewall_netlink::TC_PREF_LOOP_SKIP_BASE + 1,
                            );
                            applied_filters += 1;
                        }
                    }
                    firewall_config::MirrorDestinationKind::MirrorPort => {}
                }
                let dirs: &[bool] = match src.direction {
                    firewall_config::MirrorDirection::Ingress => &[false],
                    firewall_config::MirrorDirection::Egress => &[true],
                    firewall_config::MirrorDirection::Both => &[false, true],
                };
                for &is_egress in dirs {
                    let slot = next_mirror_prio
                        .entry((src_ifidx, is_egress))
                        .or_insert(firewall_netlink::TC_PREF_PORT_MIRROR_BASE);
                    let prio = (*slot).min(max_mirror_prio);
                    *slot = slot.saturating_add(1).min(max_mirror_prio);
                    tc.add_matchall_mirred_filter(src_ifidx, dst_u32, is_egress, prio, false)?;
                    applied_filters += 1;
                }
            }
        }
    }

    // 4. P2 TC RTT Telemetry (`OBS-04`, `pref 250` на `clsact ingress`) — возвращаем `rb_fd` для RingBufConsumer!
    if ir.ebpf.tc_rtt_telemetry_enabled {
        for ifname in &ir.ebpf.tc_rtt_interfaces {
            if let Some(ifidx) = resolve_ifindex_with_sysfs(ifname, iface_indices)
                && let Ok((rtt_prog, rb_fd)) = load_tc_rtt_telemetry_prog(64 * 1024)
            {
                tc.attach_tc_bpf_filter(
                    ifidx,
                    false,
                    firewall_netlink::TC_PREF_EBPF_TELEMETRY_BASE,
                    rtt_prog.as_raw_fd(),
                    "fw_tc_rtt",
                )?;
                rtt_handles.push((ifname.clone(), rtt_prog, rb_fd));
                applied_filters += 1;
            }
        }
    }

    Ok((
        rpdb.len(),
        applied_filters.max(tc_plan.filters.len().min(applied_filters)),
        rtt_handles,
    ))
}

/// Применяет дельту привязок `DAI`/`NDP` (`BindingSyncDiff`) к `table bridge <table_name>`
/// (`@dai_bindings_v4` и `@ndp_bindings_v6`) через Pure-Rust `NftNetlinkClient`.
pub fn sync_binding_diff_to_nft(
    table_name: &str,
    diff: &BindingSyncDiff,
) -> Result<(), PrivilegedError> {
    if diff.is_empty() {
        return Ok(());
    }
    let mut nft = match NftNetlinkClient::open() {
        Ok(c) => c,
        Err(firewall_netlink::NetlinkError::Io(ref io_e))
            if matches!(
                io_e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            ) =>
        {
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let mut apply_batch =
        |set_name: &str, keys: Vec<Vec<u8>>, delete: bool| -> Result<(), PrivilegedError> {
            if keys.is_empty() {
                return Ok(());
            }
            match nft.update_bridge_set_elements(table_name, set_name, &keys, delete) {
                Ok(()) => Ok(()),
                // -ENOENT (-2): таблица bridge ещё не создана (или удаляемого элемента уже нет)
                // -EEXIST (-17): элемент уже присутствует в сете
                Err(firewall_netlink::NetlinkError::KernelAck { code: -2 | -17, .. }) => Ok(()),
                Err(firewall_netlink::NetlinkError::Io(ref io_e))
                    if io_e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        };

    let del_v4: Vec<Vec<u8>> = diff
        .removed_v4
        .iter()
        .map(|(p, mac, ip)| encode_dai_v4_key(p, *mac, *ip))
        .collect();
    apply_batch("dai_bindings_v4", del_v4, true)?;

    let add_v4: Vec<Vec<u8>> = diff
        .added_v4
        .iter()
        .map(|(p, mac, ip)| encode_dai_v4_key(p, *mac, *ip))
        .collect();
    apply_batch("dai_bindings_v4", add_v4, false)?;

    let del_v6: Vec<Vec<u8>> = diff
        .removed_v6
        .iter()
        .map(|(p, mac, ip)| encode_ndp_v6_key(p, *mac, *ip))
        .collect();
    apply_batch("ndp_bindings_v6", del_v6, true)?;

    let add_v6: Vec<Vec<u8>> = diff
        .added_v6
        .iter()
        .map(|(p, mac, ip)| encode_ndp_v6_key(p, *mac, *ip))
        .collect();
    apply_batch("ndp_bindings_v6", add_v6, false)?;

    Ok(())
}

/// Повторно заливает все активные привязки из `BridgeBindingTable` в `@dai_bindings_v4`/`@ndp_bindings_v6`
/// сразу после атомарной пересоздания `table bridge <table_name>` (чтобы динамические аренды не терялись).
pub fn resync_full_bridge_bindings_to_nft(
    table_name: &str,
    bindings: &BridgeBindingTable,
) -> Result<(), PrivilegedError> {
    let (added_v4, added_v6) = bindings.export_active_keys();
    if added_v4.is_empty() && added_v6.is_empty() {
        return Ok(());
    }
    let diff = BindingSyncDiff {
        added_v4,
        removed_v4: Vec::new(),
        added_v6,
        removed_v6: Vec::new(),
    };
    sync_binding_diff_to_nft(table_name, &diff)
}

/// Загружает `/run/firewall-config/kea4-limits.json` в работающий `kea-dhcp4` через `config-get` + merge + `config-test`/`config-set`.
pub fn apply_kea4_limits_from_file(
    kea: &KeaControlClient,
    limits_path: &Path,
) -> Result<bool, PrivilegedError> {
    let Ok(meta) = std::fs::symlink_metadata(limits_path) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 256 * 1024 {
        return Ok(false);
    }
    let raw = std::fs::read(limits_path)?;
    let limits_json: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| PrivilegedError::InvalidRequest(format!("invalid kea4-limits.json: {e}")))?;
    let Some(limits_obj) = limits_json.as_object() else {
        return Ok(false);
    };
    let current = match kea.send_command("config-get", None) {
        Ok(v) => v,
        Err(firewall_services::ServiceError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(false);
        }
        Err(_) => return Ok(false),
    };
    let Some(mut dhcp4_obj) = current
        .get("arguments")
        .and_then(|a| a.get("Dhcp4"))
        .and_then(|d| d.as_object())
        .cloned()
    else {
        return Ok(false);
    };
    for key in ["hooks-libraries", "match-client-id", "authoritative"] {
        if let Some(val) = limits_obj.get(key) {
            dhcp4_obj.insert(key.to_owned(), val.clone());
        }
    }
    let merged = serde_json::json!({ "Dhcp4": dhcp4_obj });
    match kea.apply_config_two_phase(merged) {
        Ok(()) => Ok(true),
        Err(firewall_services::ServiceError::Io(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(PrivilegedError::InvalidRequest(format!(
            "kea4 limits apply_config_two_phase failed: {e}"
        ))),
    }
}

/// Разрешает имя сетевого интерфейса по `ifindex` через `/sys/class/net/*/ifindex`.
pub fn resolve_ifname_by_index(ifindex: u32, sysfs_net_dir: &Path) -> Option<String> {
    if ifindex == 0 {
        return None;
    }
    let entries = std::fs::read_dir(sysfs_net_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_linux_ifname(&name) {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(entry.path().join("ifindex"))
            && raw.trim().parse::<u32>().ok() == Some(ifindex)
        {
            return Some(name);
        }
    }
    None
}

/// Ищет изученный MAC-адрес клиента в FDB-таблице моста `/sys/class/net/<bridge>/brforward`
/// (16-байтная структура Linux `struct __fdb_entry`) и возвращает имя соответствующего недоверенного порта.
fn resolve_bridge_port_for_mac(
    sysfs_net_dir: &Path,
    profile: &firewall_config::BridgeProfileConfig,
    client_mac: [u8; 6],
) -> Option<String> {
    if !is_safe_linux_ifname(&profile.bridge) {
        return None;
    }
    let fdb_bytes = std::fs::read(sysfs_net_dir.join(&profile.bridge).join("brforward")).ok()?;
    let mut target_port_no: Option<u16> = None;
    for chunk in fdb_bytes.chunks_exact(16) {
        let is_local = chunk[7];
        if is_local != 0 {
            continue;
        }
        if chunk[0..6] == client_mac {
            let port_no = u16::from(chunk[6]) | (u16::from(chunk[12]) << 8);
            if port_no > 0 {
                target_port_no = Some(port_no);
                break;
            }
        }
    }
    let port_no = target_port_no?;
    for port in &profile.ports {
        if port.trusted_dhcp || !is_safe_linux_ifname(&port.name) {
            continue;
        }
        if let Ok(raw) =
            std::fs::read_to_string(sysfs_net_dir.join(&port.name).join("brport/port_no"))
        {
            let trimmed = raw.trim();
            let parsed = if let Some(hex_s) = trimmed.strip_prefix("0x") {
                u16::from_str_radix(hex_s, 16).ok()
            } else {
                trimmed.parse::<u16>().ok()
            };
            if parsed == Some(port_no) {
                return Some(port.name.clone());
            }
        }
    }
    None
}

/// Безопасно обрабатывает событие `NFLOG` группы `21` (`BRIDGE_DHCP_SNOOP_NFLOG_GROUP`) для пассивного DHCP snooping:
/// - СТРОГО принимает только префиксы `"fw-dhcp4-snoop"` и `"fw-dhcp6-snoop"` (отбрасывает `"L2_ROGUE_DHCP"`!);
/// - при известном входном интерфейсе требует `port.trusted_dhcp == true`;
/// - восстанавливает L2-заголовок (`NFULA_HWHEADER` или синтетический Ethernet II) и пополняет `BridgeBindingTable`.
pub fn process_trusted_dhcp_nflog_event(
    ev: &NflogRawEvent,
    bridge_profiles: &[firewall_config::BridgeProfileConfig],
    bindings: &mut BridgeBindingTable,
    now_unix: u64,
    sysfs_net_dir: &Path,
) -> BindingSyncDiff {
    let mut combined = BindingSyncDiff::default();
    if ev.prefix != "fw-dhcp4-snoop" && ev.prefix != "fw-dhcp6-snoop" {
        return combined;
    }
    if ev.raw_l3_packet.is_empty() {
        return combined;
    }

    // Проверяем, что при наличии `physindev`/`indev` пакет реально пришёл с доверенного порта `trusted_dhcp`
    let in_ifidx = if ev.physindev_ifindex != 0 {
        ev.physindev_ifindex
    } else {
        ev.indev_ifindex
    };
    let in_ifname = resolve_ifname_by_index(in_ifidx, sysfs_net_dir);

    let mut frame = Vec::with_capacity(14 + ev.raw_l3_packet.len());
    let l3_ver = ev.raw_l3_packet[0] >> 4;
    if ev.raw_l3_packet.len() >= 14
        && matches!(&ev.raw_l3_packet[12..14], [0x08, 0x00] | [0x86, 0xdd])
    {
        frame.extend_from_slice(&ev.raw_l3_packet);
    } else if ev.hw_header.len() >= 14 && matches!(l3_ver, 4 | 6) {
        frame.extend_from_slice(&ev.hw_header[..14]);
        frame.extend_from_slice(&ev.raw_l3_packet);
    } else if matches!(l3_ver, 4 | 6) {
        frame.extend_from_slice(&[0u8; 12]);
        let ethertype = if l3_ver == 4 {
            [0x08u8, 0x00u8]
        } else {
            [0x86u8, 0xddu8]
        };
        frame.extend_from_slice(&ethertype);
        frame.extend_from_slice(&ev.raw_l3_packet);
    } else {
        return combined;
    }

    let parsed_preview = firewall_services::parse_dhcpv4_ack_frame("_probe", &frame, now_unix)
        .or_else(|| firewall_services::parse_dhcpv6_reply_frame("_probe", &frame, now_unix));
    let Some(preview) = parsed_preview else {
        return combined;
    };

    for profile in bridge_profiles {
        if let Some(ref ingress_dev) = in_ifname {
            let trusted_match = profile
                .ports
                .iter()
                .any(|p| p.name == *ingress_dev && p.trusted_dhcp);
            if !trusted_match {
                continue;
            }
        } else if !profile.ports.iter().any(|p| p.trusted_dhcp) {
            continue;
        }

        if let Some(exact_port) = resolve_bridge_port_for_mac(sysfs_net_dir, profile, preview.mac) {
            if let Some(diff) = bindings.ingest_trusted_dhcp_frame(&exact_port, &frame, now_unix) {
                combined.merge(diff);
            }
            continue;
        }

        for port in &profile.ports {
            if !port.trusted_dhcp
                && (port.dai || port.dhcp_snooping || port.ndp_inspection)
                && let Some(diff) = bindings.ingest_trusted_dhcp_frame(&port.name, &frame, now_unix)
            {
                combined.merge(diff);
            }
        }
    }

    combined
}

/// Согласует системные службы `BIRD 2`, `mstpd` и `Kea DHCP -> DAI` через Zero-Shell UDS-адаптеры `firewall-services`.
/// Отсутствующие/незапущенные сокеты (`ENOENT`/`ECONNREFUSED`) пропускаются без ошибки,
/// но синтаксическая ошибка `BIRD 2 configure check` при запущенном `bird.ctl` отклоняется fail-closed.
pub fn exec_reconcile_services(
    ir: &PolicyIr,
    bird_conf_path: Option<&Path>,
    ha_standby: bool,
) -> Result<String, PrivilegedError> {
    let local_bindings = std::sync::Mutex::new(BridgeBindingTable::new());
    exec_reconcile_services_with_state(ir, bird_conf_path, ha_standby, &local_bindings, "firewall")
}

/// Расширенное согласование системных служб с обновлением разделяемой таблицы `BridgeBindingTable`
/// и синхронизацией `@dai_bindings_v4`/`@ndp_bindings_v6` в `nftables`.
pub fn exec_reconcile_services_with_state(
    ir: &PolicyIr,
    bird_conf_path: Option<&Path>,
    ha_standby: bool,
    bridge_bindings: &std::sync::Mutex<BridgeBindingTable>,
    table_name: &str,
) -> Result<String, PrivilegedError> {
    let mut actions: Vec<String> = Vec::new();

    if let Some(conf_path) = bird_conf_path
        && conf_path.exists()
    {
        let bird_sock = std::env::var_os("FIREWALL_BIRD_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/bird/bird.ctl"));
        if bird_sock.exists() {
            let client = Bird2ControlClient::new(&bird_sock);
            match client.configure_two_phase(conf_path) {
                Ok(reply) => actions.push(format!("bird2:ok({})", reply.code)),
                Err(firewall_services::ServiceError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) => {}
                Err(e) => {
                    return Err(PrivilegedError::InvalidRequest(format!(
                        "bird2 configure_two_phase failed: {e}"
                    )));
                }
            }
        }
    }

    let mstpd_sock = std::env::var_os("FIREWALL_MSTPD_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/run/mstpd.sock"));
    if mstpd_sock.exists() {
        let mstpd = MstpdControlClient::new(&mstpd_sock);
        for profile in &ir.bridge_profiles {
            if profile.stp.enabled {
                match mstpd.apply_bridge_profile(profile) {
                    Ok(n) => actions.push(format!("mstpd:{}:{n}", profile.bridge)),
                    Err(firewall_services::ServiceError::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(e) => {
                        return Err(PrivilegedError::InvalidRequest(format!(
                            "mstpd apply_bridge_profile({}) failed: {e}",
                            profile.bridge
                        )));
                    }
                }
            }
        }
    }

    let kea_sock = std::env::var_os("FIREWALL_KEA4_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/kea/kea4-ctrl-socket"));
    if kea_sock.exists() {
        let kea = KeaControlClient::new(&kea_sock);
        if ir.dhcp_server.enabled && !ir.dhcp_server.subnets4.is_empty() {
            let dhcp4_cfg = firewall_services::build_kea_dhcp4_server_config(&ir.dhcp_server);
            kea.apply_config_two_phase(dhcp4_cfg).map_err(|e| {
                PrivilegedError::InvalidRequest(format!("kea4 apply_config_two_phase failed: {e}"))
            })?;
            actions.push(format!(
                "kea4_server:{}subnets",
                ir.dhcp_server.subnets4.len()
            ));
        } else {
            let kea_limits_path = std::env::var_os("FIREWALL_KEA4_LIMITS_PATH")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/run/firewall-config/kea4-limits.json"));
            if apply_kea4_limits_from_file(&kea, &kea_limits_path)? {
                actions.push("kea4_limits:ok".to_owned());
            }
        }

        let has_dhcp_snoop = ir.bridge_profiles.iter().any(|p| {
            p.ports
                .iter()
                .any(|port| port.dhcp_snooping || port.dai || port.ndp_inspection)
        });
        if has_dhcp_snoop && let Ok(leases) = kea.list_leases4() {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let combined_diff = {
                let mut bindings = bridge_bindings
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut diff = bindings.prune_expired(now_unix);
                for profile in &ir.bridge_profiles {
                    bindings.load_static_bindings(&profile.static_bindings);
                    for port in &profile.ports {
                        if !port.trusted_dhcp
                            && (port.dai || port.dhcp_snooping || port.ndp_inspection)
                        {
                            diff.merge(bindings.ingest_kea_leases(&port.name, &leases, now_unix));
                        }
                    }
                }
                diff
            };
            sync_binding_diff_to_nft(table_name, &combined_diff)?;
            actions.push(format!(
                "kea_dai:+{}v4/+{}v6/-{}v4/-{}v6",
                combined_diff.added_v4.len(),
                combined_diff.added_v6.len(),
                combined_diff.removed_v4.len(),
                combined_diff.removed_v6.len()
            ));
        }
    }

    let kea6_sock = std::env::var_os("FIREWALL_KEA6_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/kea/kea6-ctrl-socket"));
    if ir.dhcp_server.enabled && !ir.dhcp_server.subnets6.is_empty() && kea6_sock.exists() {
        let kea6 = KeaControlClient::new(&kea6_sock);
        let dhcp6_cfg = firewall_services::build_kea_dhcp6_server_config(&ir.dhcp_server);
        kea6.apply_config_two_phase(dhcp6_cfg).map_err(|e| {
            PrivilegedError::InvalidRequest(format!("kea6 apply_config_two_phase failed: {e}"))
        })?;
        actions.push(format!(
            "kea6_server:{}subnets",
            ir.dhcp_server.subnets6.len()
        ));
    }

    if ir.ipsec.enabled && !ir.ipsec.tunnels.is_empty() {
        let vici_sock = std::env::var_os("FIREWALL_VICI_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/charon.vici"));
        let secrets_dir = std::env::var_os("FIREWALL_SECRETS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/firewall-secrets"));
        let vici_client = vici_sock
            .exists()
            .then(|| StrongSwanViciClient::new(&vici_sock));
        let mut xfrm_client = XfrmNetlinkClient::open().ok();
        let mut ipsec_loaded = 0usize;

        for tunnel in &ir.ipsec.tunnels {
            let Some(if_id) = ir
                .network
                .ordered_interfaces
                .iter()
                .find(|i| i.name == tunnel.xfrm_interface)
                .and_then(|i| i.xfrm_if_id)
            else {
                continue;
            };
            if let Some(ref vici) = vici_client {
                if let Some(ref raw_psk_ref) = tunnel.psk_secret_ref {
                    let trimmed_ref = raw_psk_ref.trim();
                    let psk_ref = trimmed_ref.strip_prefix("secret:").unwrap_or(trimmed_ref);
                    if !psk_ref.is_empty() && !psk_ref.contains('/') && !psk_ref.contains("..") {
                        let psk_path = secrets_dir.join(psk_ref);
                        if std::fs::symlink_metadata(&psk_path)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                            && let Ok(psk_bytes) = std::fs::read(&psk_path)
                        {
                            let trimmed = String::from_utf8_lossy(&psk_bytes)
                                .trim()
                                .as_bytes()
                                .to_vec();
                            if !trimmed.is_empty() {
                                let shared_items = vec![
                                    ViciSectionItem::KeyValue("type".to_owned(), b"ike".to_vec()),
                                    ViciSectionItem::KeyValue("data".to_owned(), trimmed),
                                    ViciSectionItem::KeyValue(
                                        "id".to_owned(),
                                        tunnel.id.as_bytes().to_vec(),
                                    ),
                                ];
                                let _ = vici.command("load-shared", &shared_items);
                            }
                        }
                    }
                }
                let spec = IpsecXfrmConnSpec {
                    name: tunnel.id.clone(),
                    if_id,
                    local_addrs: tunnel.local_addrs.iter().map(ToString::to_string).collect(),
                    remote_addrs: tunnel
                        .remote_addrs
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    local_ts: tunnel.local_ts.iter().map(ToString::to_string).collect(),
                    remote_ts: tunnel.remote_ts.iter().map(ToString::to_string).collect(),
                    esp_proposals: tunnel.esp_proposals.clone(),
                    ike_proposals: tunnel.ike_proposals.clone(),
                };
                match vici.load_xfrm_conn(&spec) {
                    Ok(()) => ipsec_loaded += 1,
                    Err(firewall_services::ServiceError::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(e) => {
                        return Err(PrivilegedError::InvalidRequest(format!(
                            "strongswan vici load_xfrm_conn({}) failed: {e}",
                            tunnel.id
                        )));
                    }
                }
            }
            if let Some(ref mut xfrm) = xfrm_client {
                for lts in &tunnel.local_ts {
                    for rts in &tunnel.remote_ts {
                        let same_family = matches!(
                            (lts, rts),
                            (IpNet::V4(_), IpNet::V4(_)) | (IpNet::V6(_), IpNet::V6(_))
                        );
                        if !same_family {
                            continue;
                        }
                        let out_spec = XfrmPolicySpec {
                            if_id,
                            src: lts.network(),
                            dst: rts.network(),
                            prefixlen_src: lts.prefix_len(),
                            prefixlen_dst: rts.prefix_len(),
                            direction: 1, // XFRM_POLICY_OUT
                            priority: 1000,
                        };
                        let in_spec = XfrmPolicySpec {
                            if_id,
                            src: rts.network(),
                            dst: lts.network(),
                            prefixlen_src: rts.prefix_len(),
                            prefixlen_dst: lts.prefix_len(),
                            direction: 0, // XFRM_POLICY_IN
                            priority: 1000,
                        };
                        let _ = xfrm.upsert_if_id_policy(&out_spec);
                        let _ = xfrm.upsert_if_id_policy(&in_spec);
                    }
                }
            }
        }
        if ipsec_loaded > 0 {
            actions.push(format!("ipsec_vici:ok({ipsec_loaded})"));
        }
    }

    let _ = ha_standby;
    Ok(if actions.is_empty() {
        "services:noop".to_owned()
    } else {
        actions.join(",")
    })
}

/// Проверяет, что имя сетевого интерфейса Linux безопасно для sysfs/procfs (`1..=15` ASCII `[a-zA-Z0-9_.-]`,
/// без `/`, `..`, `all`, `default`, исключая path traversal в `/proc/sys/net/ipv4/conf/{ifname}/arp_notify`).
#[must_use]
pub fn is_safe_linux_ifname(ifname: &str) -> bool {
    !ifname.is_empty()
        && ifname.len() <= 15
        && !matches!(ifname, "." | ".." | "all" | "default")
        && ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Отправляет L2/NDP-уведомления (L2 FDB learning + `arp_notify=1` для IPv4, Unsolicited Neighbor Advertisement
/// `ICMPv6 type=136 Override` на `ff02::1` для IPv6) сразу после `RTM_NEWADDR` при `PromoteHaNode`.
pub fn broadcast_vip_gratuitous_announcements(floating_vips: &[(String, IpNet)]) {
    for (ifname, vip_net) in floating_vips {
        if !is_safe_linux_ifname(ifname) {
            continue;
        }
        match vip_net.addr() {
            IpAddr::V4(v4) => {
                let notify_path = format!("/proc/sys/net/ipv4/conf/{ifname}/arp_notify");
                if std::fs::symlink_metadata(&notify_path)
                    .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                {
                    let _ = std::fs::write(&notify_path, b"1\n");
                }
                if let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(v4, 0)) {
                    let _ = sock.set_broadcast(true);
                    let _ = sock.send_to(&[], SocketAddrV4::new(Ipv4Addr::BROADCAST, 9));
                }
            }
            IpAddr::V6(v6) => {
                let Some(ifidx) =
                    std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                else {
                    continue;
                };
                if let Ok(sock) = socket_with(
                    RustixAf::INET6,
                    SocketType::RAW,
                    SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                    Some(ipproto::ICMPV6),
                ) {
                    let _ = rustix::net::sockopt::set_ipv6_multicast_hops(&sock, 255);
                    // ICMPv6 Neighbor Advertisement (type=136, code=0, checksum=0 — заполняется ядром, Override=0x20, target=v6)
                    let mut na = [0u8; 24];
                    na[0] = 136;
                    na[4] = 0x20; // Override flag (unsolicited)
                    na[8..24].copy_from_slice(&v6.octets());
                    let all_nodes =
                        SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 0, 0, ifidx);
                    let _ = sendto(&sock, &na, SendFlags::empty(), &all_nodes);
                }
            }
        }
    }
}

pub fn exec_flush_conntrack_by_mark(
    mask: u32,
    expected: u32,
    only_l4_proto: Option<u8>,
) -> Result<usize, PrivilegedError> {
    let mut ct = CtNetlinkClient::open()?;
    Ok(ct.delete_by_mark_mask(mask, expected, only_l4_proto)?)
}

pub fn exec_flush_conntrack_by_cidrs(cidrs: &[IpNet]) -> Result<usize, PrivilegedError> {
    let mut ct = CtNetlinkClient::open()?;
    Ok(ct.delete_by_cidrs(cidrs)?)
}

pub fn exec_promote_ha_node(
    entries: &[ConntrackEntrySummary],
    revoked_cidrs: &[IpNet],
    quarantine_cidrs: &[IpNet],
    revoked_labels: &[CtRuleLabel],
    floating_vips: &[(String, IpNet)],
) -> Result<(usize, HaPromoteFilterReport), PrivilegedError> {
    let report = filter_and_sanitize_ha_promote_entries(
        entries,
        revoked_cidrs,
        quarantine_cidrs,
        revoked_labels,
    );
    let mut ct = CtNetlinkClient::open()?;
    let batch: Vec<(&ConntrackEntrySummary, u32, bool)> = report
        .accepted
        .iter()
        .map(|item| (&item.entry, item.sanitized_mark, item.set_tcp_be_liberal))
        .collect();
    let injected = ct.inject_ha_promoted_batch(&batch)?;
    if !floating_vips.is_empty() {
        let mut rt = RtNetlinkClient::open()?;
        rt.apply_floating_vips_nodad(floating_vips, true)?;
        broadcast_vip_gratuitous_announcements(floating_vips);
    }
    Ok((injected, report))
}
