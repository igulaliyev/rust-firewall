//! P1 Enterprise привилегированные операции брокера:
//! - передача открытых `NFQUEUE` сокетов непривилегированному `firewall-l7-guard` через 100% safe `SCM_RIGHTS` (`IPS-01`);
//! - настройка `WireGuard` (`GENL`), `TC` + 7-уровневой `RPDB`;
//! - адресный сброс `conntrack` по маске `CTA_MARK` (`Multi-WAN`) и списку CIDR (`EDL`/`Posture`);
//! - `HA Promote` с фильтрацией отозванных/карантинных сессий, снятием `IPS_BYPASS` при `IPS_DEEP_DPI_REQ`
//!   и per-entry `IP_CT_TCP_FLAG_BE_LIBERAL` строго для `TCP_CONNTRACK_ESTABLISHED`.

use std::collections::BTreeMap;
use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;

use firewall_netlink::uapi::{
    MARK_IPS_BYPASS, MARK_IPS_DEEP_DPI_REQ, META_IPS_VERDICT_PENDING, TCP_CONNTRACK_ESTABLISHED,
};
use firewall_netlink::{
    ConntrackEntrySummary, CtNetlinkClient, GenlClient, NfqSocket, RtNetlinkClient,
    TcNetlinkClient, WgDeviceNetlinkSpec, build_seven_tier_rpdb, build_tc_plan,
};
use ipnet::IpNet;
use policy_ir::{CtRuleLabel, PolicyIr};
use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::sockopt::socket_peercred;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use crate::error::PrivilegedError;

/// Максимум файловых дескрипторов в одном `SCM_RIGHTS` сообщении.
pub const MAX_SCM_RIGHTS_FDS: usize = 16;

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
    pub cleared_bypass_for_dpi: usize,
}

/// Детерминированный санитарный фильтр при промоуте `Standby -> Active` (`HA-03/HA-05/IPS-05`):
/// 1. Отбрасывает сессии с IP из `revoked_cidrs` или `revoked_labels` (`RevocationOverlayV1`).
/// 2. Отбрасывает сессии с IP из `quarantine_cidrs` (`@posture_quarantine`).
/// 3. Снимает временный бит `META_IPS_VERDICT_PENDING`, и если у сессии установлен `MARK_IPS_DEEP_DPI_REQ`,
///    принудительно сбрасывает `MARK_IPS_BYPASS` (исключает обход глубокого DPI после failover).
/// 4. Выставляет `set_tcp_be_liberal = true` СТРОГО на записях `TCP` в состоянии `TCP_CONNTRACK_ESTABLISHED`
///    (глобальный `nf_conntrack_tcp_be_liberal` остаётся `0`!).
#[must_use]
pub fn filter_and_sanitize_ha_promote_entries(
    entries: &[ConntrackEntrySummary],
    revoked_cidrs: &[IpNet],
    quarantine_cidrs: &[IpNet],
    revoked_labels: &[CtRuleLabel],
) -> HaPromoteFilterReport {
    let mut report = HaPromoteFilterReport::default();

    for entry in entries {
        let matches_revoked_label = entry
            .labels
            .is_some_and(|raw| revoked_labels.iter().any(|lbl| lbl.to_be_bytes() == raw));
        let (raw_orig_src, raw_orig_dst) =
            firewall_netlink::extract_tuple_ips(&entry.tuple_orig_raw);
        let (raw_rep_src, raw_rep_dst) =
            firewall_netlink::extract_tuple_ips(&entry.tuple_reply_raw);
        let all_ips = [
            entry.src_ip,
            entry.dst_ip,
            entry.reply_src_ip,
            entry.reply_dst_ip,
            raw_orig_src,
            raw_orig_dst,
            raw_rep_src,
            raw_rep_dst,
        ];
        let matches_revoked_ip = all_ips
            .into_iter()
            .flatten()
            .any(|ip| revoked_cidrs.iter().any(|c| c.contains(&ip)));
        if matches_revoked_label || matches_revoked_ip {
            report.dropped_revoked += 1;
            continue;
        }

        let matches_quarantine = all_ips
            .into_iter()
            .flatten()
            .any(|ip| quarantine_cidrs.iter().any(|c| c.contains(&ip)));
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
            entry.l4_proto == Some(6) && entry.tcp_state == Some(TCP_CONNTRACK_ESTABLISHED);

        report.accepted.push(SanitizedHaPromoteItem {
            entry: entry.clone(),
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
    if queue_ids.is_empty() || queue_ids.len() > MAX_SCM_RIGHTS_FDS {
        return Err(PrivilegedError::InvalidRequest(format!(
            "недопустимое число NFQUEUE очередей: {} (разрешено 1..={MAX_SCM_RIGHTS_FDS})",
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

    let mut owned_fds = Vec::with_capacity(queue_ids.len());
    for &qid in queue_ids {
        let sock = NfqSocket::open_and_bind(qid, copy_range, queue_maxlen)?;
        owned_fds.push(sock.into_owned_fd());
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

    let mut tag = Vec::with_capacity(queue_ids.len() * 2);
    for &qid in queue_ids {
        tag.extend_from_slice(&qid.to_be_bytes());
    }
    let borrowed: Vec<BorrowedFd<'_>> = owned_fds.iter().map(OwnedFd::as_fd).collect();
    send_scm_rights_fds(&stream, &tag, &borrowed)?;
    Ok(owned_fds.len())
}

pub fn exec_configure_wireguard(spec: &WgDeviceNetlinkSpec) -> Result<(), PrivilegedError> {
    let mut genl = GenlClient::open()?;
    genl.set_wireguard_device(spec)?;
    Ok(())
}

pub fn exec_apply_tc_and_rpdb(
    ir: &PolicyIr,
    iface_indices: &BTreeMap<String, i32>,
) -> Result<(usize, usize), PrivilegedError> {
    let rpdb = build_seven_tier_rpdb(&ir.network, &ir.routing);
    let mut rt = RtNetlinkClient::open()?;
    rt.reconcile_multi_wan_rpdb(&ir.network, &ir.routing)?;

    let _tc_plan = build_tc_plan(&ir.qos, &ir.mirroring, &ir.l2_storm_control);
    let mut tc = TcNetlinkClient::open()?;
    let mut applied_filters = 0usize;
    for q in &ir.qos.interfaces {
        if let Some(&ifidx) = iface_indices.get(&q.interface) {
            tc.ensure_clsact(ifidx)?;
            match q.profile {
                firewall_config::QosProfileKind::FairAqm => tc.apply_cake_qdisc(ifidx, q)?,
                firewall_config::QosProfileKind::SlaHierarchical => {
                    tc.apply_htb_sla_qdisc(ifidx, q)?
                }
                firewall_config::QosProfileKind::HighSpeedEdt => tc.apply_fq_root_qdisc(ifidx)?,
            }
            if q.ingress_kbps.is_some() {
                tc.add_qos_ctinfo_filter(
                    ifidx,
                    q.vrf_ct_zone,
                    firewall_netlink::TC_PREF_QOS_CTINFO_BASE,
                )?;
                applied_filters += 1;
            }
        }
    }
    let dst_map: BTreeMap<&str, &firewall_config::MirrorDestinationConfig> = ir
        .mirroring
        .destinations
        .iter()
        .map(|d| (d.id.as_str(), d))
        .collect();
    for dst in &ir.mirroring.destinations {
        if let Some(ifname) = dst.interface.as_deref()
            && let Some(&ifidx) = iface_indices.get(ifname)
        {
            tc.ensure_clsact(ifidx)?;
            tc.add_mirror_ingress_drop(ifidx)?;
            applied_filters += 1;
        }
    }
    for sess in &ir.mirroring.sessions {
        let Some(dst) = dst_map.get(sess.destination.as_str()) else {
            continue;
        };
        let Some(dst_ifname) = dst.interface.as_deref() else {
            continue;
        };
        let Some(&dst_ifidx) = iface_indices.get(dst_ifname) else {
            continue;
        };
        let Ok(dst_u32) = u32::try_from(dst_ifidx) else {
            continue;
        };
        for (idx, src) in sess.sources.iter().enumerate() {
            if let Some(&src_ifidx) = iface_indices.get(&src.interface) {
                tc.ensure_clsact(src_ifidx)?;
                let prio = firewall_netlink::TC_PREF_PORT_MIRROR_BASE
                    .saturating_add(u16::try_from(idx).unwrap_or(0));
                match src.direction {
                    firewall_config::MirrorDirection::Ingress => {
                        tc.add_matchall_mirred_filter(src_ifidx, dst_u32, false, prio, false)?;
                        applied_filters += 1;
                    }
                    firewall_config::MirrorDirection::Egress => {
                        tc.add_matchall_mirred_filter(src_ifidx, dst_u32, true, prio, false)?;
                        applied_filters += 1;
                    }
                    firewall_config::MirrorDirection::Both => {
                        tc.add_matchall_mirred_filter(src_ifidx, dst_u32, false, prio, false)?;
                        tc.add_matchall_mirred_filter(src_ifidx, dst_u32, true, prio, false)?;
                        applied_filters += 2;
                    }
                }
            }
        }
    }
    Ok((rpdb.len(), applied_filters))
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
    let mut injected = 0usize;
    for item in &report.accepted {
        ct.inject_ha_promoted_entry(&item.entry, item.sanitized_mark, item.set_tcp_be_liberal)?;
        injected += 1;
    }
    if !floating_vips.is_empty() {
        let mut rt = RtNetlinkClient::open()?;
        rt.apply_floating_vips_nodad(floating_vips, true)?;
    }
    Ok((injected, report))
}
