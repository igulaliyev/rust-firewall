//! Клиент `NFNL_SUBSYS_CTNETLINK` (`ctnetlink`) для хирургического обрыва активных сессий
//! по 128-бит `CtRuleLabel`, маске `CTA_MARK` (`Multi-WAN down/recover`), списку CIDR (`EDL`/`Posture`)
//! и контролируемой инъекции состояний при `HA` promote (`IP_CT_TCP_FLAG_BE_LIBERAL`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use policy_ir::CtRuleLabel;
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, CTA_ID, CTA_IP_V4_DST, CTA_IP_V4_SRC, CTA_IP_V6_DST, CTA_IP_V6_SRC,
    CTA_LABELS, CTA_MARK, CTA_PROTO_DST_PORT, CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_PROTOINFO,
    CTA_PROTOINFO_TCP, CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, CTA_PROTOINFO_TCP_FLAGS_REPLY,
    CTA_PROTOINFO_TCP_STATE, CTA_STATUS, CTA_TIMEOUT, CTA_TUPLE_IP, CTA_TUPLE_ORIG,
    CTA_TUPLE_PROTO, CTA_TUPLE_REPLY, CTA_ZONE, IP_CT_TCP_FLAG_BE_LIBERAL, IPCTNL_MSG_CT_DELETE,
    IPCTNL_MSG_CT_GET, IPCTNL_MSG_CT_NEW, IPS_ASSURED, IPS_CONFIRMED, IPS_SEEN_REPLY, NFNETLINK_V0,
    NFNL_SUBSYS_CTNETLINK, NLA_F_NESTED, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_REPLACE, NLM_F_REQUEST, TCP_CONNTRACK_ESTABLISHED, nfnl_msg_type,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConntrackEntrySummary {
    pub family: u8,
    pub ct_id: Option<u32>,
    pub labels: Option<[u8; 16]>,
    pub mark: Option<u32>,
    pub status: Option<u32>,
    pub timeout_secs: Option<u32>,
    pub l4_proto: Option<u8>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    #[serde(default)]
    pub reply_src_ip: Option<IpAddr>,
    #[serde(default)]
    pub reply_dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_state: Option<u8>,
    pub tuple_orig_raw: Vec<u8>,
    pub tuple_reply_raw: Vec<u8>,
    pub zone_raw: Option<Vec<u8>>,
}

/// Клиент `NFNL_SUBSYS_CTNETLINK` (без `libnetfilter_conntrack` и без вызова `conntrack` CLI).
pub struct CtNetlinkClient {
    sock: NetlinkSocket,
}

impl CtNetlinkClient {
    pub fn open() -> Result<Self, NetlinkError> {
        Ok(Self {
            sock: NetlinkSocket::open(NetlinkProto::Netfilter, 0)?,
        })
    }

    /// Дампит активные записи conntrack для заданного семейства (`AF_INET` / `AF_INET6`).
    pub fn dump_entries(&mut self, family: u8) -> Result<Vec<ConntrackEntrySummary>, NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET),
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
        );
        buf.push_nfgenmsg(family, NFNETLINK_V0, 0);
        buf.end_nlmsg(m);

        let replies = self.sock.dump(buf.as_slice(), seq)?;
        let mut entries = Vec::with_capacity(replies.len());
        for (_msg_type, payload) in replies {
            if let Some(entry) = parse_conntrack_entry(&payload) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Удаляет все активные conntrack-сессии, помеченные одной из меток `labels` (`RULE-05` / `revoke_mode: immediate`).
    pub fn delete_by_ct_labels(&mut self, labels: &[CtRuleLabel]) -> Result<usize, NetlinkError> {
        if labels.is_empty() {
            return Ok(0);
        }
        let targets: Vec<[u8; 16]> = labels
            .iter()
            .copied()
            .map(CtRuleLabel::to_be_bytes)
            .collect();
        self.delete_matching(|entry| {
            entry
                .labels
                .is_some_and(|entry_lbl| targets.contains(&entry_lbl))
        })
    }

    /// Удаляет активные сессии, у которых `(ct_mark & mask) == (expected & mask)` (и опционально совпадает `l4_proto`).
    /// Используется для `flush_states_on_down` и `flush_states_on_recover` (Multi-WAN `WAN-01..05`).
    pub fn delete_by_mark_mask(
        &mut self,
        mask: u32,
        expected: u32,
        only_l4_proto: Option<u8>,
    ) -> Result<usize, NetlinkError> {
        let masked_expected = expected & mask;
        self.delete_matching(|entry| {
            let mark_ok = entry.mark.is_some_and(|m| (m & mask) == masked_expected);
            let proto_ok = only_l4_proto.is_none_or(|p| entry.l4_proto == Some(p));
            mark_ok && proto_ok
        })
    }

    /// Удаляет активные сессии, чей `orig` или `reply` IP (`src`/`dst`, включая DNAT-цели!) попадает в `cidrs`.
    pub fn delete_by_cidrs(&mut self, cidrs: &[IpNet]) -> Result<usize, NetlinkError> {
        if cidrs.is_empty() {
            return Ok(0);
        }
        self.delete_matching(|entry| {
            [
                entry.src_ip,
                entry.dst_ip,
                entry.reply_src_ip,
                entry.reply_dst_ip,
            ]
            .into_iter()
            .flatten()
            .any(|ip| cidrs.iter().any(|c| c.contains(&ip)))
        })
    }

    fn delete_matching(
        &mut self,
        predicate: impl Fn(&ConntrackEntrySummary) -> bool,
    ) -> Result<usize, NetlinkError> {
        let mut deleted = 0usize;
        for family in [AF_INET, AF_INET6] {
            let entries = self.dump_entries(family)?;
            for entry in entries {
                if !predicate(&entry) || entry.tuple_orig_raw.is_empty() {
                    continue;
                }
                let mut buf = NlBuf::new();
                let seq = self.sock.next_seq();
                let m = buf.begin_nlmsg(
                    nfnl_msg_type(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE),
                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS,
                    seq,
                );
                buf.push_nfgenmsg(entry.family, NFNETLINK_V0, 0);
                buf.attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &entry.tuple_orig_raw);
                if let Some(id) = entry.ct_id {
                    buf.attr_be32(CTA_ID, id);
                }
                if let Some(z) = &entry.zone_raw {
                    buf.attr(CTA_ZONE, z);
                }
                buf.end_nlmsg(m);

                match self.sock.transact_ack(buf.as_slice(), &[seq]) {
                    Ok(()) => deleted += 1,
                    Err(NetlinkError::KernelAck { code: -2, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(deleted)
    }

    /// Инжектирует отфильтрованную реплицированную запись `HA` в ядерный `conntrack` (`IPCTNL_MSG_CT_NEW`).
    /// Для уже установленных TCP-сессий (`ESTABLISHED`) адресно выставляет `IP_CT_TCP_FLAG_BE_LIBERAL`,
    /// не ослабляя глобальный `net.netfilter.nf_conntrack_tcp_be_liberal = 0` (`HA-01..07`).
    pub fn inject_ha_promoted_entry(
        &mut self,
        entry: &ConntrackEntrySummary,
        sanitized_mark: u32,
        set_tcp_be_liberal: bool,
    ) -> Result<(), NetlinkError> {
        let seq = self.sock.next_seq();
        let msg = build_ha_promote_ct_new_msg(entry, sanitized_mark, set_tcp_be_liberal, seq)?;
        match self.sock.transact_ack(&msg, &[seq]) {
            Ok(()) | Err(NetlinkError::KernelAck { code: -17, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Собирает бинарное сообщение `IPCTNL_MSG_CT_NEW` для HA promote (используется и в живом ядре, и в unit-тестах).
/// Валидирует структуру сырых кортежей `CTA_TUPLE_ORIG` и `CTA_TUPLE_REPLY` на соответствие заявленным IP-адресам
/// (исключает инъекцию произвольных Netlink-атрибутов в обход санитарного фильтра HA).
pub fn build_ha_promote_ct_new_msg(
    entry: &ConntrackEntrySummary,
    sanitized_mark: u32,
    set_tcp_be_liberal: bool,
    seq: u32,
) -> Result<Vec<u8>, NetlinkError> {
    if entry.tuple_orig_raw.is_empty() || entry.tuple_reply_raw.is_empty() {
        return Err(NetlinkError::CompileError(
            "HA promote требует оба кортежа CTA_TUPLE_ORIG и CTA_TUPLE_REPLY".to_owned(),
        ));
    }
    let (mut raw_orig_src, mut raw_orig_dst, mut raw_orig_p, mut _p1, mut _p2) =
        (None, None, None, None, None);
    let (mut raw_rep_src, mut raw_rep_dst, mut _rp, mut _p3, mut _p4) =
        (None, None, None, None, None);
    if iter_nlas(&entry.tuple_orig_raw).is_err() || iter_nlas(&entry.tuple_reply_raw).is_err() {
        return Err(NetlinkError::CompileError(
            "повреждённые сырые NLA-кортежи в HA promote".to_owned(),
        ));
    }
    parse_tuple_fields(
        &entry.tuple_orig_raw,
        &mut raw_orig_src,
        &mut raw_orig_dst,
        &mut raw_orig_p,
        &mut _p1,
        &mut _p2,
    );
    parse_tuple_fields(
        &entry.tuple_reply_raw,
        &mut raw_rep_src,
        &mut raw_rep_dst,
        &mut _rp,
        &mut _p3,
        &mut _p4,
    );
    // Если в сырых кортежах присутствуют IP, они обязаны совпадать с проверенными полями ConntrackEntrySummary
    if let (Some(decl), Some(raw)) = (entry.src_ip, raw_orig_src)
        && decl != raw
    {
        return Err(NetlinkError::CompileError(
            "несовпадение src_ip и сырого CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let (Some(decl), Some(raw)) = (entry.dst_ip, raw_orig_dst)
        && decl != raw
    {
        return Err(NetlinkError::CompileError(
            "несовпадение dst_ip и сырого CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let (Some(decl), Some(raw)) = (entry.reply_src_ip, raw_rep_src)
        && decl != raw
    {
        return Err(NetlinkError::CompileError(
            "несовпадение reply_src_ip и сырого CTA_TUPLE_REPLY при HA promote".to_owned(),
        ));
    }
    if let (Some(decl), Some(raw)) = (entry.reply_dst_ip, raw_rep_dst)
        && decl != raw
    {
        return Err(NetlinkError::CompileError(
            "несовпадение reply_dst_ip и сырого CTA_TUPLE_REPLY при HA promote".to_owned(),
        ));
    }
    let mut buf = NlBuf::new();
    let m = buf.begin_nlmsg(
        nfnl_msg_type(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW),
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    buf.push_nfgenmsg(entry.family, NFNETLINK_V0, 0);
    buf.attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &entry.tuple_orig_raw);
    buf.attr(CTA_TUPLE_REPLY | NLA_F_NESTED, &entry.tuple_reply_raw);
    buf.attr_be32(
        CTA_STATUS,
        entry
            .status
            .unwrap_or(IPS_SEEN_REPLY | IPS_ASSURED | IPS_CONFIRMED),
    );
    buf.attr_be32(
        CTA_TIMEOUT,
        entry.timeout_secs.unwrap_or(300).clamp(15, 3600),
    );
    buf.attr_be32(CTA_MARK, sanitized_mark);
    if let Some(lbl) = entry.labels {
        buf.attr(CTA_LABELS, &lbl);
    }
    if let Some(z) = &entry.zone_raw {
        buf.attr(CTA_ZONE, z);
    }
    if entry.l4_proto == Some(6) {
        let tcp_state = entry.tcp_state.unwrap_or(TCP_CONNTRACK_ESTABLISHED);
        buf.nested(CTA_PROTOINFO, |pi| {
            pi.nested(CTA_PROTOINFO_TCP, |tcp| {
                tcp.attr_u8(CTA_PROTOINFO_TCP_STATE, tcp_state);
                if set_tcp_be_liberal && tcp_state == TCP_CONNTRACK_ESTABLISHED {
                    // struct nf_ct_tcp_flags { __u8 flags; __u8 mask; }
                    let flags_pair = [IP_CT_TCP_FLAG_BE_LIBERAL, IP_CT_TCP_FLAG_BE_LIBERAL];
                    tcp.attr(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, &flags_pair);
                    tcp.attr(CTA_PROTOINFO_TCP_FLAGS_REPLY, &flags_pair);
                }
            });
        });
    }
    buf.end_nlmsg(m);
    Ok(buf.into_vec())
}

#[must_use]
pub fn parse_conntrack_entry(payload_with_nfgenmsg: &[u8]) -> Option<ConntrackEntrySummary> {
    if payload_with_nfgenmsg.len() < 4 {
        return None;
    }
    let family = payload_with_nfgenmsg[0];
    let nlas = iter_nlas(&payload_with_nfgenmsg[4..]).ok()?;
    let mut ct_id = None;
    let mut labels = None;
    let mut mark = None;
    let mut status = None;
    let mut timeout_secs = None;
    let mut tuple_orig_raw = Vec::new();
    let mut tuple_reply_raw = Vec::new();
    let mut zone_raw = None;
    let mut l4_proto = None;
    let mut src_ip = None;
    let mut dst_ip = None;
    let mut reply_src_ip = None;
    let mut reply_dst_ip = None;
    let mut src_port = None;
    let mut dst_port = None;
    let mut tcp_state = None;

    for attr in nlas {
        match attr.attr_type {
            CTA_TUPLE_ORIG => {
                tuple_orig_raw = attr.payload.to_vec();
                parse_tuple_fields(
                    attr.payload,
                    &mut src_ip,
                    &mut dst_ip,
                    &mut l4_proto,
                    &mut src_port,
                    &mut dst_port,
                );
            }
            CTA_TUPLE_REPLY => {
                tuple_reply_raw = attr.payload.to_vec();
                let mut _rep_proto = None;
                let mut _rep_sp = None;
                let mut _rep_dp = None;
                parse_tuple_fields(
                    attr.payload,
                    &mut reply_src_ip,
                    &mut reply_dst_ip,
                    &mut _rep_proto,
                    &mut _rep_sp,
                    &mut _rep_dp,
                );
            }
            CTA_ID if attr.payload.len() == 4 => {
                ct_id = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            CTA_MARK if attr.payload.len() == 4 => {
                mark = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            CTA_STATUS if attr.payload.len() == 4 => {
                status = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            CTA_TIMEOUT if attr.payload.len() == 4 => {
                timeout_secs = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            CTA_PROTOINFO => {
                if let Ok(pi_nlas) = iter_nlas(attr.payload) {
                    for pa in pi_nlas {
                        if pa.attr_type == CTA_PROTOINFO_TCP
                            && let Ok(tcp_nlas) = iter_nlas(pa.payload)
                        {
                            for ta in tcp_nlas {
                                if ta.attr_type == CTA_PROTOINFO_TCP_STATE && !ta.payload.is_empty()
                                {
                                    tcp_state = Some(ta.payload[0]);
                                }
                            }
                        }
                    }
                }
            }
            CTA_LABELS if attr.payload.len() >= 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&attr.payload[..16]);
                labels = Some(arr);
            }
            CTA_ZONE => {
                zone_raw = Some(attr.payload.to_vec());
            }
            _ => {}
        }
    }

    Some(ConntrackEntrySummary {
        family,
        ct_id,
        labels,
        mark,
        status,
        timeout_secs,
        l4_proto,
        src_ip,
        dst_ip,
        reply_src_ip,
        reply_dst_ip,
        src_port,
        dst_port,
        tcp_state,
        tuple_orig_raw,
        tuple_reply_raw,
        zone_raw,
    })
}

/// Извлекает пару `(src_ip, dst_ip)` из сырого NLA-кортежа `CTA_TUPLE_ORIG` или `CTA_TUPLE_REPLY`.
#[must_use]
pub fn extract_tuple_ips(tuple_raw: &[u8]) -> (Option<IpAddr>, Option<IpAddr>) {
    let mut src = None;
    let mut dst = None;
    let mut _proto = None;
    let mut _sp = None;
    let mut _dp = None;
    parse_tuple_fields(
        tuple_raw,
        &mut src,
        &mut dst,
        &mut _proto,
        &mut _sp,
        &mut _dp,
    );
    (src, dst)
}

fn parse_tuple_fields(
    tuple_raw: &[u8],
    src_ip: &mut Option<IpAddr>,
    dst_ip: &mut Option<IpAddr>,
    l4_proto: &mut Option<u8>,
    src_port: &mut Option<u16>,
    dst_port: &mut Option<u16>,
) {
    let Ok(nlas) = iter_nlas(tuple_raw) else {
        return;
    };
    for a in nlas {
        match a.attr_type {
            CTA_TUPLE_IP => {
                if let Ok(ip_nlas) = iter_nlas(a.payload) {
                    for ia in ip_nlas {
                        match ia.attr_type {
                            CTA_IP_V4_SRC if ia.payload.len() == 4 => {
                                *src_ip = Some(IpAddr::V4(Ipv4Addr::new(
                                    ia.payload[0],
                                    ia.payload[1],
                                    ia.payload[2],
                                    ia.payload[3],
                                )));
                            }
                            CTA_IP_V4_DST if ia.payload.len() == 4 => {
                                *dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                                    ia.payload[0],
                                    ia.payload[1],
                                    ia.payload[2],
                                    ia.payload[3],
                                )));
                            }
                            CTA_IP_V6_SRC if ia.payload.len() == 16 => {
                                let mut b = [0u8; 16];
                                b.copy_from_slice(ia.payload);
                                *src_ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
                            }
                            CTA_IP_V6_DST if ia.payload.len() == 16 => {
                                let mut b = [0u8; 16];
                                b.copy_from_slice(ia.payload);
                                *dst_ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
                            }
                            _ => {}
                        }
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                if let Ok(pr_nlas) = iter_nlas(a.payload) {
                    for pa in pr_nlas {
                        match pa.attr_type {
                            CTA_PROTO_NUM if !pa.payload.is_empty() => {
                                *l4_proto = Some(pa.payload[0]);
                            }
                            CTA_PROTO_SRC_PORT if pa.payload.len() == 2 => {
                                *src_port =
                                    Some(u16::from_be_bytes([pa.payload[0], pa.payload[1]]));
                            }
                            CTA_PROTO_DST_PORT if pa.payload.len() == 2 => {
                                *dst_port =
                                    Some(u16::from_be_bytes([pa.payload[0], pa.payload[1]]));
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
