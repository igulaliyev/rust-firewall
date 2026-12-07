//! Клиент `NFNL_SUBSYS_CTNETLINK` (`ctnetlink`) для хирургического обрыва активных сессий
//! по 128-бит `CtRuleLabel`, маске `CTA_MARK` (`Multi-WAN down/recover`), списку CIDR (`EDL`/`Posture`)
//! и контролируемой инъекции состояний при `HA` promote (`IP_CT_TCP_FLAG_BE_LIBERAL`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use policy_ir::{CtRuleLabel, IpIntervalSet};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas_lazy};
use crate::uapi::{
    AF_INET, AF_INET6, CTA_COUNTERS_BYTES, CTA_COUNTERS_ORIG, CTA_COUNTERS_PACKETS,
    CTA_COUNTERS_REPLY, CTA_ID, CTA_IP_V4_DST, CTA_IP_V4_SRC, CTA_IP_V6_DST, CTA_IP_V6_SRC,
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
    #[serde(default)]
    pub orig_packets: u64,
    #[serde(default)]
    pub orig_bytes: u64,
    #[serde(default)]
    pub reply_packets: u64,
    #[serde(default)]
    pub reply_bytes: u64,
    pub tuple_orig_raw: Vec<u8>,
    pub tuple_reply_raw: Vec<u8>,
    pub zone_raw: Option<Vec<u8>>,
}

impl ConntrackEntrySummary {
    /// Декодирует идентификатор conntrack-зоны из `CTA_ZONE` (`u16` BE).
    #[must_use]
    pub fn zone_id(&self) -> Option<u16> {
        let z = self.zone_raw.as_deref()?;
        if z.len() == 2 {
            Some(u16::from_be_bytes([z[0], z[1]]))
        } else {
            None
        }
    }

    /// Декодирует 128-бит `CtRuleLabel` (`uid`, `gen`) из `CTA_LABELS`.
    #[must_use]
    pub fn decoded_ct_label(&self) -> Option<CtRuleLabel> {
        let arr = self.labels?;
        let lbl = CtRuleLabel::from_be_bytes(arr);
        if lbl.rule_uid == 0 && lbl.rule_gen == 0 {
            None
        } else {
            Some(lbl)
        }
    }
}

/// Структурированный фильтр поиска и хирургического обрыва активных сессий `conntrack`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConntrackFilterSpec {
    #[serde(default)]
    pub ct_id: Option<u32>,
    #[serde(default)]
    pub src_cidr: Option<IpNet>,
    #[serde(default)]
    pub dst_cidr: Option<IpNet>,
    #[serde(default)]
    pub l4_proto: Option<u8>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub mark: Option<u32>,
}

impl ConntrackFilterSpec {
    #[must_use]
    pub const fn has_any_selector(&self) -> bool {
        self.ct_id.is_some()
            || self.src_cidr.is_some()
            || self.dst_cidr.is_some()
            || self.l4_proto.is_some()
            || self.src_port.is_some()
            || self.dst_port.is_some()
            || self.mark.is_some()
    }

    #[must_use]
    pub fn matches_entry(&self, entry: &ConntrackEntrySummary) -> bool {
        if let Some(id) = self.ct_id
            && entry.ct_id != Some(id)
        {
            return false;
        }
        if let Some(net) = self.src_cidr {
            let hit = [entry.src_ip, entry.reply_dst_ip]
                .into_iter()
                .flatten()
                .any(|ip| net.contains(&ip));
            if !hit {
                return false;
            }
        }
        if let Some(net) = self.dst_cidr {
            let hit = [entry.dst_ip, entry.reply_src_ip]
                .into_iter()
                .flatten()
                .any(|ip| net.contains(&ip));
            if !hit {
                return false;
            }
        }
        if let Some(proto) = self.l4_proto
            && entry.l4_proto != Some(proto)
        {
            return false;
        }
        if let Some(sp) = self.src_port
            && entry.src_port != Some(sp)
        {
            return false;
        }
        if let Some(dp) = self.dst_port
            && entry.dst_port != Some(dp)
        {
            return false;
        }
        if let Some(m) = self.mark
            && entry.mark != Some(m)
        {
            return false;
        }
        true
    }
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

    /// Возвращает отфильтрованные сессии `conntrack` (`AF_INET` + `AF_INET6`) для UI Conntrack Explorer
    /// (включая `SYN_SENT`/`TIME_WAIT`/UDP/ICMP; очищает сырые `tuple_*_raw` для компактного IPC).
    pub fn query_entries(
        &mut self,
        filter: &ConntrackFilterSpec,
        max_entries: usize,
    ) -> Result<(usize, Vec<ConntrackEntrySummary>), NetlinkError> {
        let cap = max_entries.clamp(1, 1000);
        let mut total_matched = 0usize;
        let mut out = Vec::with_capacity(cap.min(256));
        for family in [AF_INET, AF_INET6] {
            let entries = match self.dump_entries(family) {
                Ok(v) => v,
                Err(_) if family == AF_INET6 => Vec::new(),
                Err(e) => return Err(e),
            };
            for mut entry in entries {
                if !filter.matches_entry(&entry) {
                    continue;
                }
                total_matched += 1;
                if out.len() < cap {
                    entry.tuple_orig_raw.clear();
                    entry.tuple_reply_raw.clear();
                    out.push(entry);
                }
            }
        }
        Ok((total_matched, out))
    }

    /// Хирургически удаляет сессии `conntrack`, совпадающие с `filter` (fail-closed: пустой фильтр запрещён!).
    pub fn delete_by_filter(
        &mut self,
        filter: &ConntrackFilterSpec,
    ) -> Result<usize, NetlinkError> {
        if !filter.has_any_selector() {
            return Err(NetlinkError::CompileError(
                "удаление conntrack-сессий требует минимум один сужающий фильтр".to_owned(),
            ));
        }
        self.delete_matching(|entry| filter.matches_entry(entry))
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
    /// Использует `IpIntervalSet` (`O(N log M)`) и многосообщенческий батчинг Netlink (`<= 512` сообщений на `sendto`).
    pub fn delete_by_cidrs(&mut self, cidrs: &[IpNet]) -> Result<usize, NetlinkError> {
        if cidrs.is_empty() {
            return Ok(0);
        }
        let interval_set = IpIntervalSet::from_ip_nets(cidrs);
        self.delete_matching(|entry| {
            [
                entry.src_ip,
                entry.dst_ip,
                entry.reply_src_ip,
                entry.reply_dst_ip,
            ]
            .into_iter()
            .flatten()
            .any(|ip| interval_set.contains(ip))
        })
    }

    fn delete_matching(
        &mut self,
        predicate: impl Fn(&ConntrackEntrySummary) -> bool,
    ) -> Result<usize, NetlinkError> {
        const CT_DELETE_BATCH_CHUNK: usize = 512;
        let mut deleted = 0usize;
        for family in [AF_INET, AF_INET6] {
            let entries = self.dump_entries(family)?;
            let matched: Vec<ConntrackEntrySummary> = entries
                .into_iter()
                .filter(|entry| predicate(entry) && !entry.tuple_orig_raw.is_empty())
                .collect();
            for chunk in matched.chunks(CT_DELETE_BATCH_CHUNK) {
                let mut buf = NlBuf::new();
                let mut last_start = 0usize;
                let mut last_seq = 0u32;
                for entry in chunk {
                    let seq = self.sock.next_seq();
                    let m = buf.begin_nlmsg(
                        nfnl_msg_type(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE),
                        NLM_F_REQUEST,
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
                    last_start = m;
                    last_seq = seq;
                }
                if !chunk.is_empty() {
                    buf.enable_ack_on_nlmsg(last_start);
                    let missing =
                        self.sock
                            .transact_multi_msg_ack(buf.as_slice(), last_seq, Some(-2))?;
                    deleted += chunk.len().saturating_sub(missing);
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

    /// Пакетно инжектирует отфильтрованные HA-записи `conntrack` чанками до 512 `IPCTNL_MSG_CT_NEW`
    /// сообщений за один `sendto()` (без `NFNL_MSG_BATCH_BEGIN`, который для `ctnetlink` даёт `-EOPNOTSUPP`).
    pub fn inject_ha_promoted_batch(
        &mut self,
        items: &[(&ConntrackEntrySummary, u32, bool)],
    ) -> Result<usize, NetlinkError> {
        const CT_PROMOTE_BATCH_CHUNK: usize = 512;
        if items.is_empty() {
            return Ok(0);
        }
        let mut injected = 0usize;
        for chunk in items.chunks(CT_PROMOTE_BATCH_CHUNK) {
            let mut buf = NlBuf::new();
            let mut last_start = 0usize;
            let mut last_seq = 0u32;
            for &(entry, sanitized_mark, set_tcp_be_liberal) in chunk {
                let seq = self.sock.next_seq();
                last_start = append_ha_promote_ct_new_msg(
                    &mut buf,
                    entry,
                    sanitized_mark,
                    set_tcp_be_liberal,
                    seq,
                    false,
                )?;
                last_seq = seq;
            }
            if !chunk.is_empty() {
                buf.enable_ack_on_nlmsg(last_start);
                let _existed =
                    self.sock
                        .transact_multi_msg_ack(buf.as_slice(), last_seq, Some(-17))?;
                injected += chunk.len();
            }
        }
        Ok(injected)
    }
}

/// Канонически провалидированный 5-кортеж `ctnetlink` (`CTA_TUPLE_IP` + `CTA_TUPLE_PROTO`),
/// исключающий NLA-smuggling (подмену семейства, дубликаты, `CTA_TUPLE_ZONE` и лишние атрибуты).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedCtTuple {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub l4_proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
}

/// Строгий разбор и валидация сырого NLA-кортежа `CTA_TUPLE_ORIG` / `CTA_TUPLE_REPLY`.
/// Допускает исключительно ровно один `CTA_TUPLE_IP` (строго соответствующий `family`) и один `CTA_TUPLE_PROTO`
/// с ровно одним `CTA_PROTO_NUM`, `CTA_PROTO_SRC_PORT` и `CTA_PROTO_DST_PORT`; любые дубликаты,
/// несовпадающие семейства, `CTA_TUPLE_ZONE` и неизвестные NLA немедленно отклоняются!
pub fn parse_tuple_strict(family: u8, tuple_raw: &[u8]) -> Result<ValidatedCtTuple, NetlinkError> {
    if family != AF_INET && family != AF_INET6 {
        return Err(NetlinkError::CompileError(format!(
            "неподдерживаемое семейство адресов в HA promote: {family}"
        )));
    }
    if tuple_raw.is_empty() {
        return Err(NetlinkError::CompileError(
            "пустой NLA-кортеж в HA promote".to_owned(),
        ));
    }
    let nlas = iter_nlas_lazy(tuple_raw)?;
    let mut ip_payload: Option<&[u8]> = None;
    let mut proto_payload: Option<&[u8]> = None;

    for a in nlas {
        match a.attr_type {
            CTA_TUPLE_IP => {
                if ip_payload.is_some() {
                    return Err(NetlinkError::CompileError(
                        "дубликат CTA_TUPLE_IP в кортеже HA promote".to_owned(),
                    ));
                }
                ip_payload = Some(a.payload);
            }
            CTA_TUPLE_PROTO => {
                if proto_payload.is_some() {
                    return Err(NetlinkError::CompileError(
                        "дубликат CTA_TUPLE_PROTO в кортеже HA promote".to_owned(),
                    ));
                }
                proto_payload = Some(a.payload);
            }
            other => {
                return Err(NetlinkError::CompileError(format!(
                    "запрещённый NLA-атрибут ({other}) внутри кортежа HA promote"
                )));
            }
        }
    }

    let ip_raw = ip_payload.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует CTA_TUPLE_IP в кортеже HA promote".to_owned())
    })?;
    let proto_raw = proto_payload.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует CTA_TUPLE_PROTO в кортеже HA promote".to_owned())
    })?;

    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    for ia in iter_nlas_lazy(ip_raw)? {
        match (family, ia.attr_type) {
            (AF_INET, CTA_IP_V4_SRC) => {
                if src_ip.is_some() || ia.payload.len() != 4 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_IP_V4_SRC".to_owned(),
                    ));
                }
                src_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    ia.payload[0],
                    ia.payload[1],
                    ia.payload[2],
                    ia.payload[3],
                )));
            }
            (AF_INET, CTA_IP_V4_DST) => {
                if dst_ip.is_some() || ia.payload.len() != 4 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_IP_V4_DST".to_owned(),
                    ));
                }
                dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    ia.payload[0],
                    ia.payload[1],
                    ia.payload[2],
                    ia.payload[3],
                )));
            }
            (AF_INET6, CTA_IP_V6_SRC) => {
                if src_ip.is_some() || ia.payload.len() != 16 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_IP_V6_SRC".to_owned(),
                    ));
                }
                let mut b = [0u8; 16];
                b.copy_from_slice(ia.payload);
                src_ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
            }
            (AF_INET6, CTA_IP_V6_DST) => {
                if dst_ip.is_some() || ia.payload.len() != 16 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_IP_V6_DST".to_owned(),
                    ));
                }
                let mut b = [0u8; 16];
                b.copy_from_slice(ia.payload);
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(b)));
            }
            (_, other) => {
                return Err(NetlinkError::CompileError(format!(
                    "недопустимый или несовпадающий с семейством ({family}) NLA-атрибут IP ({other})"
                )));
            }
        }
    }

    let mut l4_proto: Option<u8> = None;
    let mut src_port: Option<u16> = None;
    let mut dst_port: Option<u16> = None;
    for pa in iter_nlas_lazy(proto_raw)? {
        match pa.attr_type {
            CTA_PROTO_NUM => {
                if l4_proto.is_some() || pa.payload.len() != 1 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_PROTO_NUM".to_owned(),
                    ));
                }
                l4_proto = Some(pa.payload[0]);
            }
            CTA_PROTO_SRC_PORT => {
                if src_port.is_some() || pa.payload.len() != 2 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_PROTO_SRC_PORT".to_owned(),
                    ));
                }
                src_port = Some(u16::from_be_bytes([pa.payload[0], pa.payload[1]]));
            }
            CTA_PROTO_DST_PORT => {
                if dst_port.is_some() || pa.payload.len() != 2 {
                    return Err(NetlinkError::CompileError(
                        "некорректный или дублирующийся CTA_PROTO_DST_PORT".to_owned(),
                    ));
                }
                dst_port = Some(u16::from_be_bytes([pa.payload[0], pa.payload[1]]));
            }
            other => {
                return Err(NetlinkError::CompileError(format!(
                    "запрещённый NLA-атрибут ({other}) внутри CTA_TUPLE_PROTO"
                )));
            }
        }
    }

    let src_ip = src_ip.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует src_ip в CTA_TUPLE_IP".to_owned())
    })?;
    let dst_ip = dst_ip.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует dst_ip в CTA_TUPLE_IP".to_owned())
    })?;
    let l4_proto = l4_proto.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует CTA_PROTO_NUM в CTA_TUPLE_PROTO".to_owned())
    })?;
    let src_port = src_port.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует CTA_PROTO_SRC_PORT в CTA_TUPLE_PROTO".to_owned())
    })?;
    let dst_port = dst_port.ok_or_else(|| {
        NetlinkError::CompileError("отсутствует CTA_PROTO_DST_PORT в CTA_TUPLE_PROTO".to_owned())
    })?;

    Ok(ValidatedCtTuple {
        src_ip,
        dst_ip,
        l4_proto,
        src_port,
        dst_port,
    })
}

/// Канонически кодирует провалидированный 5-кортеж в байты вложенного NLA `CTA_TUPLE_ORIG` / `CTA_TUPLE_REPLY`.
#[must_use]
pub fn encode_canonical_ct_tuple(t: &ValidatedCtTuple) -> Vec<u8> {
    let mut buf = NlBuf::new();
    buf.nested(CTA_TUPLE_IP, |ip| match (t.src_ip, t.dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            ip.attr(CTA_IP_V4_SRC, &s.octets());
            ip.attr(CTA_IP_V4_DST, &d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            ip.attr(CTA_IP_V6_SRC, &s.octets());
            ip.attr(CTA_IP_V6_DST, &d.octets());
        }
        _ => {}
    });
    buf.nested(CTA_TUPLE_PROTO, |pr| {
        pr.attr_u8(CTA_PROTO_NUM, t.l4_proto);
        pr.attr_be16(CTA_PROTO_SRC_PORT, t.src_port);
        pr.attr_be16(CTA_PROTO_DST_PORT, t.dst_port);
    });
    buf.into_vec()
}

/// Собирает бинарное сообщение `IPCTNL_MSG_CT_NEW` для HA promote (используется и в живом ядре, и в unit-тестах).
/// Строго парсит оба кортежа и пересобирает `CTA_TUPLE_ORIG`/`CTA_TUPLE_REPLY` заново из `ValidatedCtTuple`
/// (полностью исключает NLA-smuggling в обход санитарного фильтра HA).
pub fn build_ha_promote_ct_new_msg(
    entry: &ConntrackEntrySummary,
    sanitized_mark: u32,
    set_tcp_be_liberal: bool,
    seq: u32,
) -> Result<Vec<u8>, NetlinkError> {
    let mut buf = NlBuf::new();
    append_ha_promote_ct_new_msg(
        &mut buf,
        entry,
        sanitized_mark,
        set_tcp_be_liberal,
        seq,
        true,
    )?;
    Ok(buf.into_vec())
}

fn append_ha_promote_ct_new_msg(
    buf: &mut NlBuf,
    entry: &ConntrackEntrySummary,
    sanitized_mark: u32,
    set_tcp_be_liberal: bool,
    seq: u32,
    with_ack: bool,
) -> Result<usize, NetlinkError> {
    let orig = parse_tuple_strict(entry.family, &entry.tuple_orig_raw)?;
    let reply = parse_tuple_strict(entry.family, &entry.tuple_reply_raw)?;
    if orig.l4_proto != reply.l4_proto {
        return Err(NetlinkError::CompileError(
            "несовпадение l4_proto между orig и reply кортежами HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.src_ip
        && decl != orig.src_ip
    {
        return Err(NetlinkError::CompileError(
            "несовпадение src_ip и CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.dst_ip
        && decl != orig.dst_ip
    {
        return Err(NetlinkError::CompileError(
            "несовпадение dst_ip и CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.reply_src_ip
        && decl != reply.src_ip
    {
        return Err(NetlinkError::CompileError(
            "несовпадение reply_src_ip и CTA_TUPLE_REPLY при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.reply_dst_ip
        && decl != reply.dst_ip
    {
        return Err(NetlinkError::CompileError(
            "несовпадение reply_dst_ip и CTA_TUPLE_REPLY при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.l4_proto
        && decl != orig.l4_proto
    {
        return Err(NetlinkError::CompileError(
            "несовпадение l4_proto и CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.src_port
        && decl != orig.src_port
    {
        return Err(NetlinkError::CompileError(
            "несовпадение src_port и CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    if let Some(decl) = entry.dst_port
        && decl != orig.dst_port
    {
        return Err(NetlinkError::CompileError(
            "несовпадение dst_port и CTA_TUPLE_ORIG при HA promote".to_owned(),
        ));
    }
    let validated_zone: Option<u16> = match &entry.zone_raw {
        None => None,
        Some(z) if z.len() == 2 => Some(u16::from_be_bytes([z[0], z[1]])),
        Some(_) => {
            return Err(NetlinkError::CompileError(
                "некорректный размер CTA_ZONE в HA promote (ожидалось 2 байта)".to_owned(),
            ));
        }
    };

    let canonical_orig = encode_canonical_ct_tuple(&orig);
    let canonical_reply = encode_canonical_ct_tuple(&reply);

    let flags = if with_ack {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_ACK_TLVS | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
    };
    let m = buf.begin_nlmsg(
        nfnl_msg_type(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW),
        flags,
        seq,
    );
    buf.push_nfgenmsg(entry.family, NFNETLINK_V0, 0);
    buf.attr(CTA_TUPLE_ORIG | NLA_F_NESTED, &canonical_orig);
    buf.attr(CTA_TUPLE_REPLY | NLA_F_NESTED, &canonical_reply);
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
    if let Some(zone_id) = validated_zone {
        buf.attr_be16(CTA_ZONE, zone_id);
    }
    if orig.l4_proto == 6 {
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
    Ok(m)
}

/// Zero-alloc парсер атрибута `NFQA_CT` для горячего пути `NFQUEUE`: извлекает только поля
/// `ct_id`, `mark`, `status` и `CTA_TUPLE_ORIG` без копирования сырых `tuple_*_raw` и `zone_raw`.
#[must_use]
pub(crate) fn parse_nfq_ct_summary(family: u8, nlas_raw: &[u8]) -> Option<ConntrackEntrySummary> {
    let nlas = iter_nlas_lazy(nlas_raw).ok()?;
    let mut ct_id = None;
    let mut mark = None;
    let mut status = None;
    let mut l4_proto = None;
    let mut src_ip = None;
    let mut dst_ip = None;
    let mut src_port = None;
    let mut dst_port = None;

    for attr in nlas {
        match attr.attr_type {
            CTA_TUPLE_ORIG => {
                parse_tuple_fields(
                    attr.payload,
                    &mut src_ip,
                    &mut dst_ip,
                    &mut l4_proto,
                    &mut src_port,
                    &mut dst_port,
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
            _ => {}
        }
    }

    Some(ConntrackEntrySummary {
        family,
        ct_id,
        labels: None,
        mark,
        status,
        timeout_secs: None,
        l4_proto,
        src_ip,
        dst_ip,
        reply_src_ip: None,
        reply_dst_ip: None,
        src_port,
        dst_port,
        tcp_state: None,
        orig_packets: 0,
        orig_bytes: 0,
        reply_packets: 0,
        reply_bytes: 0,
        tuple_orig_raw: Vec::new(),
        tuple_reply_raw: Vec::new(),
        zone_raw: None,
    })
}

fn parse_ct_counters(payload: &[u8]) -> (u64, u64) {
    let mut packets = 0u64;
    let mut bytes = 0u64;
    if let Ok(nlas) = iter_nlas_lazy(payload) {
        for a in nlas {
            match a.attr_type {
                CTA_COUNTERS_PACKETS if a.payload.len() == 8 => {
                    packets = u64::from_be_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                        a.payload[4],
                        a.payload[5],
                        a.payload[6],
                        a.payload[7],
                    ]);
                }
                CTA_COUNTERS_BYTES if a.payload.len() == 8 => {
                    bytes = u64::from_be_bytes([
                        a.payload[0],
                        a.payload[1],
                        a.payload[2],
                        a.payload[3],
                        a.payload[4],
                        a.payload[5],
                        a.payload[6],
                        a.payload[7],
                    ]);
                }
                _ => {}
            }
        }
    }
    (packets, bytes)
}

#[must_use]
pub fn parse_conntrack_entry(payload_with_nfgenmsg: &[u8]) -> Option<ConntrackEntrySummary> {
    if payload_with_nfgenmsg.len() < 4 {
        return None;
    }
    let family = payload_with_nfgenmsg[0];
    let nlas = iter_nlas_lazy(&payload_with_nfgenmsg[4..]).ok()?;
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
    let mut orig_packets = 0u64;
    let mut orig_bytes = 0u64;
    let mut reply_packets = 0u64;
    let mut reply_bytes = 0u64;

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
                if let Ok(pi_nlas) = iter_nlas_lazy(attr.payload) {
                    for pa in pi_nlas {
                        if pa.attr_type == CTA_PROTOINFO_TCP
                            && let Ok(tcp_nlas) = iter_nlas_lazy(pa.payload)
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
            CTA_COUNTERS_ORIG => {
                let (p, b) = parse_ct_counters(attr.payload);
                orig_packets = p;
                orig_bytes = b;
            }
            CTA_COUNTERS_REPLY => {
                let (p, b) = parse_ct_counters(attr.payload);
                reply_packets = p;
                reply_bytes = b;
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
        orig_packets,
        orig_bytes,
        reply_packets,
        reply_bytes,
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
    let Ok(nlas) = iter_nlas_lazy(tuple_raw) else {
        return;
    };
    for a in nlas {
        match a.attr_type {
            CTA_TUPLE_IP => {
                if let Ok(ip_nlas) = iter_nlas_lazy(a.payload) {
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
                if let Ok(pr_nlas) = iter_nlas_lazy(a.payload) {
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
