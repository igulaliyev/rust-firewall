//! Клиент `NFNL_SUBSYS_CTNETLINK` (`ctnetlink`) для хирургического обрыва активных сессий по 128-бит `CtRuleLabel`.

use policy_ir::CtRuleLabel;

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas};
use crate::uapi::{
    AF_INET, AF_INET6, CTA_ID, CTA_LABELS, CTA_TUPLE_ORIG, CTA_ZONE, IPCTNL_MSG_CT_DELETE,
    IPCTNL_MSG_CT_GET, NFNETLINK_V0, NFNL_SUBSYS_CTNETLINK, NLM_F_ACK, NLM_F_ACK_TLVS, NLM_F_DUMP,
    NLM_F_REQUEST, nfnl_msg_type,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConntrackEntrySummary {
    pub family: u8,
    pub ct_id: Option<u32>,
    pub labels: Option<[u8; 16]>,
    pub tuple_orig_raw: Vec<u8>,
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
    /// Возвращает количество удалённых записей.
    pub fn delete_by_ct_labels(&mut self, labels: &[CtRuleLabel]) -> Result<usize, NetlinkError> {
        if labels.is_empty() {
            return Ok(0);
        }
        let targets: Vec<[u8; 16]> = labels
            .iter()
            .copied()
            .map(CtRuleLabel::to_be_bytes)
            .collect();
        let mut deleted = 0usize;

        for family in [AF_INET, AF_INET6] {
            let entries = self.dump_entries(family)?;
            for entry in entries {
                let Some(entry_lbl) = entry.labels else {
                    continue;
                };
                if !targets.contains(&entry_lbl) {
                    continue;
                }
                if entry.tuple_orig_raw.is_empty() {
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
                // Передаём точный CTA_TUPLE_ORIG (nested) и опционально CTA_ID / CTA_ZONE из дампа
                buf.attr(
                    CTA_TUPLE_ORIG | crate::uapi::NLA_F_NESTED,
                    &entry.tuple_orig_raw,
                );
                if let Some(id) = entry.ct_id {
                    buf.attr_be32(CTA_ID, id);
                }
                if let Some(z) = &entry.zone_raw {
                    buf.attr(CTA_ZONE, z);
                }
                buf.end_nlmsg(m);

                match self.sock.transact_ack(buf.as_slice(), &[seq]) {
                    Ok(()) => deleted += 1,
                    // Если запись уже успела исчезнуть по таймауту (ENOENT = -2) — не считаем ошибкой.
                    Err(NetlinkError::KernelAck { code: -2, .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }

        Ok(deleted)
    }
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
    let mut tuple_orig_raw = Vec::new();
    let mut zone_raw = None;

    for attr in nlas {
        match attr.attr_type {
            CTA_TUPLE_ORIG => {
                tuple_orig_raw = attr.payload.to_vec();
            }
            CTA_ID if attr.payload.len() == 4 => {
                ct_id = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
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
        tuple_orig_raw,
        zone_raw,
    })
}
