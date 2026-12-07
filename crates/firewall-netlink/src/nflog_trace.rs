//! Подписчики `NFNL_SUBSYS_ULOG` (`nflog`) и `NFT_MSG_TRACE` (`nftrace`) с обязательным усечением
//! строго по границе заголовка L4 (`0` байт L7-полезной нагрузки даже на усечённых буферах ядра).

use std::time::Duration;

use packet_core::{HEADERS_ONLY_MAX_CAP, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas, iter_nlmsgs_lazy};
use crate::uapi::{
    NFNETLINK_V0, NFNL_SUBSYS_ULOG, NFPROTO_UNSPEC, NFTA_TRACE_CHAIN, NFTA_TRACE_ID,
    NFTA_TRACE_IIF, NFTA_TRACE_NETWORK_HEADER, NFTA_TRACE_NFPROTO, NFTA_TRACE_OIF,
    NFTA_TRACE_RULE_HANDLE, NFTA_TRACE_TABLE, NFTA_TRACE_TRANSPORT_HEADER, NFTA_TRACE_TYPE,
    NFULA_CFG_CMD, NFULA_CFG_MODE, NFULA_HWHEADER, NFULA_IFINDEX_INDEV, NFULA_IFINDEX_PHYSINDEV,
    NFULA_PAYLOAD, NFULA_PREFIX, NFULNL_COPY_PACKET, NFULNL_MSG_CONFIG, NFULNL_MSG_PACKET,
    NLM_F_ACK, NLM_F_REQUEST, nfnl_msg_type,
};

const NFULNL_CFG_CMD_BIND: u8 = 1;

/// Pure-Rust подписка на группу `NFNL_SUBSYS_ULOG` (`NFLOG`) для чтения L3/L4-заголовков в `pcap_ring`.
pub struct NflogSocket {
    sock: NetlinkSocket,
}

impl NflogSocket {
    pub fn open_and_bind(group: u16, copy_range: u32) -> Result<Self, NetlinkError> {
        Self::open_and_bind_with_cap(group, copy_range.min(256), Duration::from_millis(250))
    }

    /// Расширенная подписка `NFLOG` с потолком `copy_range <= 65_535` (используется для `FullPayload` PCAP `DIAG-04`
    /// и пассивного DHCP snooping группы `21`).
    pub fn open_and_bind_ext(
        group: u16,
        copy_range: u32,
        read_timeout: Duration,
    ) -> Result<Self, NetlinkError> {
        Self::open_and_bind_with_cap(group, copy_range.min(65_535), read_timeout)
    }

    fn open_and_bind_with_cap(
        group: u16,
        clamped_copy_range: u32,
        read_timeout: Duration,
    ) -> Result<Self, NetlinkError> {
        let mut sock = NetlinkSocket::open(NetlinkProto::Netfilter, 0)?;
        let mut buf = NlBuf::new();
        let seq = sock.next_seq();
        let m = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_ULOG, NFULNL_MSG_CONFIG),
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
        );
        buf.push_nfgenmsg(NFPROTO_UNSPEC, NFNETLINK_V0, group);
        buf.attr(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]);
        let mut mode = [0u8; 6];
        mode[0..4].copy_from_slice(&clamped_copy_range.to_be_bytes());
        mode[4] = NFULNL_COPY_PACKET;
        mode[5] = 0;
        buf.attr(NFULA_CFG_MODE, &mode);
        buf.end_nlmsg(m);
        sock.transact_ack(buf.as_slice(), &[seq])?;
        sock.set_recv_timeout(Some(read_timeout))?;
        Ok(Self { sock })
    }

    /// Динамически изменяет длину копирования `NFULA_CFG_MODE` на уже привязанном `NFLOG`-сокете
    /// (переключение `HeadersOnly` 128B <-> `FullPayload` 16 KiB без потери привязки).
    pub fn reconfigure_copy_range(
        &mut self,
        group: u16,
        copy_range: u32,
    ) -> Result<(), NetlinkError> {
        let mut buf = NlBuf::new();
        let seq = self.sock.next_seq();
        let m = buf.begin_nlmsg(
            nfnl_msg_type(NFNL_SUBSYS_ULOG, NFULNL_MSG_CONFIG),
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
        );
        buf.push_nfgenmsg(NFPROTO_UNSPEC, NFNETLINK_V0, group);
        let mut mode = [0u8; 6];
        mode[0..4].copy_from_slice(&copy_range.min(65_535).to_be_bytes());
        mode[4] = NFULNL_COPY_PACKET;
        mode[5] = 0;
        buf.attr(NFULA_CFG_MODE, &mode);
        buf.end_nlmsg(m);
        self.sock.transact_ack(buf.as_slice(), &[seq])
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), NetlinkError> {
        self.sock.set_recv_timeout(timeout)
    }

    pub fn recv_events(&self, buf: &mut [u8]) -> Result<Vec<NflogEvent>, NetlinkError> {
        let n = self.sock.recv_raw(buf)?;
        let mut out = Vec::new();
        let pkt_type = nfnl_msg_type(NFNL_SUBSYS_ULOG, NFULNL_MSG_PACKET);
        for msg in iter_nlmsgs_lazy(&buf[..n])? {
            if msg.nlmsg_type == pkt_type
                && msg.payload.len() >= 4
                && let Some(ev) = decode_nflog_packet(&msg.payload[4..])
            {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// Читает сырые события `NFLOG` (с `NFULA_PREFIX`, `NFULA_IFINDEX_*`, `NFULA_HWHEADER` и до `max_payload_bytes` L3+ payload).
    pub fn recv_raw_events(
        &self,
        buf: &mut [u8],
        max_payload_bytes: usize,
    ) -> Result<Vec<NflogRawEvent>, NetlinkError> {
        let n = self.sock.recv_raw(buf)?;
        let mut out = Vec::new();
        let pkt_type = nfnl_msg_type(NFNL_SUBSYS_ULOG, NFULNL_MSG_PACKET);
        for msg in iter_nlmsgs_lazy(&buf[..n])? {
            if msg.nlmsg_type == pkt_type
                && msg.payload.len() >= 4
                && let Some(ev) = decode_nflog_raw_packet(&msg.payload[4..], max_payload_bytes)
            {
                out.push(ev);
            }
        }
        Ok(out)
    }
}

/// Сырое декодированное событие `NFULNL_MSG_PACKET` (для `FullPayload` PCAP и пассивного DHCP snooping).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NflogRawEvent {
    pub prefix: String,
    pub indev_ifindex: u32,
    pub physindev_ifindex: u32,
    pub hw_header: Vec<u8>,
    pub raw_l3_packet: Vec<u8>,
}

/// Разбирает сырой payload `NFULNL_MSG_PACKET` с извлечением `prefix`, `indev`/`physindev`, `hw_header` и пакета (<= `max_payload_bytes`).
pub fn decode_nflog_raw_packet(
    payload_after_nfgenmsg: &[u8],
    max_payload_bytes: usize,
) -> Option<NflogRawEvent> {
    let nlas = iter_nlas(payload_after_nfgenmsg).ok()?;
    let mut prefix = String::new();
    let mut indev_ifindex = 0u32;
    let mut physindev_ifindex = 0u32;
    let mut hw_header = Vec::new();
    let mut raw_l3_packet = Vec::new();
    let cap = max_payload_bytes.min(65_535);
    for attr in nlas {
        match attr.attr_type {
            NFULA_PREFIX => {
                prefix = String::from_utf8_lossy(attr.payload)
                    .trim_end_matches('\0')
                    .to_owned();
            }
            NFULA_IFINDEX_INDEV if attr.payload.len() == 4 => {
                indev_ifindex = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFULA_IFINDEX_PHYSINDEV if attr.payload.len() == 4 => {
                physindev_ifindex = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFULA_HWHEADER => {
                let take = attr.payload.len().min(32);
                hw_header = attr.payload[..take].to_vec();
            }
            NFULA_PAYLOAD => {
                let take = attr.payload.len().min(cap);
                raw_l3_packet = attr.payload[..take].to_vec();
            }
            _ => {}
        }
    }
    Some(NflogRawEvent {
        prefix,
        indev_ifindex,
        physindev_ifindex,
        hw_header,
        raw_l3_packet,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NflogEvent {
    pub prefix: String,
    pub l3_l4_header_only: Vec<u8>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftraceEvent {
    pub trace_id: u32,
    pub table: String,
    pub chain: String,
    pub rule_handle: Option<u64>,
    pub trace_type: u32,
    pub iif_index: Option<u32>,
    pub oif_index: Option<u32>,
    pub l3_l4_header_only: Vec<u8>,
}

/// Разбирает payload `NFULNL_MSG_PACKET` и гарантированно отрезает L7-полезную нагрузку (Privacy/Zero-L7).
pub fn decode_nflog_packet(payload_after_nfgenmsg: &[u8]) -> Option<NflogEvent> {
    let nlas = iter_nlas(payload_after_nfgenmsg).ok()?;
    let mut prefix = String::new();
    let mut raw_pkt: &[u8] = &[];
    for attr in nlas {
        match attr.attr_type {
            NFULA_PREFIX => {
                prefix = String::from_utf8_lossy(attr.payload)
                    .trim_end_matches('\0')
                    .to_owned();
            }
            NFULA_PAYLOAD => {
                raw_pkt = attr.payload;
            }
            _ => {}
        }
    }
    let slice = truncate_ip_l3_l4(raw_pkt);
    Some(NflogEvent {
        prefix,
        truncated: slice.len() < raw_pkt.len(),
        l3_l4_header_only: slice,
    })
}

/// Разбирает payload `NFT_MSG_TRACE` без L7-полезной нагрузки.
///
/// Примечание по Linux ABI: `NFTA_TRACE_ID` кодируется ядром в host byte order (`u32::from_ne_bytes`).
pub fn decode_nftrace_event(payload_after_nfgenmsg: &[u8]) -> Option<NftraceEvent> {
    let nlas = iter_nlas(payload_after_nfgenmsg).ok()?;
    let mut trace_id = 0u32;
    let mut table = String::new();
    let mut chain = String::new();
    let mut rule_handle = None;
    let mut trace_type = 0u32;
    let mut iif_index = None;
    let mut oif_index = None;
    let mut net_hdr: &[u8] = &[];
    let mut tr_hdr: &[u8] = &[];
    let mut _nfproto = 0u32;

    for attr in nlas {
        match attr.attr_type {
            NFTA_TRACE_ID if attr.payload.len() == 4 => {
                trace_id = u32::from_ne_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFTA_TRACE_TABLE => {
                table = String::from_utf8_lossy(attr.payload)
                    .trim_end_matches('\0')
                    .to_owned();
            }
            NFTA_TRACE_CHAIN => {
                chain = String::from_utf8_lossy(attr.payload)
                    .trim_end_matches('\0')
                    .to_owned();
            }
            NFTA_TRACE_RULE_HANDLE if attr.payload.len() == 8 => {
                rule_handle = Some(u64::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                    attr.payload[4],
                    attr.payload[5],
                    attr.payload[6],
                    attr.payload[7],
                ]));
            }
            NFTA_TRACE_TYPE if attr.payload.len() == 4 => {
                trace_type = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFTA_TRACE_IIF if attr.payload.len() == 4 => {
                iif_index = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            NFTA_TRACE_OIF if attr.payload.len() == 4 => {
                oif_index = Some(u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            NFTA_TRACE_NFPROTO if attr.payload.len() == 4 => {
                _nfproto = u32::from_be_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            NFTA_TRACE_NETWORK_HEADER => net_hdr = attr.payload,
            NFTA_TRACE_TRANSPORT_HEADER => tr_hdr = attr.payload,
            _ => {}
        }
    }

    // Разбираем NFTA_TRACE_NETWORK_HEADER и NFTA_TRACE_TRANSPORT_HEADER независимо!
    // Ядро Linux ограничивает их раздельно (40 Б и 20 Б), поэтому их склейка при IPv6 Extension Headers
    // или IPv4 options привела бы к ложному разбору L4-заголовка как продолжения L3 и утечке L7!
    let hdr_only = truncate_nftrace_headers(net_hdr, tr_hdr);

    Some(NftraceEvent {
        trace_id,
        table,
        chain,
        rule_handle,
        trace_type,
        iif_index,
        oif_index,
        l3_l4_header_only: hdr_only,
    })
}

/// Независимо усекает отдельные буферы `NFTA_TRACE_NETWORK_HEADER` и `NFTA_TRACE_TRANSPORT_HEADER`
/// (fail-closed: если ядро усекло L3 до достижения протокола L4, `tr_hdr` отбрасывается целиком).
pub fn truncate_nftrace_headers(net_hdr: &[u8], tr_hdr: &[u8]) -> Vec<u8> {
    if net_hdr.is_empty() {
        return Vec::new();
    }
    match net_hdr[0] >> 4 {
        4 => {
            if net_hdr.len() < 20 {
                return Vec::new();
            }
            let ihl = usize::from(net_hdr[0] & 0x0F) * 4;
            if ihl < 20 {
                return Vec::new();
            }
            let clean_net_len = ihl.min(net_hdr.len()).min(HEADERS_ONLY_MAX_CAP);
            let frag_off = (u16::from_be_bytes([net_hdr[6], net_hdr[7]]) & 0x1FFF) * 8;
            // Если IPv4 options были усечены ядром (ihl > net_hdr.len()) или это не первый фрагмент -> 0 байт L4!
            if ihl > net_hdr.len() || frag_off > 0 {
                return net_hdr[..clean_net_len].to_vec();
            }
            let proto = net_hdr[9];
            let clean_tr_len = compute_l4_header_len(proto, tr_hdr);
            let total_cap = (clean_net_len + clean_tr_len).min(HEADERS_ONLY_MAX_CAP);
            let tr_take = total_cap.saturating_sub(clean_net_len);
            let mut out = Vec::with_capacity(clean_net_len + tr_take);
            out.extend_from_slice(&net_hdr[..clean_net_len]);
            out.extend_from_slice(&tr_hdr[..tr_take]);
            out
        }
        6 => {
            if net_hdr.len() < 40 {
                return Vec::new();
            }
            let mut next_hdr = net_hdr[6];
            let mut offset = 40usize;
            let mut reached_l4 = true;
            let mut is_non_first_frag = false;

            for _ in 0..8 {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Dest Opts (60), Mobility (135), Shim6 (140)
                    0 | 43 | 60 | 135 | 140 => {
                        if offset + 2 > net_hdr.len() {
                            reached_l4 = false;
                            break;
                        }
                        let ext_len = (usize::from(net_hdr[offset + 1]) + 1) * 8;
                        if offset + ext_len > net_hdr.len() {
                            reached_l4 = false;
                            break;
                        }
                        next_hdr = net_hdr[offset];
                        offset += ext_len;
                    }
                    // Authentication Header (51): длина в 4-байтных словах минус 2
                    51 => {
                        if offset + 2 > net_hdr.len() {
                            reached_l4 = false;
                            break;
                        }
                        let ext_len = (usize::from(net_hdr[offset + 1]) + 2) * 4;
                        if offset + ext_len > net_hdr.len() {
                            reached_l4 = false;
                            break;
                        }
                        next_hdr = net_hdr[offset];
                        offset += ext_len;
                    }
                    // Fragment Header (44)
                    44 => {
                        if offset + 8 > net_hdr.len() {
                            reached_l4 = false;
                            break;
                        }
                        let frag_field =
                            u16::from_be_bytes([net_hdr[offset + 2], net_hdr[offset + 3]]);
                        let frag_off = (frag_field >> 3) * 8;
                        next_hdr = net_hdr[offset];
                        offset += 8;
                        if frag_off > 0 {
                            is_non_first_frag = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if matches!(next_hdr, 0 | 43 | 44 | 51 | 60 | 135 | 140) {
                reached_l4 = false;
            }
            let clean_net_len = offset.min(HEADERS_ONLY_MAX_CAP);
            if !reached_l4 || is_non_first_frag {
                return net_hdr[..clean_net_len].to_vec();
            }
            let clean_tr_len = compute_l4_header_len(next_hdr, tr_hdr);
            let total_cap = (clean_net_len + clean_tr_len).min(HEADERS_ONLY_MAX_CAP);
            let tr_take = total_cap.saturating_sub(clean_net_len);
            let mut out = Vec::with_capacity(clean_net_len + tr_take);
            out.extend_from_slice(&net_hdr[..clean_net_len]);
            out.extend_from_slice(&tr_hdr[..tr_take]);
            out
        }
        _ => Vec::new(),
    }
}

/// Безопасно усекает сырой IPv4/IPv6 пакет (включая уже усечённые ядром буферы `NFT_MSG_TRACE`,
/// где `raw.len() < ip.total_len`) строго на границе `L3 + L4`, гарантируя `0` байт L7-payload.
///
/// При повреждённом/нераспознанном заголовке возвращает пустой вектор (fail-closed, без утечки L7).
pub fn truncate_ip_l3_l4(raw_ip_pkt: &[u8]) -> Vec<u8> {
    if raw_ip_pkt.is_empty() {
        return Vec::new();
    }
    let ver = raw_ip_pkt[0] >> 4;
    match ver {
        4 => truncate_ipv4_l3_l4(raw_ip_pkt),
        6 => truncate_ipv6_l3_l4(raw_ip_pkt),
        _ => Vec::new(),
    }
}

fn truncate_ipv4_l3_l4(buf: &[u8]) -> Vec<u8> {
    if buf.len() < 20 {
        return Vec::new();
    }
    let ihl = usize::from(buf[0] & 0x0F) * 4;
    if ihl < 20 || ihl > buf.len() {
        return Vec::new();
    }
    let total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let effective_end = if total_len >= ihl {
        total_len.min(buf.len())
    } else {
        buf.len()
    };
    let frag_off = (u16::from_be_bytes([buf[6], buf[7]]) & 0x1FFF) * 8;
    if frag_off > 0 || ihl >= effective_end {
        return buf[..ihl.min(HEADERS_ONLY_MAX_CAP)].to_vec();
    }

    let proto = buf[9];
    let l4_len = compute_l4_header_len(proto, &buf[ihl..effective_end]);
    let cut = (ihl + l4_len).min(effective_end).min(HEADERS_ONLY_MAX_CAP);
    buf[..cut].to_vec()
}

fn truncate_ipv6_l3_l4(buf: &[u8]) -> Vec<u8> {
    if buf.len() < 40 {
        return Vec::new();
    }
    let payload_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let effective_end = (40usize.saturating_add(payload_len)).min(buf.len());

    let mut next_hdr = buf[6];
    let mut offset = 40usize;
    let mut is_non_first_frag = false;

    for _ in 0..8 {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60), Mobility (135), Shim6 (140)
            0 | 43 | 60 | 135 | 140 => {
                if offset + 2 > effective_end {
                    return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
                }
                let ext_len = (usize::from(buf[offset + 1]) + 1) * 8;
                if offset + ext_len > effective_end {
                    return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
                }
                next_hdr = buf[offset];
                offset += ext_len;
            }
            // Authentication Header (51)
            51 => {
                if offset + 2 > effective_end {
                    return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
                }
                let ext_len = (usize::from(buf[offset + 1]) + 2) * 4;
                if offset + ext_len > effective_end {
                    return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
                }
                next_hdr = buf[offset];
                offset += ext_len;
            }
            // Fragment Header (44)
            44 => {
                if offset + 8 > effective_end {
                    return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
                }
                let frag_field = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
                let frag_off = (frag_field >> 3) * 8;
                next_hdr = buf[offset];
                offset += 8;
                if frag_off > 0 {
                    is_non_first_frag = true;
                    break;
                }
            }
            _ => break,
        }
    }

    if is_non_first_frag
        || offset >= effective_end
        || matches!(next_hdr, 0 | 43 | 44 | 51 | 60 | 135 | 140)
    {
        return buf[..offset.min(HEADERS_ONLY_MAX_CAP)].to_vec();
    }

    let l4_len = compute_l4_header_len(next_hdr, &buf[offset..effective_end]);
    let cut = (offset + l4_len)
        .min(effective_end)
        .min(HEADERS_ONLY_MAX_CAP);
    buf[..cut].to_vec()
}

fn compute_l4_header_len(proto: u8, l4: &[u8]) -> usize {
    match proto {
        PROTO_TCP => {
            if l4.len() < 20 {
                return 0;
            }
            let doff = usize::from(l4[12] >> 4) * 4;
            if !(20..=60).contains(&doff) {
                // Повреждённый/поддельный data offset (< 20 или > 60) -> fail-closed 0 байт!
                return 0;
            }
            if doff <= l4.len() { doff } else { 20 }
        }
        PROTO_UDP => {
            if l4.len() >= 8 {
                8
            } else {
                0
            }
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            if l4.len() >= 8 {
                8
            } else if l4.len() >= 4 {
                4
            } else {
                0
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_kernel_nftrace_udp_without_leaking_l7() {
        // Имитация пакета, где ip.total_len = 200, но ядро прислало в буфере 20 (IPv4) + 8 (UDP) + 12 (L7) = 40 байт!
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0xC8, // total_len = 200 (> buf.len())
            0, 1, 0, 0, 64, PROTO_UDP, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        pkt.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35, 0x00, 0xB4, 0, 0]);
        pkt.extend_from_slice(b"SECRET_L7!!!");

        let cut = truncate_ip_l3_l4(&pkt);
        assert_eq!(cut.len(), 28); // строго 20 + 8, 0 байт L7!
        assert!(!cut.windows(6).any(|w| w == b"SECRET"));

        // Мусорные байты не утекают
        assert!(truncate_ip_l3_l4(b"NOT_AN_IP_PACKET_WITH_SECRETS").is_empty());

        // Критический тест: ядро Linux обрезало NFTA_TRACE_NETWORK_HEADER до 40 Б при IPv6 next_hdr=60 (Dest Opts),
        // а в NFTA_TRACE_TRANSPORT_HEADER попали байты UDP+TOPSECRET_L7. Нельзя склеивать их и утекать L7!
        let mut net_v6 = vec![0u8; 40];
        net_v6[0] = 0x60;
        net_v6[4..6].copy_from_slice(&64u16.to_be_bytes());
        net_v6[6] = 60; // Destination Options extension header (отсутствует в 40-байтном net_hdr!)
        net_v6[7] = 64;
        let mut tr_udp_l7 = vec![0x00, 0x35, 0x00, 0x35, 0x00, 0x14, 0x00, 0x00];
        tr_udp_l7.extend_from_slice(b"TOPSECRET_L7");
        let safe_nftrace = truncate_nftrace_headers(&net_v6, &tr_udp_l7);
        assert_eq!(safe_nftrace.len(), 40);
        assert!(!safe_nftrace.windows(9).any(|w| w == b"TOPSECRET"));

        // Повреждённый TCP doff < 20 обязан возвращать 0 байт L4 (fail-closed)
        let mut bad_tcp_pkt = vec![
            0x45, 0x00, 0x00, 0x30, 0, 1, 0, 0, 64, PROTO_TCP, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        let mut bad_tcp = vec![0u8; 20];
        bad_tcp[12] = 0x20; // doff = 2 * 4 = 8 (< 20!)
        bad_tcp[8..20].copy_from_slice(b"LEAKED_SECRT");
        bad_tcp_pkt.extend_from_slice(&bad_tcp);
        let cut_bad_tcp = truncate_ip_l3_l4(&bad_tcp_pkt);
        assert_eq!(cut_bad_tcp.len(), 20);
        assert!(!cut_bad_tcp.windows(6).any(|w| w == b"LEAKED"));
    }
}
