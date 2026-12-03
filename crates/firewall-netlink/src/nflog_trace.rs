//! Подписчики `NFNL_SUBSYS_ULOG` (`nflog`) и `NFT_MSG_TRACE` (`nftrace`) с обязательным усечением заголовка на границе L4.

use packet_core::{HEADERS_ONLY_MAX_CAP, compute_l2_l3_l4_slice, parse_ipv4, parse_ipv6};
use serde::{Deserialize, Serialize};

use crate::nl_wire::iter_nlas;
use crate::uapi::{
    NFTA_TRACE_CHAIN, NFTA_TRACE_ID, NFTA_TRACE_IIF, NFTA_TRACE_NETWORK_HEADER, NFTA_TRACE_NFPROTO,
    NFTA_TRACE_OIF, NFTA_TRACE_RULE_HANDLE, NFTA_TRACE_TABLE, NFTA_TRACE_TRANSPORT_HEADER,
    NFTA_TRACE_TYPE, NFULA_PAYLOAD, NFULA_PREFIX,
};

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
                trace_id = u32::from_be_bytes([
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

    let mut combined = Vec::with_capacity(net_hdr.len() + tr_hdr.len());
    combined.extend_from_slice(net_hdr);
    combined.extend_from_slice(tr_hdr);
    let hdr_only = truncate_ip_l3_l4(&combined);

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

fn truncate_ip_l3_l4(raw_ip_pkt: &[u8]) -> Vec<u8> {
    if raw_ip_pkt.is_empty() {
        return Vec::new();
    }
    let ver = raw_ip_pkt[0] >> 4;
    // Если пакет уже без Ethernet-заголовка, собираем минимальный 14-байтный L2 префикс для slice_up_to_l4_header.
    let ethertype = match ver {
        4 if parse_ipv4(raw_ip_pkt).is_ok() => 0x0800u16,
        6 if parse_ipv6(raw_ip_pkt).is_ok() => 0x86DDu16,
        _ => return raw_ip_pkt[..raw_ip_pkt.len().min(60)].to_vec(),
    };
    let mut eth = Vec::with_capacity(14 + raw_ip_pkt.len());
    eth.extend_from_slice(&[0u8; 12]);
    eth.extend_from_slice(&ethertype.to_be_bytes());
    eth.extend_from_slice(raw_ip_pkt);
    match compute_l2_l3_l4_slice(&eth, HEADERS_ONLY_MAX_CAP) {
        Ok(sl) if sl.clamped_len >= 14 => eth[14..sl.clamped_len].to_vec(),
        _ => raw_ip_pkt[..raw_ip_pkt.len().min(60)].to_vec(),
    }
}
