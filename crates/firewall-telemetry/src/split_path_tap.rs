//! Коррелятор `Split-Path` телеметрии (`OBS-02`):
//! - собирает до `12` ранних пакетов / `<= 12288 Б` (вектор `SPLT` длин/направлений/IAT);
//! - склеивает их по `Community ID v1` с метаданными `firewall-l7-guard` / `Suricata EVE` (`unix_stream`)
//!   и счётчиками байт/пакетов `ctnetlink` (`Zero-Disk-Write`).

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use packet_core::{DEFAULT_COMMUNITY_ID_SEED, community_id_v1};
use serde::{Deserialize, Serialize};

/// Максимальное число ранних пакетов SPLT на один поток (`<= 12`).
pub const MAX_SPLIT_PATH_TAP_PACKETS: usize = 12;
/// Максимальный объём ранних байт на один поток (`<= 12288 Б`).
pub const MAX_SPLIT_PATH_TAP_BYTES: usize = 12_288;
/// Максимальное число потоков в оперативной таблице корреляции.
pub const MAX_CORRELATOR_FLOWS: usize = 16_384;

/// Элемент вектора `SPLT` (Sequence of Packet Lengths and Times) для анализа шифрованного трафика.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpltSample {
    /// `+1` — клиент->сервер, `-1` — сервер->клиент.
    pub direction: i8,
    pub payload_len: u16,
    pub iat_ms: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitPathFlowRecord {
    pub community_id: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub l4_proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub ja4: Option<String>,
    pub ja4s: Option<String>,
    pub suricata_alerts: Vec<String>,
    pub splt: Vec<SpltSample>,
    pub tap_bytes_accumulated: usize,
    pub ct_bytes_orig: u64,
    pub ct_bytes_reply: u64,
    pub ct_packets_orig: u64,
    pub ct_packets_reply: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

/// Ограниченный по памяти коррелятор потоков по `Community ID v1`.
pub struct SplitPathCorrelator {
    max_flows: usize,
    flows: BTreeMap<String, SplitPathFlowRecord>,
    order: VecDeque<String>,
}

impl Default for SplitPathCorrelator {
    fn default() -> Self {
        Self::new(MAX_CORRELATOR_FLOWS)
    }
}

impl SplitPathCorrelator {
    #[must_use]
    pub fn new(max_flows: usize) -> Self {
        Self {
            max_flows: max_flows.clamp(64, MAX_CORRELATOR_FLOWS),
            flows: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Записывает ранний пакет из `nflog` tap (строго ограничивает `<= 12` пакетов и `<= 12288 Б`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_tap_packet(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        l4_proto: u8,
        src_port: Option<u16>,
        dst_port: Option<u16>,
        is_reply: bool,
        payload_len: usize,
        now_ms: u64,
    ) -> String {
        let cid = community_id_v1(
            DEFAULT_COMMUNITY_ID_SEED,
            src_ip,
            dst_ip,
            l4_proto,
            src_port,
            dst_port,
        );
        if !self.flows.contains_key(&cid) {
            self.evict_if_full();
            self.order.push_back(cid.clone());
            self.flows.insert(
                cid.clone(),
                SplitPathFlowRecord {
                    community_id: cid.clone(),
                    src_ip,
                    dst_ip,
                    l4_proto,
                    src_port,
                    dst_port,
                    sni: None,
                    alpn: None,
                    ja4: None,
                    ja4s: None,
                    suricata_alerts: Vec::new(),
                    splt: Vec::with_capacity(MAX_SPLIT_PATH_TAP_PACKETS),
                    tap_bytes_accumulated: 0,
                    ct_bytes_orig: 0,
                    ct_bytes_reply: 0,
                    ct_packets_orig: 0,
                    ct_packets_reply: 0,
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                },
            );
        }

        if let Some(rec) = self.flows.get_mut(&cid) {
            let iat = now_ms
                .saturating_sub(rec.last_seen_ms)
                .min(u64::from(u16::MAX)) as u16;
            rec.last_seen_ms = now_ms;
            if rec.splt.len() < MAX_SPLIT_PATH_TAP_PACKETS
                && rec.tap_bytes_accumulated < MAX_SPLIT_PATH_TAP_BYTES
            {
                let remaining = MAX_SPLIT_PATH_TAP_BYTES - rec.tap_bytes_accumulated;
                let kept = payload_len.min(remaining);
                rec.tap_bytes_accumulated += kept;
                rec.splt.push(SpltSample {
                    direction: if is_reply { -1 } else { 1 },
                    payload_len: u16::try_from(kept).unwrap_or(u16::MAX),
                    iat_ms: iat,
                });
            }
        }
        cid
    }

    /// Присоединяет L7-метаданные из `firewall-l7-guard` или `Suricata EVE` по `Community ID v1`.
    pub fn merge_l7_metadata(
        &mut self,
        community_id: &str,
        sni: Option<String>,
        alpn: Option<String>,
        ja4: Option<String>,
        ja4s: Option<String>,
        alert_sig: Option<String>,
    ) -> bool {
        let Some(rec) = self.flows.get_mut(community_id) else {
            return false;
        };
        if sni.is_some() {
            rec.sni = sni;
        }
        if alpn.is_some() {
            rec.alpn = alpn;
        }
        if ja4.is_some() {
            rec.ja4 = ja4;
        }
        if ja4s.is_some() {
            rec.ja4s = ja4s;
        }
        if let Some(sig) = alert_sig
            && rec.suricata_alerts.len() < 8
        {
            rec.suricata_alerts.push(sig);
        }
        true
    }

    /// Присоединяет итоговую бухгалтерию `ctnetlink` (байты/пакеты) по `Community ID v1`.
    pub fn merge_ctnetlink_accounting(
        &mut self,
        community_id: &str,
        bytes_orig: u64,
        bytes_reply: u64,
        packets_orig: u64,
        packets_reply: u64,
    ) -> bool {
        let Some(rec) = self.flows.get_mut(community_id) else {
            return false;
        };
        rec.ct_bytes_orig = bytes_orig;
        rec.ct_bytes_reply = bytes_reply;
        rec.ct_packets_orig = packets_orig;
        rec.ct_packets_reply = packets_reply;
        true
    }

    #[must_use]
    pub fn get(&self, community_id: &str) -> Option<&SplitPathFlowRecord> {
        self.flows.get(community_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    fn evict_if_full(&mut self) {
        while self.flows.len() >= self.max_flows {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.flows.remove(&oldest);
        }
    }
}
