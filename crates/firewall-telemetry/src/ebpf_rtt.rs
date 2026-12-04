//! P2 `OBS-04`: Пассивный сборщик и декодер `TC clsact pref 250` eBPF `TCP RTT` RingBuf.
//! Сопоставляет пары `TCP SYN` -> `TCP SYN-ACK` по 4-кортежу с жёстким лимитом памяти (`<= 16_384`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Максимальное число незавершённых SYN-рукопожатий в трекере RTT.
pub const MAX_PENDING_RTT_SYN_ENTRIES: usize = 16_384;

/// Декодированное сырое событие `BPF_MAP_TYPE_RINGBUF` от `build_tc_rtt_telemetry_prog` (24 байта).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfRttEvent {
    pub tstamp_ns: u64,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

/// Вычисленный образец пассивного `TCP RTT` (микросекунды) для `OCSF` / `Live Monitor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfRttSample {
    pub client_ip: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub client_port: u16,
    pub server_port: u16,
    pub rtt_us: u64,
}

/// Декодирует 24-байтную запись `EbpfRttEventRaw` из `RingBuf` без `unsafe`.
#[must_use]
pub fn decode_ebpf_rtt_record(raw: &[u8]) -> Option<EbpfRttEvent> {
    if raw.len() < 24 {
        return None;
    }
    let tstamp_ns = u64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let src_ip = Ipv4Addr::new(raw[8], raw[9], raw[10], raw[11]);
    let dst_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let src_port = u16::from_be_bytes([raw[16], raw[17]]);
    let dst_port = u16::from_be_bytes([raw[18], raw[19]]);
    let tcp_flags = raw[20];
    Some(EbpfRttEvent {
        tstamp_ns,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        tcp_flags,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Flow4Key {
    client_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    client_port: u16,
    server_port: u16,
}

/// Ограниченный коррелятор `SYN -> SYN-ACK` для расчёта пассивного RTT.
#[derive(Clone, Debug, Default)]
pub struct EbpfRttTracker {
    pending_syn: BTreeMap<Flow4Key, u64>,
}

impl EbpfRttTracker {
    /// Принимает сырое событие из RingBuf; возвращает `Some(EbpfRttSample)` при получении `SYN-ACK`.
    pub fn ingest_event(&mut self, ev: EbpfRttEvent) -> Option<EbpfRttSample> {
        const FLAG_SYN: u8 = 0x02;
        const FLAG_ACK: u8 = 0x10;
        let is_syn = (ev.tcp_flags & FLAG_SYN) != 0;
        let is_ack = (ev.tcp_flags & FLAG_ACK) != 0;
        if !is_syn {
            return None;
        }
        if !is_ack {
            // Чистый SYN от клиента к серверу
            while self.pending_syn.len() >= MAX_PENDING_RTT_SYN_ENTRIES {
                if let Some(first) = self.pending_syn.keys().next().copied() {
                    self.pending_syn.remove(&first);
                } else {
                    break;
                }
            }
            self.pending_syn.insert(
                Flow4Key {
                    client_ip: ev.src_ip,
                    server_ip: ev.dst_ip,
                    client_port: ev.src_port,
                    server_port: ev.dst_port,
                },
                ev.tstamp_ns,
            );
            return None;
        }
        // SYN-ACK от сервера к клиенту (зеркальный 4-кортеж)
        let key = Flow4Key {
            client_ip: ev.dst_ip,
            server_ip: ev.src_ip,
            client_port: ev.dst_port,
            server_port: ev.src_port,
        };
        let syn_ts = self.pending_syn.remove(&key)?;
        let rtt_ns = ev.tstamp_ns.saturating_sub(syn_ts);
        Some(EbpfRttSample {
            client_ip: key.client_ip,
            server_ip: key.server_ip,
            client_port: key.client_port,
            server_port: key.server_port,
            rtt_us: rtt_ns / 1000,
        })
    }
}
