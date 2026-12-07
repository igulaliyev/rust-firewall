//! Кольцевой буфер телеметрии сетевых интерфейсов (`/sys/class/net`, Zero-Disk-Write):
//! расчёт мгновенных скоростей `rx_bps` / `tx_bps` / `rx_pps` / `tx_pps`, защита от
//! переполнения памяти (`<= 128` интерфейсов, `<= 60` точек истории на интерфейс) и
//! защита от деления на малые интервалы (`MIN_RATE_DELTA_MS = 250`).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Максимальное число хранимых точек истории скоростей на один интерфейс.
pub const MAX_IFACE_RATE_SAMPLES: usize = 60;
/// Максимальное число отслеживаемых интерфейсов в RAM.
pub const MAX_TRACKED_INTERFACES: usize = 128;
/// Минимальный шаг времени между точками истории (мс), исключающий всплески при частых опросах.
pub const MIN_RATE_DELTA_MS: u64 = 250;

/// Сырой снимок счётчиков и параметров одного интерфейса из `/sys/class/net/<name>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceCounterSnapshot {
    pub name: String,
    #[serde(default)]
    pub ifindex: Option<u32>,
    pub mac: String,
    pub operstate: String,
    #[serde(default)]
    pub carrier: Option<bool>,
    #[serde(default)]
    pub speed_mbps: Option<i64>,
    #[serde(default)]
    pub duplex: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    pub is_virtual: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

/// Одна точка кольцевого буфера скоростей интерфейса.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceRatePointDto {
    pub timestamp_unix_ms: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_pps: u64,
    pub tx_pps: u64,
}

/// Агрегированный DTO телеметрии интерфейса с текущими скоростями и историей для спарклайнов.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceTelemetryDto {
    pub name: String,
    #[serde(default)]
    pub ifindex: Option<u32>,
    pub mac: String,
    pub operstate: String,
    #[serde(default)]
    pub carrier: Option<bool>,
    #[serde(default)]
    pub speed_mbps: Option<i64>,
    #[serde(default)]
    pub duplex: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    pub is_virtual: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_pps: u64,
    pub tx_pps: u64,
    pub history: Vec<InterfaceRatePointDto>,
}

#[derive(Clone, Debug)]
struct TrackedInterfaceState {
    last_ts_ms: u64,
    snapshot: InterfaceCounterSnapshot,
    rx_bps: u64,
    tx_bps: u64,
    rx_pps: u64,
    tx_pps: u64,
    history: VecDeque<InterfaceRatePointDto>,
}

impl TrackedInterfaceState {
    fn to_dto(&self) -> InterfaceTelemetryDto {
        InterfaceTelemetryDto {
            name: self.snapshot.name.clone(),
            ifindex: self.snapshot.ifindex,
            mac: self.snapshot.mac.clone(),
            operstate: self.snapshot.operstate.clone(),
            carrier: self.snapshot.carrier,
            speed_mbps: self.snapshot.speed_mbps,
            duplex: self.snapshot.duplex.clone(),
            mtu: self.snapshot.mtu,
            is_virtual: self.snapshot.is_virtual,
            rx_bytes: self.snapshot.rx_bytes,
            tx_bytes: self.snapshot.tx_bytes,
            rx_packets: self.snapshot.rx_packets,
            tx_packets: self.snapshot.tx_packets,
            rx_errors: self.snapshot.rx_errors,
            tx_errors: self.snapshot.tx_errors,
            rx_dropped: self.snapshot.rx_dropped,
            tx_dropped: self.snapshot.tx_dropped,
            rx_bps: self.rx_bps,
            tx_bps: self.tx_bps,
            rx_pps: self.rx_pps,
            tx_pps: self.tx_pps,
            history: self.history.iter().cloned().collect(),
        }
    }
}

/// Ограниченный по памяти RAM-трекер скоростей RX/TX (bps и pps) всех интерфейсов узла.
#[derive(Clone, Debug, Default)]
pub struct InterfaceRateTracker {
    entries: BTreeMap<String, TrackedInterfaceState>,
    last_sampled_ms: u64,
}

impl InterfaceRateTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn last_sampled_ms(&self) -> u64 {
        self.last_sampled_ms
    }

    /// Принимает новый снимок счётчиков интерфейсов, обновляет кольцевые буферы и возвращает отсортированный список DTO.
    pub fn ingest_snapshot(
        &mut self,
        now_unix_ms: u64,
        samples: Vec<InterfaceCounterSnapshot>,
    ) -> Vec<InterfaceTelemetryDto> {
        let present_names: std::collections::BTreeSet<String> =
            samples.iter().map(|s| s.name.clone()).collect();

        // Удаляем исчезнувшие интерфейсы, чтобы освободить слоты при пересоздании veth/wg/vlan
        self.entries.retain(|name, _| present_names.contains(name));

        for snap in samples {
            if let Some(existing) = self.entries.get_mut(&snap.name) {
                let dt_ms = now_unix_ms.saturating_sub(existing.last_ts_ms);
                if dt_ms >= MIN_RATE_DELTA_MS {
                    let drx_bytes = snap.rx_bytes.saturating_sub(existing.snapshot.rx_bytes);
                    let dtx_bytes = snap.tx_bytes.saturating_sub(existing.snapshot.tx_bytes);
                    let drx_pkts = snap.rx_packets.saturating_sub(existing.snapshot.rx_packets);
                    let dtx_pkts = snap.tx_packets.saturating_sub(existing.snapshot.tx_packets);

                    let rx_bps = u64::try_from(
                        u128::from(drx_bytes).saturating_mul(8_000) / u128::from(dt_ms),
                    )
                    .unwrap_or(u64::MAX);
                    let tx_bps = u64::try_from(
                        u128::from(dtx_bytes).saturating_mul(8_000) / u128::from(dt_ms),
                    )
                    .unwrap_or(u64::MAX);
                    let rx_pps = u64::try_from(
                        u128::from(drx_pkts).saturating_mul(1_000) / u128::from(dt_ms),
                    )
                    .unwrap_or(u64::MAX);
                    let tx_pps = u64::try_from(
                        u128::from(dtx_pkts).saturating_mul(1_000) / u128::from(dt_ms),
                    )
                    .unwrap_or(u64::MAX);

                    existing.last_ts_ms = now_unix_ms;
                    existing.snapshot = snap;
                    existing.rx_bps = rx_bps;
                    existing.tx_bps = tx_bps;
                    existing.rx_pps = rx_pps;
                    existing.tx_pps = tx_pps;

                    while existing.history.len() >= MAX_IFACE_RATE_SAMPLES {
                        existing.history.pop_front();
                    }
                    existing.history.push_back(InterfaceRatePointDto {
                        timestamp_unix_ms: now_unix_ms,
                        rx_bps,
                        tx_bps,
                        rx_pps,
                        tx_pps,
                    });
                } else {
                    // Интервал меньше 250мс: обновляем метаданные ссылки, но не искажаем скорости
                    existing.snapshot.operstate = snap.operstate;
                    existing.snapshot.carrier = snap.carrier;
                    existing.snapshot.speed_mbps = snap.speed_mbps;
                    existing.snapshot.duplex = snap.duplex;
                    existing.snapshot.mtu = snap.mtu;
                    existing.snapshot.mac = snap.mac;
                }
            } else {
                if self.entries.len() >= MAX_TRACKED_INTERFACES {
                    if let Some(evict_key) = self
                        .entries
                        .iter()
                        .find(|(_, v)| v.snapshot.is_virtual)
                        .map(|(k, _)| k.clone())
                    {
                        self.entries.remove(&evict_key);
                    } else {
                        continue;
                    }
                }
                let mut history = VecDeque::with_capacity(MAX_IFACE_RATE_SAMPLES);
                history.push_back(InterfaceRatePointDto {
                    timestamp_unix_ms: now_unix_ms,
                    rx_bps: 0,
                    tx_bps: 0,
                    rx_pps: 0,
                    tx_pps: 0,
                });
                let key = snap.name.clone();
                self.entries.insert(
                    key,
                    TrackedInterfaceState {
                        last_ts_ms: now_unix_ms,
                        snapshot: snap,
                        rx_bps: 0,
                        tx_bps: 0,
                        rx_pps: 0,
                        tx_pps: 0,
                        history,
                    },
                );
            }
        }

        if now_unix_ms > self.last_sampled_ms {
            self.last_sampled_ms = now_unix_ms;
        }
        self.latest()
    }

    /// Возвращает актуальный снимок телеметрии всех отслеживаемых интерфейсов (физические первыми).
    #[must_use]
    pub fn latest(&self) -> Vec<InterfaceTelemetryDto> {
        let mut out: Vec<InterfaceTelemetryDto> = self
            .entries
            .values()
            .map(TrackedInterfaceState::to_dto)
            .collect();
        out.sort_by(|a, b| {
            a.is_virtual
                .cmp(&b.is_virtual)
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }
}

fn read_sysfs_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn read_sysfs_u64(path: &Path) -> u64 {
    read_sysfs_trimmed(path)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Собирает сырые счётчики интерфейсов из `sysfs_net_root` (обычно `/sys/class/net`).
#[must_use]
pub fn collect_sysfs_interface_counters(sysfs_net_root: &Path) -> Vec<InterfaceCounterSnapshot> {
    let Ok(entries) = fs::read_dir(sysfs_net_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() || !dir.join("ifindex").exists() {
            continue;
        }
        let canonical = fs::canonicalize(&dir).ok();
        let is_virtual = canonical
            .as_ref()
            .is_none_or(|p| p.to_string_lossy().contains("/devices/virtual/"));
        let ifindex = read_sysfs_trimmed(&dir.join("ifindex")).and_then(|v| v.parse::<u32>().ok());
        let mac = read_sysfs_trimmed(&dir.join("address"))
            .unwrap_or_else(|| "00:00:00:00:00:00".to_owned());
        let operstate =
            read_sysfs_trimmed(&dir.join("operstate")).unwrap_or_else(|| "unknown".to_owned());
        let carrier = read_sysfs_trimmed(&dir.join("carrier")).and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
        let speed_mbps = read_sysfs_trimmed(&dir.join("speed"))
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&s| s > 0);
        let duplex =
            read_sysfs_trimmed(&dir.join("duplex")).filter(|d| !d.eq_ignore_ascii_case("unknown"));
        let mtu = read_sysfs_trimmed(&dir.join("mtu")).and_then(|v| v.parse::<u32>().ok());
        let stats = dir.join("statistics");
        out.push(InterfaceCounterSnapshot {
            name,
            ifindex,
            mac,
            operstate,
            carrier,
            speed_mbps,
            duplex,
            mtu,
            is_virtual,
            rx_bytes: read_sysfs_u64(&stats.join("rx_bytes")),
            tx_bytes: read_sysfs_u64(&stats.join("tx_bytes")),
            rx_packets: read_sysfs_u64(&stats.join("rx_packets")),
            tx_packets: read_sysfs_u64(&stats.join("tx_packets")),
            rx_errors: read_sysfs_u64(&stats.join("rx_errors")),
            tx_errors: read_sysfs_u64(&stats.join("tx_errors")),
            rx_dropped: read_sysfs_u64(&stats.join("rx_dropped")),
            tx_dropped: read_sysfs_u64(&stats.join("tx_dropped")),
        });
    }
    out.sort_by(|a, b| {
        a.is_virtual
            .cmp(&b.is_virtual)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}
