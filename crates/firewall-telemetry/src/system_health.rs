//! Сборщик системного здоровья (`SystemHealthSnapshot`):
//! - 100% safe-Rust парсеры `/proc/stat` (per-core `softirq%`), `/proc/meminfo`,
//!   `/proc/pressure/{cpu,memory}` (`PSI`) и расчёт износа флеш-накопителя (`Flash Write KB/s`).

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSoftirqStat {
    pub core_id: u32,
    pub total_ticks: u64,
    pub softirq_ticks: u64,
    /// Процент `softirq` в десятых долях процента (`125` == `12.5%`).
    pub softirq_pct_x10: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemHealthSnapshot {
    pub per_core_softirq: Vec<CoreSoftirqStat>,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    /// `PSI cpu some avg10` в сотых долях процента (`450` == `4.50%`).
    pub psi_cpu_some_avg10_x100: u32,
    /// `PSI memory some avg10` в сотых долях процента.
    pub psi_mem_some_avg10_x100: u32,
    /// Скорость записи на флеш/SSD (`Flash Write KB/s`, контроль Zero-Disk-Write).
    pub flash_write_kb_per_sec: u64,
}

/// Разбирает `/proc/stat` и извлекает статистику `softirq` (7-е поле после имени `cpuN`) по каждому ядру.
#[must_use]
pub fn parse_proc_stat_per_core(content: &str) -> Vec<CoreSoftirqStat> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        let Some(num_str) = label.strip_prefix("cpu") else {
            continue;
        };
        let Ok(core_id) = num_str.parse::<u32>() else {
            continue;
        };
        let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
        if nums.len() < 7 {
            continue;
        }
        let total_ticks: u64 = nums.iter().copied().sum();
        let softirq_ticks = nums[6];
        let pct_x10 = softirq_ticks
            .saturating_mul(1000)
            .checked_div(total_ticks)
            .map_or(0, |v| u16::try_from(v).unwrap_or(1000));
        out.push(CoreSoftirqStat {
            core_id,
            total_ticks,
            softirq_ticks,
            softirq_pct_x10: pct_x10,
        });
    }
    out
}

/// Разбирает `/proc/meminfo` -> `(MemTotal_kB, MemAvailable_kB)`.
#[must_use]
pub fn parse_proc_meminfo(content: &str) -> (u64, u64) {
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    (total, avail)
}

/// Разбирает строку `some avg10=X.YY ...` из `/proc/pressure/{cpu,memory}` -> `avg10 * 100`.
#[must_use]
pub fn parse_psi_some_avg10_x100(content: &str) -> u32 {
    for line in content.lines() {
        if !line.starts_with("some ") {
            continue;
        }
        for tok in line.split_whitespace() {
            if let Some(val) = tok.strip_prefix("avg10=") {
                if let Some((whole, frac)) = val.split_once('.') {
                    let w: u32 = whole.parse().unwrap_or(0);
                    let f: u32 = match frac.len() {
                        0 => 0,
                        1 => frac.parse::<u32>().unwrap_or(0) * 10,
                        _ => frac[..2].parse::<u32>().unwrap_or(0),
                    };
                    return w.saturating_mul(100).saturating_add(f);
                }
                return val.parse::<u32>().unwrap_or(0).saturating_mul(100);
            }
        }
    }
    0
}

/// Вычисляет мгновенную дельту `softirq%` (в десятых долях процента `x10`) по каждому ядру
/// между двумя снимками `/proc/stat` вместо накопленного среднего с момента загрузки.
#[must_use]
pub fn compute_softirq_percent_delta(
    prev: &[CoreSoftirqStat],
    curr: &[CoreSoftirqStat],
) -> Vec<(u32, u16)> {
    let mut out = Vec::with_capacity(curr.len());
    for c in curr {
        let pct_x10 = if let Some(p) = prev.iter().find(|p| p.core_id == c.core_id) {
            let dt_total = c.total_ticks.saturating_sub(p.total_ticks);
            let dt_softirq = c.softirq_ticks.saturating_sub(p.softirq_ticks);
            dt_softirq
                .saturating_mul(1000)
                .checked_div(dt_total)
                .map_or(0, |v| u16::try_from(v).unwrap_or(1000))
        } else {
            c.softirq_pct_x10
        };
        out.push((c.core_id, pct_x10));
    }
    out
}

/// Собирает актуальный `SystemHealthSnapshot` с заданного корня `/proc` (обычно `Path::new("/proc")`).
#[must_use]
pub fn collect_system_health(
    proc_root: &Path,
    flash_write_kb_per_sec: u64,
) -> SystemHealthSnapshot {
    let stat_txt = std::fs::read_to_string(proc_root.join("stat")).unwrap_or_default();
    let mem_txt = std::fs::read_to_string(proc_root.join("meminfo")).unwrap_or_default();
    let psi_cpu_txt = std::fs::read_to_string(proc_root.join("pressure/cpu")).unwrap_or_default();
    let psi_mem_txt =
        std::fs::read_to_string(proc_root.join("pressure/memory")).unwrap_or_default();

    let (mem_total_kb, mem_available_kb) = parse_proc_meminfo(&mem_txt);
    SystemHealthSnapshot {
        per_core_softirq: parse_proc_stat_per_core(&stat_txt),
        mem_total_kb,
        mem_available_kb,
        psi_cpu_some_avg10_x100: parse_psi_some_avg10_x100(&psi_cpu_txt),
        psi_mem_some_avg10_x100: parse_psi_some_avg10_x100(&psi_mem_txt),
        flash_write_kb_per_sec,
    }
}

/// Читает время работы узла в целых секундах из `<proc_root>/uptime`.
#[must_use]
pub fn read_proc_uptime_secs(proc_root: &Path) -> u64 {
    let Ok(txt) = std::fs::read_to_string(proc_root.join("uptime")) else {
        return 0;
    };
    let Some(first) = txt.split_whitespace().next() else {
        return 0;
    };
    first
        .split('.')
        .next()
        .and_then(|secs| secs.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Читает текущее и максимальное число сессий conntrack из `<proc_root>/sys/net/netfilter/nf_conntrack_{count,max}`.
#[must_use]
pub fn read_proc_conntrack_counts(proc_root: &Path) -> (u64, u64) {
    let nf_dir = proc_root.join("sys/net/netfilter");
    let count = std::fs::read_to_string(nf_dir.join("nf_conntrack_count"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let max = std::fs::read_to_string(nf_dir.join("nf_conntrack_max"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    (count, max)
}
