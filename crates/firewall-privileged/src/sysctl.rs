//! Матрица Linux 6.12 `sysctl` (Class A Global / Class B Per-Interface / Class C Conntrack Timeouts),
//! упорядоченное применение (`all`/`default` строго ДО per-interface), обнаружение дрейфа и `Boot Lockdown`.

use std::fs;
use std::path::Path;

use firewall_config::{InterfaceKind, ZoneRole};
use policy_ir::PolicyIr;
use serde::{Deserialize, Serialize};

use crate::error::PrivilegedError;

/// Вычисленный упорядоченный план записей в `/proc/sys` (`all`/`default` всегда раньше per-interface!).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlPlan {
    pub entries: Vec<(String, String)>,
}

/// Запись об обнаруженном расхождении фактического значения `/proc/sys` и целевого плана.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysctlDrift {
    pub key: String,
    pub expected: String,
    pub actual: String,
}

impl SysctlPlan {
    fn push(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        if let Some(existing) = self.entries.iter_mut().find(|(k, _)| k == &key) {
            existing.1 = value;
        } else {
            self.entries.push((key, value));
        }
    }
}

/// Формирует план `Boot Lockdown` (`ROUTE-04`): маршрутизация полностью отключена + базовый OS hardening.
#[must_use]
pub fn plan_boot_lockdown() -> SysctlPlan {
    let mut plan = SysctlPlan {
        entries: Vec::new(),
    };
    push_os_hardening(&mut plan);
    plan.push("net/ipv4/ip_forward", "0");
    plan.push("net/ipv6/conf/all/forwarding", "0");
    plan.push("net/ipv6/conf/default/forwarding", "0");
    plan.push("net/netfilter/nf_conntrack_tcp_be_liberal", "0");
    plan.push("net/netfilter/nf_conntrack_tcp_loose", "0");
    plan
}

/// Рассчитывает полную упорядоченную 3-классовую матрицу параметров Linux 6.12 на базе `PolicyIr` и RAM (МБ).
#[must_use]
pub fn plan_policy_sysctls(ir: &PolicyIr, total_ram_mb: u64) -> SysctlPlan {
    let mut plan = SysctlPlan {
        entries: Vec::new(),
    };

    let wan_zones: Vec<&str> = ir
        .zones
        .iter()
        .filter(|z| matches!(z.role, ZoneRole::External | ZoneRole::ExternalDedicated))
        .map(|z| z.name.as_str())
        .collect();
    let wan_iface_count = ir
        .network
        .ordered_interfaces
        .iter()
        .filter(|i| i.zone.as_deref().is_some_and(|z| wan_zones.contains(&z)))
        .count();

    // ---- Класс A: Global OS Hardening & Network Baseline (СТРОГО ДО per-interface!) ----
    push_os_hardening(&mut plan);

    plan.push("net/ipv4/ip_forward", "1");
    plan.push("net/ipv6/conf/all/forwarding", "1");
    plan.push("net/ipv6/conf/default/forwarding", "0");
    plan.push("net/ipv4/tcp_syncookies", "1");
    // Разрешаем непривилегированные ICMP-сокеты (IPPROTO_ICMP DGRAM) для безопасных проб `firewall-diag`
    plan.push("net/ipv4/ping_group_range", "0 2147483647");

    // Изоляция VRF сокетов (vrf-mgmt не принимает трафик из default VRF)
    plan.push("net/ipv4/tcp_l3mdev_accept", "0");
    plan.push("net/ipv4/udp_l3mdev_accept", "0");
    plan.push("net/ipv4/raw_l3mdev_accept", "0");

    // КРИТИЧНО: В Linux итоговый rp_filter = max(conf/all/rp_filter, conf/<iface>/rp_filter).
    // Держим all=0, чтобы per-interface правила (в т.ч. 0 на dhcp4_client, 2 на multi-WAN, 1 на LAN) работали точно!
    plan.push("net/ipv4/conf/all/rp_filter", "0");
    plan.push("net/ipv4/conf/default/rp_filter", "1");

    // Анти-ARP-flux / изоляция VIP (IFACE-03)
    plan.push("net/ipv4/conf/all/arp_filter", "0");
    plan.push("net/ipv4/conf/all/arp_ignore", "1");
    plan.push("net/ipv4/conf/all/arp_announce", "2");
    plan.push("net/ipv4/conf/default/arp_filter", "0");
    plan.push("net/ipv4/conf/default/arp_ignore", "1");
    plan.push("net/ipv4/conf/default/arp_announce", "2");

    // Запрет ICMP Redirect и Source Routing (v4 + v6)
    plan.push("net/ipv4/conf/all/accept_redirects", "0");
    plan.push("net/ipv4/conf/default/accept_redirects", "0");
    plan.push("net/ipv4/conf/all/secure_redirects", "0");
    plan.push("net/ipv4/conf/default/secure_redirects", "0");
    plan.push("net/ipv4/conf/all/send_redirects", "0");
    plan.push("net/ipv4/conf/default/send_redirects", "0");
    plan.push("net/ipv4/conf/all/accept_source_route", "0");
    plan.push("net/ipv4/conf/default/accept_source_route", "0");

    plan.push("net/ipv6/conf/all/accept_redirects", "0");
    plan.push("net/ipv6/conf/default/accept_redirects", "0");
    plan.push("net/ipv6/conf/all/accept_source_route", "0");
    plan.push("net/ipv6/conf/default/accept_source_route", "0");

    // Глобальный SLAAC triad = 0 (включается точечно только на wan_slaac в Классе B)
    plan.push("net/ipv6/conf/all/accept_ra", "0");
    plan.push("net/ipv6/conf/default/accept_ra", "0");
    plan.push("net/ipv6/conf/all/autoconf", "0");
    plan.push("net/ipv6/conf/default/autoconf", "0");
    plan.push("net/ipv6/conf/all/use_tempaddr", "0");
    plan.push("net/ipv6/conf/default/use_tempaddr", "0");

    // Строгий conntrack TCP state tracking & IPv6 fragment reassembly limits
    plan.push("net/netfilter/nf_conntrack_tcp_be_liberal", "0");
    plan.push("net/netfilter/nf_conntrack_tcp_loose", "0");
    plan.push("net/netfilter/nf_conntrack_frag6_timeout", "30");
    plan.push("net/netfilter/nf_conntrack_frag6_low_thresh", "196608");
    plan.push("net/netfilter/nf_conntrack_frag6_high_thresh", "262144");

    // P2 IFACE-05: Гарантируем, что br_netfilter отключён (L2-кадры моста не проваливаются в table inet)
    plan.push("net/bridge/bridge-nf-call-iptables", "0");
    plan.push("net/bridge/bridge-nf-call-ip6tables", "0");
    plan.push("net/bridge/bridge-nf-call-arptables", "0");

    // ---- Класс B: Per-Interface Sysctl (строго ПОСЛЕ all/default!) ----
    for iface in &ir.network.ordered_interfaces {
        if !is_safe_sysctl_ifname(&iface.name) {
            continue;
        }
        let is_mgmt_or_tel_slave = iface
            .master_vrf
            .as_deref()
            .is_some_and(|v| v == "vrf-mgmt" || v == "vrf-telemetry");
        let is_non_forwarding = iface.kind == InterfaceKind::VrfMgmt
            || iface.kind == InterfaceKind::VrfTelemetry
            || iface.kind == InterfaceKind::Loopback
            || iface.kind == InterfaceKind::Bridge
            || iface.master_bridge.is_some()
            || is_mgmt_or_tel_slave
            || iface.untagged_trunk;

        let rp = if iface.dhcp4_client || is_non_forwarding {
            "0"
        } else if iface
            .zone
            .as_deref()
            .is_some_and(|z| wan_zones.contains(&z))
            && wan_iface_count > 1
        {
            "2"
        } else {
            "1"
        };
        let fwd = if is_non_forwarding { "0" } else { "1" };

        plan.push(format!("net/ipv4/conf/{}/forwarding", iface.name), fwd);
        plan.push(format!("net/ipv4/conf/{}/rp_filter", iface.name), rp);
        plan.push(format!("net/ipv4/conf/{}/arp_filter", iface.name), "0");
        plan.push(format!("net/ipv4/conf/{}/arp_ignore", iface.name), "1");
        plan.push(format!("net/ipv4/conf/{}/arp_announce", iface.name), "2");
        plan.push(
            format!("net/ipv4/conf/{}/accept_redirects", iface.name),
            "0",
        );
        plan.push(format!("net/ipv4/conf/{}/send_redirects", iface.name), "0");
        plan.push(
            format!("net/ipv4/conf/{}/accept_source_route", iface.name),
            "0",
        );

        plan.push(format!("net/ipv6/conf/{}/forwarding", iface.name), fwd);
        plan.push(
            format!("net/ipv6/conf/{}/accept_redirects", iface.name),
            "0",
        );
        plan.push(
            format!("net/ipv6/conf/{}/accept_source_route", iface.name),
            "0",
        );
        plan.push(
            format!("net/ipv6/conf/{}/accept_ra", iface.name),
            if iface.wan_slaac { "2" } else { "0" },
        );
        plan.push(
            format!("net/ipv6/conf/{}/autoconf", iface.name),
            if iface.wan_slaac { "1" } else { "0" },
        );
        plan.push(format!("net/ipv6/conf/{}/use_tempaddr", iface.name), "0");
    }

    // ---- Класс C: Conntrack Capacity (RAM-guard <= 10% MemTotal) & Typed Timeouts ----
    // ~512 Б на запись conntrack => 10% RAM ≈ total_ram_mb * 204 записей.
    let ram_10pct_cap = total_ram_mb.saturating_mul(204).clamp(16_384, 4_194_304);
    let auto_max = total_ram_mb.saturating_mul(64).clamp(16_384, ram_10pct_cap);
    let max_ct = ir
        .sysctl_tuning
        .nf_conntrack_max_override
        .map_or(auto_max, |ov| u64::from(ov).clamp(16_384, ram_10pct_cap));

    plan.push("net/netfilter/nf_conntrack_max", max_ct.to_string());
    plan.push(
        "net/netfilter/nf_conntrack_tcp_timeout_established",
        ir.sysctl_tuning.tcp_timeout_established_sec.to_string(),
    );
    plan.push(
        "net/netfilter/nf_conntrack_tcp_timeout_syn_recv",
        ir.sysctl_tuning.tcp_timeout_syn_recv_sec.to_string(),
    );
    plan.push(
        "net/netfilter/nf_conntrack_tcp_timeout_fin_wait",
        ir.sysctl_tuning
            .tcp_timeout_fin_wait_sec
            .unwrap_or(120)
            .to_string(),
    );
    plan.push(
        "net/netfilter/nf_conntrack_udp_timeout",
        ir.sysctl_tuning.udp_timeout_sec.to_string(),
    );
    plan.push(
        "net/netfilter/nf_conntrack_udp_timeout_stream",
        ir.sysctl_tuning
            .udp_timeout_stream_sec
            .unwrap_or(180)
            .to_string(),
    );
    plan.push(
        "net/netfilter/nf_conntrack_icmp_timeout",
        ir.sysctl_tuning.icmp_timeout_sec.unwrap_or(30).to_string(),
    );

    plan
}

fn push_os_hardening(plan: &mut SysctlPlan) {
    plan.push("kernel/kptr_restrict", "2");
    plan.push("kernel/dmesg_restrict", "1");
    plan.push("kernel/yama/ptrace_scope", "2");
    plan.push("kernel/unprivileged_bpf_disabled", "1");
    plan.push("net/core/bpf_jit_harden", "2");
}

fn is_safe_sysctl_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name != "all"
        && name != "default"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_init_net_only_sysctl(rel: &str) -> bool {
    rel == "net/netfilter/nf_conntrack_max"
        || rel.starts_with("kernel/")
        || rel.starts_with("net/core/")
}

fn is_running_in_non_init_netns(proc_sys_root: &Path) -> bool {
    if proc_sys_root != Path::new("/proc/sys") {
        return false;
    }
    match (
        fs::read_link("/proc/1/ns/net"),
        fs::read_link("/proc/self/ns/net"),
    ) {
        (Ok(init_ns), Ok(self_ns)) => init_ns != self_ns,
        _ => false,
    }
}

/// Применяет `SysctlPlan` строго в заданном порядке к корню `proc_sys_root` (`/proc/sys`).
pub fn apply_sysctl_plan(
    proc_sys_root: &Path,
    plan: &SysctlPlan,
    strict: bool,
) -> Result<usize, PrivilegedError> {
    let non_init_netns = !strict && is_running_in_non_init_netns(proc_sys_root);
    let mut written = 0usize;
    for (rel, val) in &plan.entries {
        if non_init_netns && is_init_net_only_sysctl(rel) {
            // В изолированном non-init network namespace ядро Linux 6.12 делает `init_net`-глобальные
            // sysctl (например `nf_conntrack_max`) доступными только для чтения (`0444`), а запись
            // в `kernel/*` затронула бы хост. В боевом `init_net` этот флаг всегда `false` (fail-closed!).
            continue;
        }
        let target = proc_sys_root.join(rel);
        if !target.exists() {
            if strict {
                return Err(PrivilegedError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("отсутствует sysctl узел {}", target.display()),
                )));
            }
            continue;
        }
        if let Ok(existing) = fs::read_to_string(&target)
            && existing.trim() == val
        {
            // Идемпотентная защита one-way latch sysctl (например kernel/unprivileged_bpf_disabled=1),
            // запись в которые возвращает EPERM даже при CAP_SYS_ADMIN, если целевое значение уже установлено.
            written += 1;
            continue;
        }
        match fs::write(&target, val.as_bytes()) {
            Ok(()) => written += 1,
            Err(e)
                if !strict
                    && rel != "net/ipv4/ip_forward"
                    && rel != "net/ipv6/conf/all/forwarding"
                    && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(PrivilegedError::Io(std::io::Error::new(
                    e.kind(),
                    format!("sysctl write {}: {e}", target.display()),
                )));
            }
        }
    }
    Ok(written)
}

/// Сверяет фактические значения существующих узлов `/proc/sys` с целевым `SysctlPlan`.
#[must_use]
pub fn detect_sysctl_drift(proc_sys_root: &Path, expected: &SysctlPlan) -> Vec<SysctlDrift> {
    let non_init_netns = is_running_in_non_init_netns(proc_sys_root);
    let mut drifts = Vec::new();
    for (key, want) in &expected.entries {
        if non_init_netns && is_init_net_only_sysctl(key) {
            continue;
        }
        let target = proc_sys_root.join(key);
        if let Ok(raw) = fs::read_to_string(&target) {
            let actual = raw.trim();
            if actual != want {
                drifts.push(SysctlDrift {
                    key: key.clone(),
                    expected: want.clone(),
                    actual: actual.to_owned(),
                });
            }
        }
    }
    drifts
}

/// Оценивает объём RAM системы в МБ по `/proc/meminfo` (безопасный fallback 2048 МБ).
#[must_use]
pub fn read_total_ram_mb() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 2048;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(2_097_152);
            return (kb / 1024).max(256);
        }
    }
    2048
}
