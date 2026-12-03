//! Матрица Linux 6.12 `sysctl` (Class A Global / Class B Per-Interface / Class C Conntrack Timeouts)
//! и `Boot Lockdown` (`ip_forward = 0` до применения первой валидной политики).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use firewall_config::ZoneRole;
use policy_ir::PolicyIr;

use crate::error::PrivilegedError;

/// Вычисленный план записей в `/proc/sys` (путь относительно `/proc/sys` -> строковое значение).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysctlPlan {
    pub entries: BTreeMap<String, String>,
}

/// Формирует план `Boot Lockdown` (`ROUTE-04`): маршрутизация полностью отключена.
#[must_use]
pub fn plan_boot_lockdown() -> SysctlPlan {
    let mut entries = BTreeMap::new();
    entries.insert("net/ipv4/ip_forward".to_owned(), "0".to_owned());
    entries.insert("net/ipv6/conf/all/forwarding".to_owned(), "0".to_owned());
    entries.insert(
        "net/netfilter/nf_conntrack_tcp_be_liberal".to_owned(),
        "0".to_owned(),
    );
    SysctlPlan { entries }
}

/// Рассчитывает полную 3-классовую матрицу параметров Linux 6.12 на базе `PolicyIr` и объёма RAM (в МБ).
#[must_use]
pub fn plan_policy_sysctls(ir: &PolicyIr, total_ram_mb: u64) -> SysctlPlan {
    let mut entries = BTreeMap::new();

    // Подсчёт внешних WAN-интерфейсов для выбора Class A rp_filter (1 = single-WAN, 2 = multi-WAN)
    let wan_zones: Vec<&str> = ir
        .zones
        .iter()
        .filter(|z| z.role == ZoneRole::External)
        .map(|z| z.name.as_str())
        .collect();
    let wan_iface_count = ir
        .network
        .ordered_interfaces
        .iter()
        .filter(|i| i.zone.as_deref().is_some_and(|z| wan_zones.contains(&z)))
        .count();

    // ---- Класс A: Global Sysctl ----
    entries.insert("net/ipv4/ip_forward".to_owned(), "1".to_owned());
    entries.insert("net/ipv6/conf/all/forwarding".to_owned(), "1".to_owned());
    entries.insert("net/ipv4/tcp_syncookies".to_owned(), "1".to_owned());
    entries.insert(
        "net/netfilter/nf_conntrack_tcp_be_liberal".to_owned(),
        "0".to_owned(),
    );
    let global_rp_filter = if wan_iface_count > 1 { "2" } else { "1" };
    entries.insert(
        "net/ipv4/conf/all/rp_filter".to_owned(),
        global_rp_filter.to_owned(),
    );

    // ---- Класс B: Per-Interface Sysctl ----
    for iface in &ir.network.ordered_interfaces {
        // Проверка безопасности имени перед подстановкой в путь /proc/sys
        if iface.name.contains('/') || iface.name.contains("..") {
            continue;
        }
        let rp = if iface
            .zone
            .as_deref()
            .is_some_and(|z| wan_zones.contains(&z))
            && wan_iface_count > 1
        {
            "2"
        } else {
            "1"
        };
        entries.insert(
            format!("net/ipv4/conf/{}/rp_filter", iface.name),
            rp.to_owned(),
        );
        entries.insert(
            format!("net/ipv6/conf/{}/forwarding", iface.name),
            if iface.untagged_trunk { "0" } else { "1" }.to_owned(),
        );
        entries.insert(
            format!("net/ipv6/conf/{}/accept_ra", iface.name),
            if iface.wan_slaac { "2" } else { "0" }.to_owned(),
        );
        entries.insert(
            format!("net/ipv6/conf/{}/autoconf", iface.name),
            if iface.wan_slaac { "1" } else { "0" }.to_owned(),
        );
    }

    // ---- Класс C: Conntrack Timeout & Capacity Profile ----
    let auto_max = (total_ram_mb.saturating_mul(64)).clamp(65_536, 4_194_304);
    let max_ct = ir
        .sysctl_tuning
        .nf_conntrack_max_override
        .map_or(auto_max, u64::from);
    entries.insert(
        "net/netfilter/nf_conntrack_max".to_owned(),
        max_ct.to_string(),
    );
    entries.insert(
        "net/netfilter/nf_conntrack_tcp_timeout_established".to_owned(),
        ir.sysctl_tuning.tcp_timeout_established_sec.to_string(),
    );
    entries.insert(
        "net/netfilter/nf_conntrack_tcp_timeout_syn_recv".to_owned(),
        ir.sysctl_tuning.tcp_timeout_syn_recv_sec.to_string(),
    );
    entries.insert(
        "net/netfilter/nf_conntrack_udp_timeout".to_owned(),
        ir.sysctl_tuning.udp_timeout_sec.to_string(),
    );

    SysctlPlan { entries }
}

/// Применяет `SysctlPlan` к заданному корню (обычно `Path::new("/proc/sys")`).
/// Для опциональных per-interface или nf_conntrack путей при отсутствии файла возвращает ошибку только
/// если `strict == true` (в тестах или при обязательных глобальных флагах).
pub fn apply_sysctl_plan(
    proc_sys_root: &Path,
    plan: &SysctlPlan,
    strict: bool,
) -> Result<usize, PrivilegedError> {
    let mut written = 0usize;
    for (rel, val) in &plan.entries {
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
        match fs::write(&target, val.as_bytes()) {
            Ok(()) => written += 1,
            Err(e)
                if !strict
                    && rel != "net/ipv4/ip_forward"
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::ReadOnlyFilesystem
                            | std::io::ErrorKind::NotFound
                    ) => {}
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
