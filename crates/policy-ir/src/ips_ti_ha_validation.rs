//! Кросс-валидация `P1 Enterprise`: `IPS` (`l7_guard` / `Suricata`), `TI / Protective DNS`,
//! `Split-Path Telemetry Push` (`vrf-telemetry`), `Posture Gate` (`vrf-mgmt`) и `HA Active/Passive`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use firewall_config::{FirewallConfig, InterfaceKind, RuleChain, SynProtectionMode};

use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::CompiledNetwork;

/// Проверяет инварианты `IPS`, `TI/DNS`, `Telemetry Push`, `XDR Posture` и `HA Cluster`.
pub fn validate_p1_ips_ti_telemetry_and_ha(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    errors: &mut Vec<ValidationError>,
) {
    // 1. Двухконтурный IPS: запрет fileinfo_sha256 inline, запрет synproxy + ips_profile на FORWARD
    let ips = &cfg.cluster_shared.ips;
    if ips.suricata_fileinfo_sha256_inline {
        errors.push(ValidationError::new(
            ValidationCode::ErrIpsConfigInvalid,
            "ips.suricata_fileinfo_sha256_inline",
            "расчёт fileinfo_sha256 на inline NFQUEUE запрещён спецификацией (стагнация SMB-воркеров)",
        ));
    }
    if ips.l7_guard_nfq_range.0 > ips.l7_guard_nfq_range.1
        || ips.suricata_nfq_range.0 > ips.suricata_nfq_range.1
        || (ips.l7_guard_nfq_range.0 <= ips.suricata_nfq_range.1
            && ips.suricata_nfq_range.0 <= ips.l7_guard_nfq_range.1)
    {
        errors.push(ValidationError::new(
            ValidationCode::ErrIpsConfigInvalid,
            "ips.nfq_range",
            "диапазоны NFQUEUE l7_guard и suricata_deep обязаны быть валидны и не пересекаться",
        ));
    }

    let profile_ids: BTreeSet<&str> = ips.profiles.iter().map(|p| p.id.as_str()).collect();
    for rule in &cfg.cluster_shared.rules {
        if let Some(prof) = &rule.ips_profile {
            let rp = format!("rules.{}", rule.id);
            if !profile_ids.contains(prof.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrIpsConfigInvalid,
                    &rp,
                    format!("правило ссылается на несуществующий ips_profile '{prof}'"),
                ));
            }
            if rule.chain == RuleChain::Forward
                && rule.syn_protection.mode == SynProtectionMode::Synproxy
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrSynproxyForbidden,
                    &rp,
                    "комбинация synproxy и ips_profile != none на FORWARD запрещена спецификацией",
                ));
            }
        }
    }

    // 2. Telemetry Push обязан идти строго через vrf-telemetry (table 251), НИКОГДА через vrf-mgmt
    let push = &cfg.cluster_shared.telemetry.push_export;
    if push.enabled {
        if push.vrf != "vrf-telemetry" {
            errors.push(ValidationError::new(
                ValidationCode::ErrVrfTelemetryInvalid,
                "telemetry.push_export.vrf",
                format!(
                    "Push-Only телеметрия обязана использовать vrf-telemetry (получено '{}')",
                    push.vrf
                ),
            ));
        }
        if push.response_header_max_bytes == 0 || push.response_header_max_bytes > 1024 {
            errors.push(ValidationError::new(
                ValidationCode::ErrVrfTelemetryInvalid,
                "telemetry.push_export.response_header_max_bytes",
                "лимит чтения заголовков ответа Companion VM обязан быть в пределах 1..=1024 Б",
            ));
        }
    }

    // 3. Direct Posture Pull обязан идти строго через vrf-mgmt (table 250) мимо Companion VM
    let posture = &cfg.cluster_shared.xdr_posture;
    if posture.enabled {
        if posture.pull_vrf != "vrf-mgmt" {
            errors.push(ValidationError::new(
                ValidationCode::ErrHaOrPostureConfigInvalid,
                "xdr_posture.pull_vrf",
                format!(
                    "Signed Posture Pull обязан выполняться через vrf-mgmt мимо Companion VM (получено '{}')",
                    posture.pull_vrf
                ),
            ));
        }
        if posture.blast_radius_max_quarantine_percent == 0
            || posture.blast_radius_max_quarantine_percent > 25
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrHaOrPostureConfigInvalid,
                "xdr_posture.blast_radius_max_quarantine_percent",
                "порог blast_radius_max_quarantine_percent обязан быть в пределах 1..=25%",
            ));
        }
        if !posture.ssf_stream_id_node_a.is_empty()
            && posture.ssf_stream_id_node_a == posture.ssf_stream_id_node_b
        {
            errors.push(ValidationError::new(
                ValidationCode::ErrHaOrPostureConfigInvalid,
                "xdr_posture.ssf_stream_id",
                "RFC 8936 OpenID SSF требует раздельных потоков для node_a и node_b в HA",
            ));
        }
    }

    // 4. HA Active/Passive: запрет node_addresses для WireGuard external SNAT и лимит кадра <= 1360 Б
    let ha = &cfg.cluster_shared.ha;
    if ha.enabled || cfg.node_local.ha_enabled {
        if ha.max_sync_frame_bytes == 0 || ha.max_sync_frame_bytes > 1360 {
            errors.push(ValidationError::new(
                ValidationCode::ErrHaOrPostureConfigInvalid,
                "ha.max_sync_frame_bytes",
                format!(
                    "MTU кадра HA Sync ({}) обязан быть <= 1360 Б (защита от IP-фрагментации поверх WireGuard)",
                    ha.max_sync_frame_bytes
                ),
            ));
        }
        let all_node_ips: BTreeSet<IpAddr> = network
            .by_name
            .values()
            .flat_map(|i| i.node_addresses.iter().map(|n| n.addr()))
            .collect();
        for iface in network.by_name.values() {
            if iface.kind == InterfaceKind::Wireguard
                && let Some(wg) = &iface.wireguard
                && let Some(snat_ip) = wg.external_snat_vip
                && all_node_ips.contains(&snat_ip)
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrHaNodeAddressForbidden,
                    format!("interfaces.{}.wireguard.external_snat_vip", iface.name),
                    format!(
                        "в HA запрещено привязывать внешний SNAT WireGuard к node_address {snat_ip} (требуется floating_vip)"
                    ),
                ));
            }
        }
    }

    // 5. TI redirect limit <= 3, GeoIP MMDB path & ISO-3166-1 alpha-2 codes
    if cfg.cluster_shared.ti_and_dns.max_https_redirects > 3 {
        errors.push(ValidationError::new(
            ValidationCode::ErrInvalidRuleSpec,
            "ti_and_dns.max_https_redirects",
            "похоповый Anti-SSRF допускает не более 3 HTTPS-редиректов",
        ));
    }
    if let Some(ref mmdb) = cfg.cluster_shared.ti_and_dns.mmdb_path {
        let p = mmdb.trim();
        if p.is_empty() || !p.starts_with('/') || p.contains("..") || p.contains('\0') {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                "ti_and_dns.mmdb_path",
                "mmdb_path обязан быть абсолютным путём без '..'",
            ));
        }
    }
    for (idx, code) in cfg
        .cluster_shared
        .ti_and_dns
        .blocked_countries
        .iter()
        .enumerate()
    {
        let c = code.trim();
        if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_alphabetic()) {
            errors.push(ValidationError::new(
                ValidationCode::ErrInvalidRuleSpec,
                format!("ti_and_dns.blocked_countries[{idx}]"),
                format!("некорректный ISO-3166-1 alpha-2 код страны '{code}'"),
            ));
        }
    }

    // 6. IPsec (`strongSwan VICI` + `InterfaceKind::Xfrm`) валидация
    if cfg.cluster_shared.ipsec.enabled {
        for (idx, tun) in cfg.cluster_shared.ipsec.tunnels.iter().enumerate() {
            match network.by_name.get(&tun.xfrm_interface) {
                Some(iface) if iface.kind == InterfaceKind::Xfrm && iface.xfrm_if_id.is_some() => {}
                _ => {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        format!("ipsec.tunnels[{idx}].xfrm_interface"),
                        format!(
                            "IPsec туннель '{}' обязан ссылаться на интерфейс InterfaceKind::Xfrm с xfrm_if_id",
                            tun.id
                        ),
                    ));
                }
            }
            if cfg.node_local.ha_enabled {
                for &local_ip in &tun.local_addrs {
                    let is_node_addr = cfg.node_local.interfaces.iter().any(|i| {
                        i.node_addresses.iter().any(|n| n.addr() == local_ip)
                            && !i.floating_vips.iter().any(|v| v.address.addr() == local_ip)
                    });
                    if is_node_addr {
                        errors.push(ValidationError::new(
                            ValidationCode::ErrHaNodeAddressForbidden,
                            format!("ipsec.tunnels[{idx}].local_addrs"),
                            format!(
                                "в HA запрещено привязывать IPsec туннель '{}' к node_address {local_ip} (требуется floating_vip)",
                                tun.id
                            ),
                        ));
                    }
                }
            }
        }
    }
}
