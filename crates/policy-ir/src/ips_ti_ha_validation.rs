//! Кросс-валидация `P1 Enterprise`: `IPS` (`l7_guard` / `Suricata`), `TI / Protective DNS`,
//! `Split-Path Telemetry Push` (`vrf-telemetry`), `Posture Gate` (`vrf-mgmt`) и `HA Active/Passive`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use firewall_config::{FirewallConfig, InterfaceKind, ObjectKind, RuleChain, SynProtectionMode};

use crate::error::{ValidationCode, ValidationError};
use crate::iface_dag::CompiledNetwork;
use crate::object_dag::CompiledObjects;
use crate::p2_validation::parse_mac_str;

/// Проверяет инварианты `IPS`, `TI/DNS`, `Telemetry Push`, `XDR Posture`, `DHCP Server` и `HA Cluster`.
pub fn validate_p1_ips_ti_telemetry_and_ha(
    cfg: &FirewallConfig,
    network: &CompiledNetwork,
    objects: &mut CompiledObjects,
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

    // 1b. Привязка Domain / URL объектов к профилям IPS (L7 Guard) и Protective DNS
    let mut check_l7_obj_ref = |obj_id: &str,
                                expected: ObjectKind,
                                path: String,
                                owner_ref: String,
                                errs: &mut Vec<ValidationError>| {
        match objects.kind_by_id.get(obj_id).copied() {
            Some(k) if k == expected => {
                objects
                    .in_use_refs
                    .entry(obj_id.to_owned())
                    .or_default()
                    .push(owner_ref);
            }
            Some(other) => {
                errs.push(ValidationError::new(
                    ValidationCode::ErrObjectOsiBoundary,
                    path,
                    format!(
                        "объект '{obj_id}' имеет тип {:?}, но требуется {:?}",
                        other, expected
                    ),
                ));
            }
            None => {
                errs.push(ValidationError::new(
                    ValidationCode::ErrObjectNotFound,
                    path,
                    format!("объект '{obj_id}' не найден в каталоге объектов"),
                ));
            }
        }
    };
    for prof in &ips.profiles {
        let owner = format!("ips_profile:{}", prof.id);
        for id in &prof.blocked_domain_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Domain,
                format!("ips.profiles.{}.blocked_domain_objects", prof.id),
                owner.clone(),
                errors,
            );
        }
        for id in &prof.allowed_domain_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Domain,
                format!("ips.profiles.{}.allowed_domain_objects", prof.id),
                owner.clone(),
                errors,
            );
        }
        for id in &prof.blocked_url_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Url,
                format!("ips.profiles.{}.blocked_url_objects", prof.id),
                owner.clone(),
                errors,
            );
        }
        for id in &prof.allowed_url_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Url,
                format!("ips.profiles.{}.allowed_url_objects", prof.id),
                owner.clone(),
                errors,
            );
        }
    }
    for prof in &cfg.cluster_shared.ti_and_dns.dns_proxy.profiles {
        let owner = format!("dns_profile:{}", prof.id);
        for id in &prof.blocked_domain_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Domain,
                format!(
                    "ti_and_dns.dns_proxy.profiles.{}.blocked_domain_objects",
                    prof.id
                ),
                owner.clone(),
                errors,
            );
        }
        for id in &prof.allowed_domain_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Domain,
                format!(
                    "ti_and_dns.dns_proxy.profiles.{}.allowed_domain_objects",
                    prof.id
                ),
                owner.clone(),
                errors,
            );
        }
        for id in &prof.blocked_url_objects {
            check_l7_obj_ref(
                id,
                ObjectKind::Url,
                format!(
                    "ti_and_dns.dns_proxy.profiles.{}.blocked_url_objects",
                    prof.id
                ),
                owner.clone(),
                errors,
            );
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

    // 7. Локальный сервер Kea DHCPv4 / DHCPv6 (`dhcp_server`)
    let dhcp = &cfg.cluster_shared.dhcp_server;
    if dhcp.enabled {
        let relay_downstreams: BTreeSet<&str> = if cfg.cluster_shared.dhcp_relay.enabled {
            cfg.cluster_shared
                .dhcp_relay
                .downstream_interfaces
                .iter()
                .map(String::as_str)
                .collect()
        } else {
            BTreeSet::new()
        };

        let mut seen_sub4_ids = BTreeSet::new();
        for (idx, s4) in dhcp.subnets4.iter().enumerate() {
            let p = format!("dhcp_server.subnets4[{idx}]");
            if s4.id == 0 || !seen_sub4_ids.insert(s4.id) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.id"),
                    format!("DHCPv4 subnet id {} обязан быть >= 1 и уникальным", s4.id),
                ));
            }
            if !network.by_name.contains_key(&s4.interface) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    format!("{p}.interface"),
                    format!(
                        "DHCPv4 интерфейс '{}' не найден в node_local.interfaces",
                        s4.interface
                    ),
                ));
            }
            if relay_downstreams.contains(s4.interface.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.interface"),
                    format!(
                        "интерфейс '{}' нельзя одновременно использовать в dhcp_server и dhcp_relay",
                        s4.interface
                    ),
                ));
            }
            if u32::from(s4.pool_start) > u32::from(s4.pool_end)
                || !s4.subnet.contains(&s4.pool_start)
                || !s4.subnet.contains(&s4.pool_end)
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.pool_start"),
                    format!(
                        "DHCPv4 пул {}..{} обязан лежать внутри подсети {}",
                        s4.pool_start, s4.pool_end, s4.subnet
                    ),
                ));
            }
            let mut seen_res_ips = BTreeSet::new();
            for (ridx, res) in s4.reservations.iter().enumerate() {
                if !s4.subnet.contains(&res.ip) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        format!("{p}.reservations[{ridx}].ip"),
                        format!(
                            "резервация {} выходит за пределы подсети {}",
                            res.ip, s4.subnet
                        ),
                    ));
                }
                if !seen_res_ips.insert(res.ip) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrDuplicateObjectId,
                        format!("{p}.reservations[{ridx}].ip"),
                        format!("дублирующийся IP резервации {}", res.ip),
                    ));
                }
                if parse_mac_str(&res.mac).is_none() {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        format!("{p}.reservations[{ridx}].mac"),
                        format!("некорректный MAC-адрес резервации '{}'", res.mac),
                    ));
                }
            }
        }

        let mut seen_sub6_ids = BTreeSet::new();
        for (idx, s6) in dhcp.subnets6.iter().enumerate() {
            let p = format!("dhcp_server.subnets6[{idx}]");
            if s6.id == 0 || !seen_sub6_ids.insert(s6.id) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.id"),
                    format!("DHCPv6 subnet id {} обязан быть >= 1 и уникальным", s6.id),
                ));
            }
            if !network.by_name.contains_key(&s6.interface) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInterfaceNotFound,
                    format!("{p}.interface"),
                    format!(
                        "DHCPv6 интерфейс '{}' не найден в node_local.interfaces",
                        s6.interface
                    ),
                ));
            }
            if relay_downstreams.contains(s6.interface.as_str()) {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.interface"),
                    format!(
                        "интерфейс '{}' нельзя одновременно использовать в dhcp_server и dhcp_relay",
                        s6.interface
                    ),
                ));
            }
            if u128::from(s6.pool_start) > u128::from(s6.pool_end)
                || !s6.subnet.contains(&s6.pool_start)
                || !s6.subnet.contains(&s6.pool_end)
            {
                errors.push(ValidationError::new(
                    ValidationCode::ErrInvalidRuleSpec,
                    format!("{p}.pool_start"),
                    format!(
                        "DHCPv6 пул {}..{} обязан лежать внутри подсети {}",
                        s6.pool_start, s6.pool_end, s6.subnet
                    ),
                ));
            }
            let mut seen_res_ips = BTreeSet::new();
            for (ridx, res) in s6.reservations.iter().enumerate() {
                if !s6.subnet.contains(&res.ip) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        format!("{p}.reservations[{ridx}].ip"),
                        format!(
                            "резервация {} выходит за пределы подсети {}",
                            res.ip, s6.subnet
                        ),
                    ));
                }
                if !seen_res_ips.insert(res.ip) {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrDuplicateObjectId,
                        format!("{p}.reservations[{ridx}].ip"),
                        format!("дублирующийся IPv6 резервации {}", res.ip),
                    ));
                }
                let id_ok = parse_mac_str(&res.duid_or_mac).is_some()
                    || (res.duid_or_mac.len() >= 8
                        && res
                            .duid_or_mac
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'-'));
                if !id_ok {
                    errors.push(ValidationError::new(
                        ValidationCode::ErrInvalidRuleSpec,
                        format!("{p}.reservations[{ridx}].duid_or_mac"),
                        format!("некорректный DUID/MAC '{}'", res.duid_or_mac),
                    ));
                }
            }
        }
    }
}
