//! Независимый эталонный интерпретатор полного тракта пакета (`raw -> nat -> fib -> filter -> postrouting`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use firewall_config::{
    AddressFamily, BogonsFilterMode, CrossVlanHairpinSnat, EndpointMatch, ExternalDestSelector,
    L4Proto, NatMode, RevocationOverlayV1, RuleAction, RuleChain, SshMode, ZoneConfig, ZoneRole,
};
use ipnet::IpNet;
use packet_core::{
    PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP, SimulatedConnState,
    SimulatedPacket, clamp_tcp_mss, is_v6_loopback_or_v4_mapped,
};
use policy_ir::{CompiledNetwork, CtRuleLabel, PolicyIr};
use serde::{Deserialize, Serialize};

/// Динамический контекст среды исполнения, передаваемый симулятору / оракулу.
#[derive(Clone, Debug, Default)]
pub struct RuntimeEvaluationEnv {
    /// Динамические адреса интерфейсов (`@iface_addr_<iface>` для DHCP/PPPoE WAN).
    pub dynamic_iface_ips: BTreeMap<String, Vec<IpAddr>>,
    /// Аварийные блокировки (`@edl_deny_v4/v6`).
    pub emergency_edl_deny: Vec<IpNet>,
    /// Межслотовый оверлей отзыва.
    pub revocation_overlay: RevocationOverlayV1,
    /// Набор отозванных 128-битных меток `@revoked_rule_gens`.
    pub revoked_ct_labels: BTreeSet<CtRuleLabel>,
    /// Дополнительные временные порты управления (`Dual-Bind Commit-Confirm`).
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
}

/// Финальный вердикт эталонного интерпретатора.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Allow,
    Drop,
    Reject,
}

/// Стадия тракта, на которой было принято финальное решение.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionStage {
    RawPreroutingLoopback,
    RawPreroutingAntiSpoof,
    RawPreroutingEdlOrRevoke,
    RawPreroutingWanBogons,
    RoutingUnreachableOrBlackhole,
    FilterInputPrologue,
    FilterInputMgmtPortal,
    FilterInputDefaultDrop,
    FilterForwardStage0Prologue,
    FilterForwardInvalid,
    FilterForwardRevocationOrLabel,
    FilterForwardEstablished,
    FilterForwardRuleMatch,
    FilterForwardDefaultDrop,
    FilterOutputPrologue,
    FilterOutputRuleMatch,
    FilterOutputDefaultDrop,
}

/// Детальная трассировка прохождения пакета через все стадии шлюза.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationTrace {
    pub verdict: Verdict,
    pub stage: DecisionStage,
    pub matched_rule_id: Option<String>,
    pub matched_dnat_id: Option<String>,
    pub assigned_ct_label: Option<CtRuleLabel>,
    pub ingress_zone: Option<String>,
    pub egress_zone: Option<String>,
    pub egress_interface: Option<String>,
    pub original_src: IpAddr,
    pub original_dst: IpAddr,
    pub translated_src: IpAddr,
    pub translated_dst: IpAddr,
    pub original_dst_port: Option<u16>,
    pub translated_dst_port: Option<u16>,
    pub hairpin_snat_applied: bool,
    pub clamped_tcp_mss: Option<u16>,
    pub reason: String,
}

/// Эталонно прогоняет пакет `pkt` через скомпилированный `PolicyIr` и среду `env`.
#[must_use]
pub fn evaluate_packet(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
) -> EvaluationTrace {
    let zones_by_name: BTreeMap<&str, &ZoneConfig> =
        ir.zones.iter().map(|z| (z.name.as_str(), z)).collect();

    let in_iface = ir.network.by_name.get(&pkt.ingress_iface);
    let ingress_zone = in_iface.and_then(|i| i.zone.clone());
    let is_wan_bogon_strict = ingress_zone
        .as_deref()
        .and_then(|z| zones_by_name.get(z))
        .is_some_and(|z| z.bogons_filter == BogonsFilterMode::Strict);

    // 1. raw_prerouting
    if pkt.ingress_iface == "lo" {
        return make_trace(
            Verdict::Allow,
            DecisionStage::RawPreroutingLoopback,
            pkt,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.dst_port,
            ingress_zone,
            None,
            Some("lo".to_owned()),
            None,
            None,
            None,
            false,
            None,
            "loopback notrack accept",
        );
    }

    if is_loopback_address(pkt.src_ip) || is_loopback_address(pkt.dst_ip) {
        return drop_trace(
            DecisionStage::RawPreroutingAntiSpoof,
            pkt,
            ingress_zone,
            "loopback anti-spoofing drop вне lo",
        );
    }

    let is_vrf_master = in_iface.is_some_and(|i| i.kind == firewall_config::InterfaceKind::VrfMgmt);
    if !is_vrf_master && pkt.src_ip == pkt.dst_ip {
        return drop_trace(
            DecisionStage::RawPreroutingAntiSpoof,
            pkt,
            ingress_zone,
            "LAND attack drop (src_ip == dst_ip)",
        );
    }

    // Аварийный @edl_deny и IP из RevocationOverlay проверяются СТРОГО ДО любых WAN bootstrap-исключений!
    if ip_in_nets(pkt.src_ip, &env.emergency_edl_deny)
        || env
            .revocation_overlay
            .revoked_cidrs
            .iter()
            .any(|c| c.cidr.contains(&pkt.src_ip))
    {
        return drop_trace(
            DecisionStage::RawPreroutingEdlOrRevoke,
            pkt,
            ingress_zone,
            "источник заблокирован в @edl_deny / RevocationOverlay до check_wan_bogons",
        );
    }

    // 2. check_wan_bogons (строго на внешних зонах bogons_filter: strict)
    if is_wan_bogon_strict
        && !wan_bootstrap_return_allowed(pkt, in_iface, &ir.network)
        && is_fullbogon(pkt.src_ip)
    {
        return drop_trace(
            DecisionStage::RawPreroutingWanBogons,
            pkt,
            ingress_zone,
            "отброшен check_wan_bogons (@fullbogons)",
        );
    }

    // 3. nat_prerouting (DNAT / 1:1 / Hairpin DNAT)
    let mut eff_dst = pkt.dst_ip;
    let mut eff_dport = pkt.dst_port;
    let mut dnat_applied = pkt.is_dnat_marked;
    let mut matched_dnat_id: Option<String> = None;

    if !dnat_applied {
        for d in ir.dnat_rules.values() {
            if let Some((new_ip, new_port)) =
                match_dnat_rule(d, pkt, ingress_zone.as_deref(), &ir.network, env)
            {
                eff_dst = new_ip;
                eff_dport = Some(new_port);
                dnat_applied = true;
                matched_dnat_id = Some(d.id.clone());
                break;
            }
        }
        if !dnat_applied {
            for b in &ir.one_to_one_nat {
                if pkt.ingress_iface == b.external_interface && pkt.dst_ip == b.external_ip {
                    eff_dst = b.internal_ip;
                    dnat_applied = true;
                    matched_dnat_id = Some(b.id.clone());
                    break;
                }
            }
        }
    }

    // 4. Определение маршрута (INPUT vs FORWARD, изоляция vrf-mgmt table 250 vs main, routed_nat_pools blackhole)
    let in_vrf_mgmt = in_iface.is_some_and(|i| {
        i.master_vrf.as_deref() == Some("vrf-mgmt")
            || i.kind == firewall_config::InterfaceKind::VrfMgmt
    });

    // Проверка попадания в локальный адрес шлюза (INPUT). Важно: routed_nat_pools НЕ входят в local!
    if is_local_gateway_ip(eff_dst, &ir.network) {
        return evaluate_input(
            ir,
            env,
            pkt,
            eff_dst,
            eff_dport,
            ingress_zone,
            in_vrf_mgmt,
            matched_dnat_id,
        );
    }

    // Неиспользуемые адреса routed_nat_pools закрыты blackhole-маршрутом (IFACE-07)
    if ir
        .network
        .routed_nat_pool_cidrs
        .iter()
        .any(|c| c.contains(&eff_dst))
    {
        return drop_trace(
            DecisionStage::RoutingUnreachableOrBlackhole,
            pkt,
            ingress_zone,
            "назначение в routed_nat_pools без активного DNAT уходит в blackhole",
        );
    }

    // Разрешение выходного интерфейса с учётом изоляции vrf-mgmt (table 250)
    let route_iface_opt = resolve_route_interface(eff_dst, in_vrf_mgmt, &ir.network);
    let Some(egress_iface_name) = route_iface_opt else {
        return drop_trace(
            DecisionStage::RoutingUnreachableOrBlackhole,
            pkt,
            ingress_zone,
            if in_vrf_mgmt {
                "unreachable default в vrf-mgmt (table 250)"
            } else {
                "нет маршрута до получателя"
            },
        );
    };

    let out_iface = ir.network.by_name.get(&egress_iface_name);
    let egress_zone = out_iface.and_then(|i| i.zone.clone());

    // 5. filter_forward
    let mut fwd_trace = evaluate_forward(
        ir,
        env,
        pkt,
        eff_dst,
        eff_dport,
        dnat_applied,
        matched_dnat_id,
        ingress_zone,
        egress_zone,
        egress_iface_name,
        &zones_by_name,
    );

    // 6. nat_postrouting (односегментный Hairpin SNAT строго при iif == oif && dnat_applied)
    if fwd_trace.verdict == Verdict::Allow
        && let Some(ref oif_name) = fwd_trace.egress_interface
    {
        if dnat_applied
            && &pkt.ingress_iface == oif_name
            && let Some(gw_ip) = first_interface_ip(out_iface, eff_dst)
        {
            fwd_trace.translated_src = gw_ip;
            fwd_trace.hairpin_snat_applied = true;
        } else if dnat_applied
            && let Some(dnat_id) = &fwd_trace.matched_dnat_id
            && let Some(dnat) = ir.dnat_rules.get(dnat_id)
            && dnat.hairpin.cross_vlan_snat == CrossVlanHairpinSnat::GatewayIp
            && let Some(gw_ip) = first_interface_ip(out_iface, eff_dst)
        {
            fwd_trace.translated_src = gw_ip;
            fwd_trace.hairpin_snat_applied = true;
        }
    }

    // Проверка OUTPUT для локально сгенерированных пакетов (PATH-02)
    if pkt.ingress_iface == "self" {
        return evaluate_output(ir, pkt, &fwd_trace.egress_interface);
    }

    fwd_trace
}

/// Эталонная оценка локально исходящего трафика устройства (`filter_output`, `PATH-02`).
#[must_use]
pub fn evaluate_output_packet(
    ir: &PolicyIr,
    pkt: &SimulatedPacket,
    egress_iface: &str,
) -> EvaluationTrace {
    evaluate_output(ir, pkt, &Some(egress_iface.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_input(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
    eff_dst: IpAddr,
    eff_dport: Option<u16>,
    ingress_zone: Option<String>,
    in_vrf_mgmt: bool,
    matched_dnat_id: Option<String>,
) -> EvaluationTrace {
    // 2) Ролевой допуск untracked ICMPv6 NDP (135/136) и MLD СТРОГО ДО @vip_input_drop и ДО ct state invalid!
    if pkt.proto == PROTO_ICMPV6 {
        let itype = pkt.icmp_type.unwrap_or(0);
        let icode = pkt.icmp_code.unwrap_or(255);
        if matches!(itype, 135 | 136) && pkt.hoplimit_or_ttl == 255 && icode == 0 {
            return make_trace(
                Verdict::Allow,
                DecisionStage::FilterInputPrologue,
                pkt,
                pkt.src_ip,
                eff_dst,
                eff_dport,
                ingress_zone,
                None,
                None,
                None,
                matched_dnat_id,
                None,
                false,
                None,
                "допуск ICMPv6 NS/NA (hoplimit=255) выше @vip_input_drop",
            );
        }
        if itype == 137 {
            return drop_trace(
                DecisionStage::FilterInputPrologue,
                pkt,
                ingress_zone,
                "безусловный drop ICMPv6 Redirect (137)",
            );
        }
        if itype == 134 {
            let ra_ok = ir
                .network
                .by_name
                .get(&pkt.ingress_iface)
                .is_some_and(|i| i.wan_slaac)
                && pkt.hoplimit_or_ttl == 255
                && icode == 0;
            return make_trace(
                if ra_ok { Verdict::Allow } else { Verdict::Drop },
                DecisionStage::FilterInputPrologue,
                pkt,
                pkt.src_ip,
                eff_dst,
                eff_dport,
                ingress_zone,
                None,
                None,
                None,
                matched_dnat_id,
                None,
                false,
                None,
                if ra_ok {
                    "SLAAC RA на WAN"
                } else {
                    "Rogue RA blocked"
                },
            );
        }
    }

    // 3) @vip_input_drop_v4/v6 для floating_vips с input_policy: drop
    if ip_in_nets(eff_dst, &ir.network.vip_input_drop_ips) {
        return drop_trace(
            DecisionStage::FilterInputPrologue,
            pkt,
            ingress_zone,
            "блокировка L4 INPUT на floating_vip с input_policy: drop",
        );
    }

    if pkt.conn_state == SimulatedConnState::Invalid {
        return drop_trace(
            DecisionStage::FilterInputPrologue,
            pkt,
            ingress_zone,
            "silent drop ct state invalid в filter_input",
        );
    }

    if matches!(
        pkt.conn_state,
        SimulatedConnState::Established | SimulatedConnState::Related
    ) {
        if is_fake_pmtud(pkt) {
            return drop_trace(
                DecisionStage::FilterInputPrologue,
                pkt,
                ingress_zone,
                "отклонён Fake PMTUD ниже минимального MTU",
            );
        }
        return make_trace(
            Verdict::Allow,
            DecisionStage::FilterInputPrologue,
            pkt,
            pkt.src_ip,
            eff_dst,
            eff_dport,
            ingress_zone,
            None,
            None,
            None,
            matched_dnat_id,
            None,
            false,
            None,
            "established,related accept",
        );
    }

    // 6) Раздельный допуск Web Portal и SSH строго в vrf-mgmt (AUTH-05)
    if in_vrf_mgmt
        && pkt.proto == PROTO_TCP
        && let Some(dport) = eff_dport
    {
        let auth = &ir.management_auth;
        let web_port_match = auth.web_portal.enabled
            && (dport == auth.web_portal.port || env.dual_bind_web_ports.contains(&dport));
        if web_port_match
            && (auth.web_portal.allowed_cidrs.is_empty()
                || ip_in_nets(pkt.src_ip, &auth.web_portal.allowed_cidrs))
        {
            return make_trace(
                Verdict::Allow,
                DecisionStage::FilterInputMgmtPortal,
                pkt,
                pkt.src_ip,
                eff_dst,
                eff_dport,
                ingress_zone,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                "vrf-mgmt Web Portal accept",
            );
        }

        let ssh_port_match = auth.ssh.mode != SshMode::Disabled
            && (dport == auth.ssh.port || env.dual_bind_ssh_ports.contains(&dport));
        if ssh_port_match
            && (auth.ssh.allowed_cidrs.is_empty()
                || ip_in_nets(pkt.src_ip, &auth.ssh.allowed_cidrs))
        {
            return make_trace(
                Verdict::Allow,
                DecisionStage::FilterInputMgmtPortal,
                pkt,
                pkt.src_ip,
                eff_dst,
                eff_dport,
                ingress_zone,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                "vrf-mgmt OpenSSH (_fwcli) accept",
            );
        }
    }

    drop_trace(
        DecisionStage::FilterInputDefaultDrop,
        pkt,
        ingress_zone,
        "filter_input policy default drop",
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_forward(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
    eff_dst: IpAddr,
    eff_dport: Option<u16>,
    dnat_applied: bool,
    matched_dnat_id: Option<String>,
    ingress_zone: Option<String>,
    egress_zone: Option<String>,
    egress_iface_name: String,
    zones_by_name: &BTreeMap<&str, &ZoneConfig>,
) -> EvaluationTrace {
    let in_iface = ir.network.by_name.get(&pkt.ingress_iface);
    let out_iface = ir.network.by_name.get(&egress_iface_name);

    // Стадия 0: запрет транзита link-local, broadcast, multicast и строгие bogons
    if is_link_local_or_multicast_or_broadcast(pkt.src_ip)
        || is_link_local_or_multicast_or_broadcast(eff_dst)
    {
        return drop_trace(
            DecisionStage::FilterForwardStage0Prologue,
            pkt,
            ingress_zone,
            "запрещён транзит link-local / multicast / broadcast",
        );
    }

    let in_strict_wan = ingress_zone
        .as_deref()
        .and_then(|z| zones_by_name.get(z))
        .is_some_and(|z| z.bogons_filter == BogonsFilterMode::Strict);
    let out_strict_wan = egress_zone
        .as_deref()
        .and_then(|z| zones_by_name.get(z))
        .is_some_and(|z| z.bogons_filter == BogonsFilterMode::Strict);

    if (in_strict_wan && is_fullbogon(pkt.src_ip)) || (out_strict_wan && is_fullbogon(eff_dst)) {
        return drop_trace(
            DecisionStage::FilterForwardStage0Prologue,
            pkt,
            ingress_zone,
            "отброшен транзит с/на fullbogons через строгий WAN",
        );
    }

    // Блокировка новых исходящих на динамическом DHCP/PPPoE WAN, если @iface_addr_<wan> пуст (IFACE-02)
    if pkt.conn_state == SimulatedConnState::New
        && let Some(oi) = out_iface
        && oi.dhcp4_client
        && oi.node_addresses.is_empty()
        && env
            .dynamic_iface_ips
            .get(&oi.name)
            .is_none_or(Vec::is_empty)
    {
        return drop_trace(
            DecisionStage::FilterForwardStage0Prologue,
            pkt,
            ingress_zone,
            "fail-closed: динамический WAN интерфейс ещё не получил IP (@iface_addr пуст)",
        );
    }

    // Стадия 2: ct state invalid -> silent drop
    if pkt.conn_state == SimulatedConnState::Invalid {
        return drop_trace(
            DecisionStage::FilterForwardInvalid,
            pkt,
            ingress_zone,
            "silent drop ct state invalid (защита от TCP Middlebox Reflection)",
        );
    }

    // Стадия 3: Pre-established отзыв по RevocationOverlay и 128-бит CtRuleLabel (СТРОГО ДО Established!)
    if let (Some(uid), Some(rule_gen)) = (pkt.ct_rule_uid, pkt.ct_rule_gen) {
        let lbl = CtRuleLabel::new(uid, rule_gen);
        if env.revoked_ct_labels.contains(&lbl) {
            return drop_trace(
                DecisionStage::FilterForwardRevocationOrLabel,
                pkt,
                ingress_zone,
                "сессия мгновенно оборвана по @revoked_rule_gens (ct label)",
            );
        }
    }

    // Стадия 4: ct state established,related
    if matches!(
        pkt.conn_state,
        SimulatedConnState::Established | SimulatedConnState::Related
    ) {
        if is_fake_pmtud(pkt) {
            return drop_trace(
                DecisionStage::FilterForwardEstablished,
                pkt,
                ingress_zone,
                "отклонён транзитный Fake PMTUD",
            );
        }
        if matches!(pkt.proto, PROTO_ICMP | PROTO_ICMPV6)
            && matches!(pkt.icmp_type, Some(0 | 8 | 128 | 129))
            && pkt.icmp_payload_len > 128
        {
            return drop_trace(
                DecisionStage::FilterForwardEstablished,
                pkt,
                ingress_zone,
                "превышен лимит ICMP Echo payload > 128 Б",
            );
        }
        let clamped_mss = compute_clamped_mss(pkt, in_iface, out_iface);
        return make_trace(
            Verdict::Allow,
            DecisionStage::FilterForwardEstablished,
            pkt,
            pkt.src_ip,
            eff_dst,
            eff_dport,
            ingress_zone,
            egress_zone,
            Some(egress_iface_name),
            None,
            matched_dnat_id,
            pkt.ct_rule_uid
                .zip(pkt.ct_rule_gen)
                .map(|(u, g)| CtRuleLabel::new(u, g)),
            false,
            clamped_mss,
            "ct state established,related accept",
        );
    }

    // Стадия 5: ct state new — first-match по скомпилированным правилам FORWARD
    let (Some(in_z), Some(out_z)) = (ingress_zone.as_deref(), egress_zone.as_deref()) else {
        return drop_trace(
            DecisionStage::FilterForwardDefaultDrop,
            pkt,
            ingress_zone,
            "интерфейс без зоны доверия",
        );
    };

    let pkt_family = match (pkt.src_ip, eff_dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => AddressFamily::Ipv4,
        (IpAddr::V6(_), IpAddr::V6(_)) => AddressFamily::Ipv6,
        _ => {
            return drop_trace(
                DecisionStage::FilterForwardStage0Prologue,
                pkt,
                ingress_zone,
                "несогласованные семейства IPv4/IPv6",
            );
        }
    };

    for rule in &ir.rules {
        if rule.chain != RuleChain::Forward || !rule.schedule_active || rule.family != pkt_family {
            continue;
        }
        if rule.ingress_zone != in_z || rule.egress_zone != out_z {
            continue;
        }
        if let Some(req_iif) = &rule.ingress_interface
            && req_iif != &pkt.ingress_iface
        {
            continue;
        }
        if let Some(req_oif) = &rule.egress_interface
            && req_oif != &egress_iface_name
        {
            continue;
        }

        // Разграничение nat_mode: dnat (4 условия!) vs routed (ct status !dnat)
        match rule.nat_mode {
            NatMode::Routed => {
                if dnat_applied {
                    continue;
                }
            }
            NatMode::Dnat => {
                if !dnat_applied {
                    continue;
                }
                let Some(ref expected_dnat) = rule.dnat_ref else {
                    continue;
                };
                if matched_dnat_id.as_deref() != Some(expected_dnat.as_str()) {
                    continue;
                }
                if let Some(dnat_cfg) = ir.dnat_rules.get(expected_dnat)
                    && (eff_dst != dnat_cfg.translate_to
                        || eff_dport != Some(dnat_cfg.translate_port))
                {
                    continue;
                }
            }
        }

        if !match_endpoint(&rule.source, pkt.src_ip, ir) {
            continue;
        }
        if !match_endpoint(&rule.destination, eff_dst, ir) {
            continue;
        }
        if let Some(suffix) = rule.destination_ipv6_suffix {
            match eff_dst {
                IpAddr::V6(v6) => {
                    let mask = u128::from(suffix);
                    if (u128::from(v6) & 0xFFFF_FFFF_FFFF_FFFF) != (mask & 0xFFFF_FFFF_FFFF_FFFF) {
                        continue;
                    }
                }
                IpAddr::V4(_) => continue,
            }
        }
        if let Some(proto) = rule.protocol
            && l4_proto_to_iana(proto) != pkt.proto
        {
            continue;
        }
        if !rule.destination_ports.is_empty() {
            let Some(dp) = eff_dport else {
                continue;
            };
            if !rule.destination_ports.iter().any(|pr| pr.contains(dp)) {
                continue;
            }
        }

        // Совпадение first-match найдено!
        let verdict = match rule.action {
            RuleAction::Allow => Verdict::Allow,
            RuleAction::Deny | RuleAction::Drop => Verdict::Drop,
            RuleAction::Reject => Verdict::Reject,
        };
        let clamped_mss = if verdict == Verdict::Allow {
            compute_clamped_mss(pkt, in_iface, out_iface)
        } else {
            None
        };

        return make_trace(
            verdict,
            DecisionStage::FilterForwardRuleMatch,
            pkt,
            pkt.src_ip,
            eff_dst,
            eff_dport,
            ingress_zone,
            egress_zone,
            Some(egress_iface_name),
            Some(rule.id.clone()),
            matched_dnat_id,
            if verdict == Verdict::Allow {
                Some(rule.ct_label)
            } else {
                None
            },
            false,
            clamped_mss,
            format!("first-match rule '{}'", rule.id),
        );
    }

    // Если включён default_intra_zone_deny и не сработало явное правило — всё равно default drop!
    let reason = if in_z == out_z {
        "отброшен внутризонный трафик (default_intra_zone: deny)"
    } else {
        "filter_forward policy default drop"
    };
    drop_trace(
        DecisionStage::FilterForwardDefaultDrop,
        pkt,
        ingress_zone,
        reason,
    )
}

fn evaluate_output(
    ir: &PolicyIr,
    pkt: &SimulatedPacket,
    egress_iface: &Option<String>,
) -> EvaluationTrace {
    let out_name = egress_iface.as_deref().unwrap_or("");
    if out_name == "lo" {
        return make_trace(
            Verdict::Allow,
            DecisionStage::FilterOutputPrologue,
            pkt,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.dst_port,
            None,
            None,
            Some("lo".to_owned()),
            None,
            None,
            None,
            false,
            None,
            "oif lo accept",
        );
    }

    let out_iface = ir.network.by_name.get(out_name);
    let out_zone_role = out_iface
        .and_then(|i| i.zone.as_deref())
        .and_then(|z| ir.zones.iter().find(|zc| zc.name == z))
        .map(|zc| zc.role);

    if pkt.proto == PROTO_ICMPV6 {
        let itype = pkt.icmp_type.unwrap_or(0);
        // PATH-02: nd-router-advert (134) разрешён СТРОГО на объявленные внутренние @ipv6_ra_server_ifaces и запрещён на WAN!
        if itype == 134 {
            let allowed = out_iface.is_some_and(|i| i.ipv6_ra_server)
                && !matches!(
                    out_zone_role,
                    Some(ZoneRole::External | ZoneRole::ExternalDedicated)
                );
            return make_trace(
                if allowed {
                    Verdict::Allow
                } else {
                    Verdict::Drop
                },
                DecisionStage::FilterOutputPrologue,
                pkt,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.dst_port,
                None,
                out_iface.and_then(|i| i.zone.clone()),
                egress_iface.clone(),
                None,
                None,
                None,
                false,
                None,
                if allowed {
                    "разрешён RA в LAN"
                } else {
                    "запрещён исходящий Rogue RA на WAN (PATH-02)"
                },
            );
        }
    }

    if matches!(
        pkt.conn_state,
        SimulatedConnState::Established | SimulatedConnState::Related
    ) {
        return make_trace(
            Verdict::Allow,
            DecisionStage::FilterOutputPrologue,
            pkt,
            pkt.src_ip,
            pkt.dst_ip,
            pkt.dst_port,
            None,
            out_iface.and_then(|i| i.zone.clone()),
            egress_iface.clone(),
            None,
            None,
            None,
            false,
            None,
            "filter_output established accept",
        );
    }

    let out_zone = out_iface.and_then(|i| i.zone.as_deref()).unwrap_or("");
    for r in &ir.rules {
        if r.chain == RuleChain::Output && r.schedule_active && r.egress_zone == out_zone {
            let verdict = match r.action {
                RuleAction::Allow => Verdict::Allow,
                RuleAction::Deny | RuleAction::Drop => Verdict::Drop,
                RuleAction::Reject => Verdict::Reject,
            };
            return make_trace(
                verdict,
                DecisionStage::FilterOutputRuleMatch,
                pkt,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.dst_port,
                None,
                Some(out_zone.to_owned()),
                egress_iface.clone(),
                Some(r.id.clone()),
                None,
                Some(r.ct_label),
                false,
                None,
                format!("output rule '{}'", r.id),
            );
        }
    }

    drop_trace(
        DecisionStage::FilterOutputDefaultDrop,
        pkt,
        None,
        "filter_output default drop",
    )
}

fn match_dnat_rule(
    d: &firewall_config::DnatRuleConfig,
    pkt: &SimulatedPacket,
    ingress_zone: Option<&str>,
    net: &CompiledNetwork,
    env: &RuntimeEvaluationEnv,
) -> Option<(IpAddr, u16)> {
    let zone_match = ingress_zone == Some(d.ingress_zone.as_str())
        || ingress_zone.is_some_and(|z| d.hairpin.zones.iter().any(|hz| hz == z));
    if !zone_match {
        return None;
    }
    if let Some(req_iif) = &d.ingress_interface
        && ingress_zone == Some(d.ingress_zone.as_str())
        && req_iif != &pkt.ingress_iface
    {
        return None;
    }
    if l4_proto_to_iana(d.protocol) != pkt.proto || pkt.dst_port != Some(d.original_port) {
        return None;
    }

    let dst_matches = match &d.original_destination {
        ExternalDestSelector::Cidr(c) => c.contains(&pkt.dst_ip),
        ExternalDestSelector::InterfaceIp(ifname) => {
            let static_ok = net.by_name.get(ifname).is_some_and(|i| {
                i.node_addresses.iter().any(|a| a.addr() == pkt.dst_ip)
                    || i.floating_vips
                        .iter()
                        .any(|v| v.address.addr() == pkt.dst_ip)
            });
            let dyn_ok = env
                .dynamic_iface_ips
                .get(ifname)
                .is_some_and(|ips| ips.contains(&pkt.dst_ip));
            static_ok || dyn_ok
        }
    };

    if dst_matches {
        Some((d.translate_to, d.translate_port))
    } else {
        None
    }
}

fn wan_bootstrap_return_allowed(
    pkt: &SimulatedPacket,
    in_iface: Option<&policy_ir::CompiledInterface>,
    net: &CompiledNetwork,
) -> bool {
    // 1) DHCPv4: строго на @dhcp4_client_ifaces И только при fib daddr type { local, broadcast }!
    if in_iface.is_some_and(|i| i.dhcp4_client)
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(67)
        && pkt.dst_port == Some(68)
        && (pkt.dst_ip == IpAddr::V4(Ipv4Addr::BROADCAST) || is_local_gateway_ip(pkt.dst_ip, net))
    {
        return true;
    }
    // 2) ICMPv6 NDP (135/136) или SLAAC RA (134 на @wan_slaac_ifaces) при hoplimit == 255
    if pkt.proto == PROTO_ICMPV6 && pkt.hoplimit_or_ttl == 255 && pkt.icmp_code == Some(0) {
        match pkt.icmp_type {
            Some(135 | 136) => return true,
            Some(134) if in_iface.is_some_and(|i| i.wan_slaac) => return true,
            _ => {}
        }
    }
    false
}

fn is_local_gateway_ip(ip: IpAddr, net: &CompiledNetwork) -> bool {
    net.ordered_interfaces.iter().any(|i| {
        i.node_addresses.iter().any(|a| a.addr() == ip)
            || i.floating_vips.iter().any(|v| v.address.addr() == ip)
    })
}

fn resolve_route_interface(
    dst: IpAddr,
    in_vrf_mgmt: bool,
    net: &CompiledNetwork,
) -> Option<String> {
    if in_vrf_mgmt {
        // В vrf-mgmt (table 250) допустимы только интерфейсы/маршруты внутри vrf-mgmt; иначе unreachable default!
        for iface in &net.ordered_interfaces {
            if iface.master_vrf.as_deref() == Some("vrf-mgmt")
                && (iface.node_addresses.iter().any(|a| a.contains(&dst))
                    || iface.floating_vips.iter().any(|v| v.address.contains(&dst)))
            {
                return Some(iface.name.clone());
            }
        }
        return best_route_in_table(dst, 250, net);
    }

    for iface in &net.ordered_interfaces {
        if iface.untagged_trunk || iface.master_vrf.as_deref() == Some("vrf-mgmt") {
            continue;
        }
        if iface.node_addresses.iter().any(|a| a.contains(&dst))
            || iface.floating_vips.iter().any(|v| v.address.contains(&dst))
        {
            return Some(iface.name.clone());
        }
    }
    best_route_in_table(dst, 254, net)
}

fn best_route_in_table(dst: IpAddr, table_id: u32, net: &CompiledNetwork) -> Option<String> {
    let mut best: Option<(u8, u32, bool, Option<String>)> = None;
    for r in &net.routes {
        if r.table_id != table_id || !r.destination.contains(&dst) {
            continue;
        }
        let plen = r.destination.prefix_len();
        let replace = match &best {
            None => true,
            Some((bp, bm, _, _)) => plen > *bp || (plen == *bp && r.metric < *bm),
        };
        if replace {
            best = Some((plen, r.metric, r.is_blackhole, r.interface.clone()));
        }
    }
    match best {
        Some((_, _, true, _)) => None,
        Some((_, _, false, iface)) => iface,
        None => None,
    }
}

fn match_endpoint(ep: &EndpointMatch, ip: IpAddr, ir: &PolicyIr) -> bool {
    match ep {
        EndpointMatch::Any => true,
        EndpointMatch::Cidr(c) => c.contains(&ip),
        EndpointMatch::ObjectRef(id) => ir
            .objects
            .address_sets
            .get(id)
            .is_some_and(|s| s.contains_ip(ip)),
        EndpointMatch::NegatedObjectRef(id) => !ir
            .objects
            .address_sets
            .get(id)
            .is_some_and(|s| s.contains_ip(ip)),
    }
}

fn compute_clamped_mss(
    pkt: &SimulatedPacket,
    in_iface: Option<&policy_ir::CompiledInterface>,
    out_iface: Option<&policy_ir::CompiledInterface>,
) -> Option<u16> {
    let flags = pkt.tcp_flags?;
    if !flags.is_syn_without_rst() {
        return pkt.tcp_mss;
    }
    let mtu = match (in_iface, out_iface) {
        (Some(i), Some(o)) => i.mtu.min(o.mtu),
        (Some(i), None) => i.mtu,
        (None, Some(o)) => o.mtu,
        (None, None) => 1500,
    };
    clamp_tcp_mss(pkt.tcp_mss, mtu, pkt.src_ip.is_ipv6())
}

fn first_interface_ip(
    iface: Option<&policy_ir::CompiledInterface>,
    match_family: IpAddr,
) -> Option<IpAddr> {
    let iface = iface?;
    iface
        .node_addresses
        .iter()
        .map(|n| n.addr())
        .chain(iface.floating_vips.iter().map(|v| v.address.addr()))
        .find(|&a| a.is_ipv4() == match_family.is_ipv4())
}

fn is_fake_pmtud(pkt: &SimulatedPacket) -> bool {
    match (pkt.proto, pkt.icmp_type, pkt.icmp_code, pkt.pmtud_mtu) {
        (PROTO_ICMP, Some(3), Some(4), Some(mtu)) => mtu < 576,
        (PROTO_ICMPV6, Some(2), _, Some(mtu)) => mtu < 1280,
        _ => false,
    }
}

fn is_loopback_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => is_v6_loopback_or_v4_mapped(v6),
    }
}

fn is_link_local_or_multicast_or_broadcast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_multicast() || v6.is_unicast_link_local() || v6 == Ipv6Addr::UNSPECIFIED
        }
    }
}

fn is_fullbogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.to_ipv4_mapped().is_some()
        }
    }
}

fn ip_in_nets(ip: IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|n| n.contains(&ip))
}

const fn l4_proto_to_iana(p: L4Proto) -> u8 {
    match p {
        L4Proto::Tcp => PROTO_TCP,
        L4Proto::Udp => PROTO_UDP,
        L4Proto::Sctp => PROTO_SCTP,
        L4Proto::Icmp => PROTO_ICMP,
        L4Proto::Icmpv6 => PROTO_ICMPV6,
        L4Proto::Gre => 47,
        L4Proto::Esp => 50,
        L4Proto::Ah => 51,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_trace(
    verdict: Verdict,
    stage: DecisionStage,
    pkt: &SimulatedPacket,
    translated_src: IpAddr,
    translated_dst: IpAddr,
    translated_dst_port: Option<u16>,
    ingress_zone: Option<String>,
    egress_zone: Option<String>,
    egress_interface: Option<String>,
    matched_rule_id: Option<String>,
    matched_dnat_id: Option<String>,
    assigned_ct_label: Option<CtRuleLabel>,
    hairpin_snat_applied: bool,
    clamped_tcp_mss: Option<u16>,
    reason: impl Into<String>,
) -> EvaluationTrace {
    EvaluationTrace {
        verdict,
        stage,
        matched_rule_id,
        matched_dnat_id,
        assigned_ct_label,
        ingress_zone,
        egress_zone,
        egress_interface,
        original_src: pkt.src_ip,
        original_dst: pkt.dst_ip,
        translated_src,
        translated_dst,
        original_dst_port: pkt.dst_port,
        translated_dst_port,
        hairpin_snat_applied,
        clamped_tcp_mss,
        reason: reason.into(),
    }
}

fn drop_trace(
    stage: DecisionStage,
    pkt: &SimulatedPacket,
    ingress_zone: Option<String>,
    reason: impl Into<String>,
) -> EvaluationTrace {
    make_trace(
        Verdict::Drop,
        stage,
        pkt,
        pkt.src_ip,
        pkt.dst_ip,
        pkt.dst_port,
        ingress_zone,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        reason,
    )
}
