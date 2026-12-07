//! Независимый эталонный интерпретатор полного тракта пакета (`raw -> nat -> fib -> filter -> postrouting`),
//! строго синхронизированный с компилятором `firewall-netlink::nft_compiler`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use firewall_config::{
    AddressFamily, BogonsFilterMode, CrossVlanHairpinSnat, EndpointMatch, ExternalDestSelector,
    L4Proto, NatMode, RevocationOverlayV1, RuleAction, RuleChain, SshMode, ZoneConfig, ZoneRole,
};
use ipnet::IpNet;
use packet_core::{
    PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP, SimulatedConnState,
    SimulatedPacket, clamp_tcp_mss,
};
use policy_ir::{CompiledNetwork, CompiledRule, CtRuleLabel, IpIntervalSet, PolicyIr};
use serde::{Deserialize, Serialize};

/// Предкомпилированный индекс интервалов (`O(log N)`) для ускорения `evaluate_packet`
/// и массовых прогонов `Canary` при больших списках EDL/Posture (до 250 тыс. префиксов).
#[derive(Clone, Debug, Default)]
pub struct CompiledPolicyIndex {
    pub edl_and_revoked: IpIntervalSet,
    pub posture_quarantine: IpIntervalSet,
    pub posture_remediation: IpIntervalSet,
    pub vip_input_drop: IpIntervalSet,
}

impl CompiledPolicyIndex {
    /// Строит `O(log N)` интервальные индексы для `(ir, env)` за один проход `O(N log N)`.
    #[must_use]
    pub fn build(ir: &PolicyIr, env: &RuntimeEvaluationEnv) -> Self {
        let edl_iter = env.emergency_edl_deny.iter().chain(
            env.revocation_overlay
                .revoked_cidrs
                .iter()
                .filter(|entry| match (env.now_unix, entry.expires_at_unix) {
                    (Some(now), Some(exp)) => exp > now,
                    _ => true,
                })
                .map(|entry| &entry.cidr),
        );
        let rem_iter = env
            .posture_remediation_allowlist
            .iter()
            .chain(ir.xdr_posture.remediation_allowlist.iter());
        Self {
            edl_and_revoked: IpIntervalSet::from_ip_nets(edl_iter),
            posture_quarantine: IpIntervalSet::from_ip_nets(&env.posture_quarantine),
            posture_remediation: IpIntervalSet::from_ip_nets(rem_iter),
            vip_input_drop: IpIntervalSet::from_ip_nets(&ir.network.vip_input_drop_ips),
        }
    }
}

fn is_edl_blocked(
    env: &RuntimeEvaluationEnv,
    index: Option<&CompiledPolicyIndex>,
    ip: IpAddr,
) -> bool {
    match index {
        Some(idx) => idx.edl_and_revoked.contains(ip),
        None => env.is_ip_edl_blocked(ip),
    }
}

fn is_posture_quarantined(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    index: Option<&CompiledPolicyIndex>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> bool {
    match index {
        Some(idx) => {
            idx.posture_quarantine.contains(src_ip) && !idx.posture_remediation.contains(dst_ip)
        }
        None => {
            ip_in_nets(src_ip, &env.posture_quarantine)
                && !ip_in_nets(dst_ip, &env.posture_remediation_allowlist)
                && !ip_in_nets(dst_ip, &ir.xdr_posture.remediation_allowlist)
        }
    }
}

fn is_vip_input_drop(ir: &PolicyIr, index: Option<&CompiledPolicyIndex>, ip: IpAddr) -> bool {
    match index {
        Some(idx) => idx.vip_input_drop.contains(ip),
        None => ip_in_nets(ip, &ir.network.vip_input_drop_ips),
    }
}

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
    /// Текущее время Unix (сек) для проверки `expires_at_unix` в `RevocationOverlayV1`.
    pub now_unix: Option<u64>,
    /// Карантинные хосты (`@posture_quarantine` из `Signed Posture Feed`).
    pub posture_quarantine: Vec<IpNet>,
    /// Разрешённые цели восстановления для карантинных хостов (`Remediation Allowlist`).
    pub posture_remediation_allowlist: Vec<IpNet>,
    /// Недоступные Multi-WAN шлюзы (по `mark_id`), исключаемые при выборе PBR-цели.
    pub down_wan_marks: BTreeSet<u8>,
}

impl RuntimeEvaluationEnv {
    fn is_ip_edl_blocked(&self, ip: IpAddr) -> bool {
        if ip_in_nets(ip, &self.emergency_edl_deny) {
            return true;
        }
        self.revocation_overlay.revoked_cidrs.iter().any(|entry| {
            let not_expired = match (self.now_unix, entry.expires_at_unix) {
                (Some(now), Some(exp)) => exp > now,
                _ => true,
            };
            not_expired && entry.cidr.contains(&ip)
        })
    }

    fn is_ct_label_revoked(&self, uid: u32, rgen: u32) -> bool {
        self.revoked_ct_labels
            .contains(&CtRuleLabel::new(uid, rgen))
            || self.revocation_overlay.is_ct_label_revoked(uid, rgen)
    }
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
    FilterInputRuleMatch,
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
    /// Назначенный Multi-WAN PBR `wan_mark_id` (`1..=250` или `0xFE` blackhole).
    #[serde(default)]
    pub assigned_wan_mark: Option<u8>,
    /// Назначенные биты IPS в `ct mark` (`0x0400`/`0x0800`/`0x2000`).
    #[serde(default)]
    pub assigned_ips_mark: u32,
    /// Назначенный класс QoS (`qos_class_id`).
    #[serde(default)]
    pub assigned_qos_class: Option<u8>,
    /// P2 Multi-Tenant VRF-Lite: назначенная зона conntrack (`@vrf_iface_to_zone`, `0` = default VRF).
    #[serde(default)]
    pub assigned_ct_zone: u16,
    pub reason: String,
}

/// Входной L2-кадр для эталонной проверки `P2 table bridge firewall` (`IFACE-05`, `L2-01..05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulatedBridgeFrame {
    pub bridge: String,
    pub ingress_port: String,
    pub egress_port: Option<String>,
    pub src_mac: [u8; 6],
    pub ethertype: u16,
    pub vlan_id: Option<u16>,
    pub is_ipv6_fragment: bool,
    pub icmpv6_type: Option<u8>,
    pub udp_ports: Option<(u16, u16)>,
    pub arp_sender_mac: Option<[u8; 6]>,
    pub arp_sender_ip: Option<Ipv4Addr>,
    pub src_ipv6: Option<Ipv6Addr>,
}

/// Решение эталонного L2-симулятора `table bridge firewall`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeDecision {
    pub verdict: Verdict,
    pub reason: String,
    pub snoop_to_nflog: bool,
}

/// Эталонно проверяет L2-кадр против `PolicyIr::bridge_profiles` (строго без `br_netfilter`).
#[must_use]
pub fn evaluate_bridge_frame(
    ir: &PolicyIr,
    frame: &SimulatedBridgeFrame,
    dynamic_dai_bindings: &BTreeSet<(String, [u8; 6], IpAddr)>,
) -> BridgeDecision {
    let Some(bp) = ir.bridge_profiles.iter().find(|b| b.bridge == frame.bridge) else {
        return BridgeDecision {
            verdict: Verdict::Drop,
            reason: format!("профиль моста '{}' не найден", frame.bridge),
            snoop_to_nflog: false,
        };
    };

    // Правило №1 (`IFACE-05`, RFC 6980 / RFC 7113): безусловный отброс IPv6-фрагментов на L2!
    if bp.drop_ipv6_fragments_in_bridge && frame.ethertype == 0x86DD && frame.is_ipv6_fragment {
        return BridgeDecision {
            verdict: Verdict::Drop,
            reason: "table bridge: безусловный сброс IPv6-фрагмента (RFC 6980/7113)".to_owned(),
            snoop_to_nflog: false,
        };
    }

    let in_port = bp.ports.iter().find(|p| p.name == frame.ingress_port);
    let out_port = frame
        .egress_port
        .as_deref()
        .and_then(|ep| bp.ports.iter().find(|p| p.name == ep));

    // Ядерная изоляция портов (`port_isolation` / PVLAN)
    if let (Some(ip), Some(op)) = (in_port, out_port)
        && ip.port_isolation
        && op.port_isolation
        && ip.name != op.name
    {
        return BridgeDecision {
            verdict: Verdict::Drop,
            reason: "port_isolation: запрещён трафик между изолированными access-портами"
                .to_owned(),
            snoop_to_nflog: false,
        };
    }

    let Some(port) = in_port else {
        return BridgeDecision {
            verdict: Verdict::Allow,
            reason: "порт не ограничен политикой моста".to_owned(),
            snoop_to_nflog: false,
        };
    };

    // IPv6 RA Guard (`mitm6`): nd-router-advert (134) / nd-redirect (137)
    if port.ra_guard
        && !port.trusted_ra
        && frame.ethertype == 0x86DD
        && matches!(frame.icmpv6_type, Some(134 | 137))
    {
        return BridgeDecision {
            verdict: Verdict::Drop,
            reason: "IPv6 RA Guard: сброс Rogue RA/Redirect с untrusted-порта".to_owned(),
            snoop_to_nflog: false,
        };
    }

    // DHCPv4 (UDP 67->68) / DHCPv6 (UDP 547->546) Snooping & Guard
    let is_dhcp_server_reply = matches!(frame.udp_ports, Some((67, 68) | (547, 546)));
    if is_dhcp_server_reply {
        if port.trusted_dhcp {
            return BridgeDecision {
                verdict: Verdict::Allow,
                reason: "DHCP Snooping: ответ с trusted_dhcp отправлен в nflog и пропущен"
                    .to_owned(),
                snoop_to_nflog: true,
            };
        }
        if port.dhcp_snooping {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: "L2_ROGUE_DHCP: сброс ответа DHCP/DHCPv6 сервера с untrusted-порта"
                    .to_owned(),
                snoop_to_nflog: false,
            };
        }
    }

    // DAI (Dynamic ARP Inspection) + проверка sha == ether saddr (`L2-01`)
    if port.dai && !port.trusted_dhcp && frame.ethertype == 0x0806 {
        let Some(sha) = frame.arp_sender_mac else {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: "DAI: отсутствует ARP sender MAC".to_owned(),
                snoop_to_nflog: false,
            };
        };
        if sha != frame.src_mac {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: "DAI: arp saddr ether != ether saddr".to_owned(),
                snoop_to_nflog: false,
            };
        }
        let Some(spa) = frame.arp_sender_ip else {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: "DAI: отсутствует ARP sender IP".to_owned(),
                snoop_to_nflog: false,
            };
        };
        let ip_addr = IpAddr::V4(spa);
        let static_match = bp.static_bindings.iter().any(|b| {
            b.port == frame.ingress_port
                && b.ip == ip_addr
                && policy_ir::parse_mac_str(&b.mac) == Some(frame.src_mac)
        });
        let dyn_match =
            dynamic_dai_bindings.contains(&(frame.ingress_port.clone(), frame.src_mac, ip_addr));
        if !static_match && !dyn_match {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: format!(
                    "DAI: ARP от ({}, {spa}) не найден в таблице привязок",
                    frame.ingress_port
                ),
                snoop_to_nflog: false,
            };
        }
    }

    // NDP Inspection (nd-neighbor-advert = 136)
    if port.ndp_inspection
        && !port.trusted_ra
        && frame.ethertype == 0x86DD
        && frame.icmpv6_type == Some(136)
        && let Some(src6) = frame.src_ipv6
    {
        let ip_addr = IpAddr::V6(src6);
        let static_match = bp.static_bindings.iter().any(|b| {
            b.port == frame.ingress_port
                && b.ip == ip_addr
                && policy_ir::parse_mac_str(&b.mac) == Some(frame.src_mac)
        });
        let dyn_match =
            dynamic_dai_bindings.contains(&(frame.ingress_port.clone(), frame.src_mac, ip_addr));
        if !static_match && !dyn_match {
            return BridgeDecision {
                verdict: Verdict::Drop,
                reason: format!(
                    "NDP Inspection: NA от ({}, {src6}) не найден в таблице привязок",
                    frame.ingress_port
                ),
                snoop_to_nflog: false,
            };
        }
    }

    BridgeDecision {
        verdict: Verdict::Allow,
        reason: "table bridge: кадр прошёл L2 First-Hop Security".to_owned(),
        snoop_to_nflog: false,
    }
}

/// Эталонно прогоняет пакет `pkt` через скомпилированный `PolicyIr` и среду `env`.
#[must_use]
pub fn evaluate_packet(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
) -> EvaluationTrace {
    let total_dynamic_cidrs = env.emergency_edl_deny.len()
        + env.revocation_overlay.revoked_cidrs.len()
        + env.posture_quarantine.len();
    if total_dynamic_cidrs > 32 {
        let idx = CompiledPolicyIndex::build(ir, env);
        return evaluate_packet_indexed(ir, env, &idx, pkt);
    }
    let mut trace = evaluate_packet_inner(ir, env, None, pkt);
    if let Some(&ct_zone) = ir.vrf_iface_to_zone.get(&pkt.ingress_iface) {
        trace.assigned_ct_zone = ct_zone;
    } else if let Some(ref vrf) = pkt.vrf_name
        && let Some(&ct_zone) = ir.vrf_iface_to_zone.get(vrf)
    {
        trace.assigned_ct_zone = ct_zone;
    }
    trace
}

/// Эталонно прогоняет пакет `pkt` с переиспользованием `O(log N)` индекса `CompiledPolicyIndex`.
#[must_use]
pub fn evaluate_packet_indexed(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    index: &CompiledPolicyIndex,
    pkt: &SimulatedPacket,
) -> EvaluationTrace {
    let mut trace = evaluate_packet_inner(ir, env, Some(index), pkt);
    if let Some(&ct_zone) = ir.vrf_iface_to_zone.get(&pkt.ingress_iface) {
        trace.assigned_ct_zone = ct_zone;
    } else if let Some(ref vrf) = pkt.vrf_name
        && let Some(&ct_zone) = ir.vrf_iface_to_zone.get(vrf)
    {
        trace.assigned_ct_zone = ct_zone;
    }
    trace
}

fn evaluate_packet_inner(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    index: Option<&CompiledPolicyIndex>,
    pkt: &SimulatedPacket,
) -> EvaluationTrace {
    // Локально сгенерированный трафик самого устройства сразу идёт по тракту OUTPUT (PATH-02),
    // минуя raw_prerouting и filter_forward!
    if pkt.ingress_iface == "self" {
        if pkt.dst_ip.is_loopback() || is_local_gateway_ip(pkt.dst_ip, &ir.network) {
            return evaluate_output(ir, env, index, pkt, &Some("lo".to_owned()));
        }
        let mgmt_vrf = resolve_mgmt_vrf_info(ir);
        let in_vrf = pkt.vrf_name.as_deref() == mgmt_vrf.as_ref().map(|(n, _)| n.as_str());
        let vrf_iface = pkt
            .vrf_name
            .as_deref()
            .and_then(|v| ir.network.by_name.get(v));
        let oif = resolve_route_interface(pkt.dst_ip, vrf_iface, in_vrf, mgmt_vrf.as_ref(), ir);
        return evaluate_output(ir, env, index, pkt, &oif);
    }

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

    let is_vrf_master = in_iface.is_some_and(|i| {
        matches!(
            i.kind,
            firewall_config::InterfaceKind::VrfMgmt
                | firewall_config::InterfaceKind::VrfTelemetry
                | firewall_config::InterfaceKind::VrfTenant
        )
    });
    let is_vrf_member = is_vrf_master || in_iface.is_some_and(|i| i.master_vrf.is_some());
    if !is_vrf_master && pkt.src_ip == pkt.dst_ip {
        return drop_trace(
            DecisionStage::RawPreroutingAntiSpoof,
            pkt,
            ingress_zone,
            "LAND attack drop (src_ip == dst_ip)",
        );
    }

    if is_fake_pmtud(pkt) {
        return drop_trace(
            DecisionStage::RawPreroutingAntiSpoof,
            pkt,
            ingress_zone,
            "Fake PMTUD drop в raw_prerouting",
        );
    }

    // Аварийный @edl_deny и IP из RevocationOverlay проверяются по src И dst СТРОГО ДО check_wan_bogons!
    if is_edl_blocked(env, index, pkt.src_ip) || is_edl_blocked(env, index, pkt.dst_ip) {
        return drop_trace(
            DecisionStage::RawPreroutingEdlOrRevoke,
            pkt,
            ingress_zone,
            "источник или назначение заблокированы в @edl_deny / RevocationOverlay до check_wan_bogons",
        );
    }

    // Continuous Device Posture Gate (`@posture_quarantine`): оставляем только Remediation Allowlist
    if is_posture_quarantined(ir, env, index, pkt.src_ip, pkt.dst_ip) {
        return drop_trace(
            DecisionStage::RawPreroutingEdlOrRevoke,
            pkt,
            ingress_zone,
            "хост в @posture_quarantine: доступ разрешён только к Remediation Allowlist",
        );
    }

    // Антиспуфинг локальных адресов шлюза вне lo (зеркало `fib saddr type == RTN_LOCAL`)
    if !is_vrf_member && is_local_gateway_ip(pkt.src_ip, &ir.network) {
        return drop_trace(
            DecisionStage::RawPreroutingAntiSpoof,
            pkt,
            ingress_zone,
            "антиспуфинг: src_ip является локальным адресом шлюза вне lo",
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

    // 4. Определение маршрута (INPUT vs FORWARD, изоляция management VRF vs main, routed_nat_pools blackhole)
    let mgmt_vrf = resolve_mgmt_vrf_info(ir);
    let in_vrf_mgmt = mgmt_vrf.as_ref().is_some_and(|(vrf_name, _)| {
        in_iface.is_some_and(|i| {
            i.name == *vrf_name || i.master_vrf.as_deref() == Some(vrf_name.as_str())
        })
    });

    // Проверка попадания в локальный адрес шлюза (INPUT). Важно: routed_nat_pools НЕ входят в local!
    if is_local_gateway_ip(eff_dst, &ir.network) {
        return evaluate_input(
            ir,
            env,
            index,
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

    // 4а. Multi-WAN PBR (строгий first-match; исключает @local_and_floating_vips и Hairpin DNAT!)
    let mut pbr_wan_mark: Option<u8> = None;
    let mut pbr_qos_class: Option<u8> = None;
    let mut pbr_egress_override: Option<String> = None;
    if !in_vrf_mgmt && !dnat_applied && !is_local_gateway_ip(pkt.dst_ip, &ir.network) {
        if let Some((mark, qos, oif_opt)) =
            evaluate_multi_wan_pbr(ir, env, pkt, ingress_zone.as_deref())
        {
            pbr_wan_mark = Some(mark);
            pbr_qos_class = qos;
            if mark == 0xFE {
                let mut tr = drop_trace(
                    DecisionStage::RoutingUnreachableOrBlackhole,
                    pkt,
                    ingress_zone,
                    "Multi-WAN PBR: все шлюзы группы недоступны (on_all_down: blackhole, mark=0xFE)",
                );
                tr.assigned_wan_mark = Some(0xFE);
                tr.assigned_qos_class = qos;
                return tr;
            }
            pbr_egress_override = oif_opt;
        }
    }

    // Разрешение выходного интерфейса с учётом изоляции management VRF, Tenant VRF-Lite и Multi-WAN PBR
    let route_iface_opt = pbr_egress_override
        .or_else(|| resolve_route_interface(eff_dst, in_iface, in_vrf_mgmt, mgmt_vrf.as_ref(), ir));
    let Some(egress_iface_name) = route_iface_opt else {
        return drop_trace(
            DecisionStage::RoutingUnreachableOrBlackhole,
            pkt,
            ingress_zone,
            if in_vrf_mgmt {
                "unreachable default в management VRF"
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
        index,
        pkt,
        eff_dst,
        eff_dport,
        dnat_applied,
        matched_dnat_id,
        ingress_zone.clone(),
        egress_zone.clone(),
        egress_iface_name,
        &zones_by_name,
    );
    fwd_trace.assigned_wan_mark = pbr_wan_mark;
    fwd_trace.assigned_qos_class = pbr_qos_class;
    if fwd_trace.verdict == Verdict::Allow
        && let Some(ref rule_id) = fwd_trace.matched_rule_id
        && let Some(rule) = ir.rules.iter().find(|r| &r.id == rule_id)
        && let Some(ref prof_name) = rule.ips_profile
        && let Some(prof) = ir.ips.profiles.iter().find(|p| &p.id == prof_name)
    {
        let mut mark = match prof.engine {
            firewall_config::IpsEngine::L7Guard => 0x0000_0400,
            firewall_config::IpsEngine::SuricataDeep => 0x0000_0800,
        };
        if prof.force_no_fastpath {
            mark |= 0x0000_2000;
        }
        fwd_trace.assigned_ips_mark = mark;
    }

    // 6. nat_postrouting (Hairpin SNAT, 1:1 Outbound SNAT, SNAT правила — строго синхронно с nft_compiler)
    if fwd_trace.verdict == Verdict::Allow
        && let Some(ref oif_name) = fwd_trace.egress_interface
    {
        if dnat_applied
            && let Some(dnat_id) = &fwd_trace.matched_dnat_id
            && let Some(dnat) = ir.dnat_rules.get(dnat_id)
            && ingress_zone
                .as_deref()
                .is_some_and(|iz| dnat.hairpin.zones.iter().any(|hz| hz == iz))
        {
            if &pkt.ingress_iface == oif_name
                && let Some(gw_ip) = first_interface_ip(out_iface, eff_dst, env)
            {
                fwd_trace.translated_src = gw_ip;
                fwd_trace.hairpin_snat_applied = true;
            } else if dnat.hairpin.cross_vlan_snat == CrossVlanHairpinSnat::GatewayIp
                && let Some(gw_ip) = first_interface_ip(out_iface, eff_dst, env)
            {
                fwd_trace.translated_src = gw_ip;
                fwd_trace.hairpin_snat_applied = true;
            }
        }

        if !fwd_trace.hairpin_snat_applied {
            // 1:1 Outbound SNAT
            let mut snat_applied = false;
            for nat11 in &ir.one_to_one_nat {
                if oif_name == &nat11.external_interface && pkt.src_ip == nat11.internal_ip {
                    fwd_trace.translated_src = nat11.external_ip;
                    snat_applied = true;
                    break;
                }
            }
            // Явные SNAT правила (VIP SNAT -> node_address -> dynamic_iface_ips / StaticIp / StaticPool)
            if !snat_applied && let Some(pkt_family) = packet_family(pkt.src_ip, eff_dst) {
                for snat in &ir.snat_rules {
                    if snat.mode == firewall_config::SnatMode::None || snat.family != pkt_family {
                        continue;
                    }
                    if egress_zone.as_deref() != Some(snat.egress_zone.as_str()) {
                        continue;
                    }
                    if let Some(req_oif) = &snat.egress_interface
                        && req_oif != oif_name
                    {
                        continue;
                    }
                    if !snat.ingress_zones.is_empty()
                        && !ingress_zone
                            .as_deref()
                            .is_some_and(|iz| snat.ingress_zones.iter().any(|sz| sz == iz))
                    {
                        continue;
                    }
                    match snat.mode {
                        firewall_config::SnatMode::None => {}
                        firewall_config::SnatMode::InterfaceIp => {
                            if let Some(src_ip) =
                                preferred_snat_interface_ip(out_iface, pkt.src_ip, env)
                            {
                                fwd_trace.translated_src = src_ip;
                            }
                            break;
                        }
                        firewall_config::SnatMode::StaticIp
                        | firewall_config::SnatMode::StaticPool => {
                            if let Some(pool) = snat.static_source {
                                fwd_trace.translated_src = pool.network();
                            }
                            break;
                        }
                    }
                }
            }
        }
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
    evaluate_output(
        ir,
        &RuntimeEvaluationEnv::default(),
        None,
        pkt,
        &Some(egress_iface.to_owned()),
    )
}

/// Эталонная оценка локально исходящего трафика устройства с учётом динамической среды `env`.
#[must_use]
pub fn evaluate_output_packet_with_env(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
    egress_iface: &str,
) -> EvaluationTrace {
    let total_dynamic_cidrs =
        env.emergency_edl_deny.len() + env.revocation_overlay.revoked_cidrs.len();
    if total_dynamic_cidrs > 32 {
        let idx = CompiledPolicyIndex::build(ir, env);
        return evaluate_output(ir, env, Some(&idx), pkt, &Some(egress_iface.to_owned()));
    }
    evaluate_output(ir, env, None, pkt, &Some(egress_iface.to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_input(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    index: Option<&CompiledPolicyIndex>,
    pkt: &SimulatedPacket,
    eff_dst: IpAddr,
    eff_dport: Option<u16>,
    ingress_zone: Option<String>,
    in_vrf_mgmt: bool,
    matched_dnat_id: Option<String>,
) -> EvaluationTrace {
    let in_iface = ir.network.by_name.get(&pkt.ingress_iface);

    // 2) Ролевой допуск untracked ICMPv6 NDP и MLD СТРОГО ДО @vip_input_drop и ДО ct state invalid!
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
        if itype == 133
            && in_iface.is_some_and(|i| i.ipv6_ra_server)
            && pkt.hoplimit_or_ttl == 255
            && icode == 0
        {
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
                "допуск ICMPv6 RS на ipv6_ra_server",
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
            let ra_ok =
                in_iface.is_some_and(|i| i.wan_slaac) && pkt.hoplimit_or_ttl == 255 && icode == 0;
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
        if matches!(itype, 130 | 131 | 132 | 143) && pkt.hoplimit_or_ttl == 1 {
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
                "допуск ICMPv6 MLD (hoplimit=1)",
            );
        }
    }

    // 3) @vip_input_drop_v4/v6 для floating_vips с input_policy: drop
    if is_vip_input_drop(ir, index, eff_dst) {
        return drop_trace(
            DecisionStage::FilterInputPrologue,
            pkt,
            ingress_zone,
            "блокировка L4 INPUT на floating_vip с input_policy: drop",
        );
    }

    // 4) ct state invalid
    if pkt.conn_state == SimulatedConnState::Invalid {
        return drop_trace(
            DecisionStage::FilterInputPrologue,
            pkt,
            ingress_zone,
            "silent drop ct state invalid в filter_input",
        );
    }

    // 5) @revoked_rule_gens СТРОГО ДО established,related!
    if let (Some(uid), Some(rule_gen)) = (pkt.ct_rule_uid, pkt.ct_rule_gen)
        && env.is_ct_label_revoked(uid, rule_gen)
    {
        return drop_trace(
            DecisionStage::FilterInputPrologue,
            pkt,
            ingress_zone,
            "входящая сессия мгновенно оборвана по @revoked_rule_gens (ct label)",
        );
    }

    // 6) ct state established,related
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

    // 7) DHCPv4 клиент (UDP 67 -> 68 на dhcp4_client) и DHCPv6 клиент (UDP 547 -> 546 от fe80::/10 на wan_slaac)
    if in_iface.is_some_and(|i| i.dhcp4_client)
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(67)
        && eff_dport == Some(68)
    {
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
            None,
            None,
            false,
            None,
            "DHCPv4 client accept",
        );
    }
    if in_iface.is_some_and(|i| i.wan_slaac)
        && matches!(pkt.src_ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(547)
        && eff_dport == Some(546)
    {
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
            None,
            None,
            false,
            None,
            "DHCPv6 client accept",
        );
    }

    // 8) Раздельный допуск Web Portal и SSH (vrf-mgmt или in-band зона mgmt; fail-closed при пустых allowed_cidrs!)
    let mgmt_iface_ok = if ir.management_auth.listen_vrf == "in-band" {
        ingress_zone.as_deref() == Some("mgmt")
    } else {
        in_vrf_mgmt
    };

    if mgmt_iface_ok
        && pkt.proto == PROTO_TCP
        && let Some(dport) = eff_dport
    {
        let auth = &ir.management_auth;
        let web_port_match = auth.web_portal.enabled
            && (dport == auth.web_portal.port || env.dual_bind_web_ports.contains(&dport));
        if web_port_match
            && !auth.web_portal.allowed_cidrs.is_empty()
            && ip_in_nets(pkt.src_ip, &auth.web_portal.allowed_cidrs)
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
            && !auth.ssh.allowed_cidrs.is_empty()
            && ip_in_nets(pkt.src_ip, &auth.ssh.allowed_cidrs)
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

    // 9) Явные пользовательские правила RuleChain::Input
    if let (Some(in_z), Some(pkt_family)) =
        (ingress_zone.as_deref(), packet_family(pkt.src_ip, eff_dst))
    {
        for rule in &ir.rules {
            if rule.chain != RuleChain::Input || !rule.schedule_active || rule.family != pkt_family
            {
                continue;
            }
            if rule.ingress_zone != in_z {
                continue;
            }
            if let Some(req_iif) = &rule.ingress_interface
                && req_iif != &pkt.ingress_iface
            {
                continue;
            }
            if !match_common_l3_l4_predicates(rule, pkt, eff_dst, eff_dport, ir, env) {
                continue;
            }
            let verdict = action_to_verdict(rule.action);
            return make_trace(
                verdict,
                DecisionStage::FilterInputRuleMatch,
                pkt,
                pkt.src_ip,
                eff_dst,
                eff_dport,
                ingress_zone,
                None,
                None,
                Some(rule.id.clone()),
                matched_dnat_id,
                (verdict == Verdict::Allow).then_some(rule.ct_label),
                false,
                None,
                format!("input rule '{}'", rule.id),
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
    index: Option<&CompiledPolicyIndex>,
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

    // Повторная проверка EDL после DNAT (мог смениться eff_dst)
    if is_edl_blocked(env, index, pkt.src_ip) || is_edl_blocked(env, index, eff_dst) {
        return drop_trace(
            DecisionStage::FilterForwardRevocationOrLabel,
            pkt,
            ingress_zone,
            "транзитный поток заблокирован @edl_deny",
        );
    }

    // Стадия 3: Pre-established отзыв по RevocationOverlay и 128-бит CtRuleLabel (СТРОГО ДО Established!)
    if let (Some(uid), Some(rule_gen)) = (pkt.ct_rule_uid, pkt.ct_rule_gen)
        && env.is_ct_label_revoked(uid, rule_gen)
    {
        return drop_trace(
            DecisionStage::FilterForwardRevocationOrLabel,
            pkt,
            ingress_zone,
            "сессия мгновенно оборвана по @revoked_rule_gens (ct label)",
        );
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

    let Some(pkt_family) = packet_family(pkt.src_ip, eff_dst) else {
        return drop_trace(
            DecisionStage::FilterForwardStage0Prologue,
            pkt,
            ingress_zone,
            "несогласованные семейства IPv4/IPv6",
        );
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
                if let Some(dnat_cfg) = ir.dnat_rules.get(expected_dnat) {
                    if eff_dst != dnat_cfg.translate_to
                        || eff_dport != Some(dnat_cfg.translate_port)
                    {
                        continue;
                    }
                } else if let Some(nat11_cfg) =
                    ir.one_to_one_nat.iter().find(|b| b.id == *expected_dnat)
                {
                    if eff_dst != nat11_cfg.internal_ip {
                        continue;
                    }
                } else {
                    continue;
                }
            }
        }

        if !match_common_l3_l4_predicates(rule, pkt, eff_dst, eff_dport, ir, env) {
            continue;
        }

        // Совпадение first-match найдено!
        let verdict = action_to_verdict(rule.action);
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
            (verdict == Verdict::Allow).then_some(rule.ct_label),
            false,
            clamped_mss,
            format!("first-match rule '{}'", rule.id),
        );
    }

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
    env: &RuntimeEvaluationEnv,
    index: Option<&CompiledPolicyIndex>,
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

    // 0. Аварийные блокировки EDL (raw_output) проверяются СТРОГО после lo и ДО NDP/MLD!
    if is_edl_blocked(env, index, pkt.src_ip) || is_edl_blocked(env, index, pkt.dst_ip) {
        return drop_trace(
            DecisionStage::FilterOutputPrologue,
            pkt,
            None,
            "исходящий трафик заблокирован @edl_deny в raw_output",
        );
    }

    let out_iface = ir.network.by_name.get(out_name);
    let out_zone_role = out_iface
        .and_then(|i| i.zone.as_deref())
        .and_then(|z| ir.zones.iter().find(|zc| zc.name == z))
        .map(|zc| zc.role);

    // 1. ICMPv6 NDP / RA / MLD (PATH-02)
    if pkt.proto == PROTO_ICMPV6 {
        let itype = pkt.icmp_type.unwrap_or(0);
        let icode = pkt.icmp_code.unwrap_or(255);
        if matches!(itype, 133 | 135 | 136) && pkt.hoplimit_or_ttl == 255 && icode == 0 {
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
                "допуск исходящего ICMPv6 NDP (RS/NS/NA)",
            );
        }
        if itype == 134 {
            let allowed = out_iface.is_some_and(|i| i.ipv6_ra_server)
                && !matches!(
                    out_zone_role,
                    Some(ZoneRole::External | ZoneRole::ExternalDedicated)
                )
                && pkt.hoplimit_or_ttl == 255
                && icode == 0;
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
        if itype == 137 {
            return drop_trace(
                DecisionStage::FilterOutputPrologue,
                pkt,
                None,
                "запрещён исходящий ICMPv6 Redirect (137)",
            );
        }
        if matches!(itype, 130 | 131 | 132 | 143) && pkt.hoplimit_or_ttl == 1 {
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
                "допуск исходящего MLD (hoplimit=1)",
            );
        }
    }

    // 2. ct state invalid / @edl_deny / @revoked_rule_gens
    if pkt.conn_state == SimulatedConnState::Invalid {
        return drop_trace(
            DecisionStage::FilterOutputPrologue,
            pkt,
            None,
            "silent drop ct state invalid в filter_output",
        );
    }
    if is_edl_blocked(env, index, pkt.src_ip) || is_edl_blocked(env, index, pkt.dst_ip) {
        return drop_trace(
            DecisionStage::FilterOutputPrologue,
            pkt,
            None,
            "исходящий трафик заблокирован @edl_deny",
        );
    }
    if let (Some(uid), Some(rule_gen)) = (pkt.ct_rule_uid, pkt.ct_rule_gen)
        && env.is_ct_label_revoked(uid, rule_gen)
    {
        return drop_trace(
            DecisionStage::FilterOutputPrologue,
            pkt,
            None,
            "исходящая сессия оборвана по @revoked_rule_gens",
        );
    }

    // 3. established,related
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

    // 4. DHCPv4 клиент (UDP 68 -> 67) и DHCPv6 клиент (UDP 546 -> 547 на wan_slaac)
    if out_iface.is_some_and(|i| i.dhcp4_client)
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(68)
        && pkt.dst_port == Some(67)
    {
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
            "output DHCPv4 client accept",
        );
    }
    if out_iface.is_some_and(|i| i.wan_slaac)
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(546)
        && pkt.dst_port == Some(547)
    {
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
            "output DHCPv6 client accept",
        );
    }

    // 5. Явные правила RuleChain::Output со ВСЕМИ предикатами (family, oif, src, dst, prefix/suffix, proto, dports, sports, icmp_types)!
    let out_zone = out_iface.and_then(|i| i.zone.as_deref()).unwrap_or("");
    if let Some(pkt_family) = packet_family(pkt.src_ip, pkt.dst_ip) {
        for r in &ir.rules {
            if r.chain != RuleChain::Output || !r.schedule_active || r.family != pkt_family {
                continue;
            }
            if r.egress_zone != out_zone {
                continue;
            }
            if let Some(req_oif) = &r.egress_interface
                && req_oif != out_name
            {
                continue;
            }
            if !match_common_l3_l4_predicates(r, pkt, pkt.dst_ip, pkt.dst_port, ir, env) {
                continue;
            }
            let verdict = action_to_verdict(r.action);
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
                (verdict == Verdict::Allow).then_some(r.ct_label),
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

fn packet_family(src: IpAddr, dst: IpAddr) -> Option<AddressFamily> {
    match (src, dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => Some(AddressFamily::Ipv4),
        (IpAddr::V6(_), IpAddr::V6(_)) => Some(AddressFamily::Ipv6),
        _ => None,
    }
}

const fn action_to_verdict(action: RuleAction) -> Verdict {
    match action {
        RuleAction::Allow => Verdict::Allow,
        RuleAction::Deny | RuleAction::Drop => Verdict::Drop,
        RuleAction::Reject => Verdict::Reject,
    }
}

fn resolve_ipv6_prefixes_from_iface(
    iface_name: &str,
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
) -> Vec<[u8; 8]> {
    let mut prefixes: BTreeSet<[u8; 8]> = BTreeSet::new();
    let mut push_v6 = |v6: Ipv6Addr| {
        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || v6.is_unicast_link_local()
        {
            return;
        }
        let octs = v6.octets();
        let mut p = [0u8; 8];
        p.copy_from_slice(&octs[..8]);
        prefixes.insert(p);
    };
    if let Some(iface) = ir.network.by_name.get(iface_name) {
        for n in &iface.node_addresses {
            if let IpNet::V6(v6) = n {
                push_v6(v6.addr());
            }
        }
        for v in &iface.floating_vips {
            if let IpNet::V6(v6) = v.address {
                push_v6(v6.addr());
            }
        }
    }
    if let Some(dyn_ips) = env.dynamic_iface_ips.get(iface_name) {
        for ip in dyn_ips {
            if let IpAddr::V6(v6) = ip {
                push_v6(*v6);
            }
        }
    }
    prefixes.into_iter().collect()
}

fn match_common_l3_l4_predicates(
    rule: &CompiledRule,
    pkt: &SimulatedPacket,
    eff_dst: IpAddr,
    eff_dport: Option<u16>,
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
) -> bool {
    if !match_endpoint(&rule.source, pkt.src_ip, ir) {
        return false;
    }
    if !match_endpoint(&rule.destination, eff_dst, ir) {
        return false;
    }
    if let Some(p_iface) = &rule.prefix_from_interface {
        match eff_dst {
            IpAddr::V6(v6) => {
                let prefixes = resolve_ipv6_prefixes_from_iface(p_iface, ir, env);
                if prefixes.is_empty() {
                    return false;
                }
                let octs = v6.octets();
                if !prefixes.iter().any(|p| p == &octs[..8]) {
                    return false;
                }
            }
            IpAddr::V4(_) => return false,
        }
    }
    if let Some(suffix) = rule.destination_ipv6_suffix {
        match eff_dst {
            IpAddr::V6(v6) => {
                let mask = u128::from(suffix);
                if (u128::from(v6) & 0xFFFF_FFFF_FFFF_FFFF) != (mask & 0xFFFF_FFFF_FFFF_FFFF) {
                    return false;
                }
            }
            IpAddr::V4(_) => return false,
        }
    }
    if let Some(proto) = rule.protocol
        && l4_proto_to_iana(proto) != pkt.proto
    {
        return false;
    }
    if !rule.destination_ports.is_empty() {
        let Some(dp) = eff_dport else {
            return false;
        };
        if !rule.destination_ports.iter().any(|pr| pr.contains(dp)) {
            return false;
        }
    }
    if !rule.src_ports.is_empty() {
        let Some(sp) = pkt.src_port else {
            return false;
        };
        if !rule.src_ports.iter().any(|pr| pr.contains(sp)) {
            return false;
        }
    }
    if !rule.icmp_types.is_empty() {
        let Some(it) = pkt.icmp_type else {
            return false;
        };
        if !rule.icmp_types.contains(&it) {
            return false;
        }
    }
    true
}

fn match_dnat_rule(
    d: &firewall_config::DnatRuleConfig,
    pkt: &SimulatedPacket,
    ingress_zone: Option<&str>,
    net: &CompiledNetwork,
    env: &RuntimeEvaluationEnv,
) -> Option<(IpAddr, u16)> {
    let family_ok = matches!(
        (pkt.dst_ip, d.family),
        (IpAddr::V4(_), AddressFamily::Ipv4) | (IpAddr::V6(_), AddressFamily::Ipv6)
    );
    if !family_ok {
        return None;
    }
    let in_primary_ok = ingress_zone == Some(d.ingress_zone.as_str())
        && d.ingress_interface
            .as_deref()
            .is_none_or(|req_iif| req_iif == pkt.ingress_iface);
    let in_hairpin_ok = ingress_zone.is_some_and(|z| d.hairpin.zones.iter().any(|hz| hz == z));
    if !in_primary_ok && !in_hairpin_ok {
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
    // 2b) DHCPv6 клиент на wan_slaac (UDP 547 -> 546 от fe80::/10)
    if in_iface.is_some_and(|i| i.wan_slaac)
        && matches!(pkt.src_ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        && pkt.proto == PROTO_UDP
        && pkt.src_port == Some(547)
        && pkt.dst_port == Some(546)
    {
        return true;
    }
    // 3) MLD (130, 131, 132, 143) при hoplimit == 1 и saddr == :: или fe80::/10 (RFC 2710/3810)
    let mld_src_ok = matches!(
        pkt.src_ip,
        IpAddr::V6(v6) if v6 == Ipv6Addr::UNSPECIFIED || v6.is_unicast_link_local()
    );
    mld_src_ok
        && pkt.proto == PROTO_ICMPV6
        && pkt.hoplimit_or_ttl == 1
        && matches!(pkt.icmp_type, Some(130 | 131 | 132 | 143))
}

fn resolve_mgmt_vrf_info(ir: &PolicyIr) -> Option<(String, u32)> {
    let vrf_name = ir.management_auth.listen_vrf.as_str();
    if vrf_name == "in-band" {
        return None;
    }
    let table_id = ir
        .network
        .by_name
        .get(vrf_name)
        .and_then(|i| i.vrf_table_id)
        .unwrap_or(250);
    Some((vrf_name.to_owned(), table_id))
}

fn is_local_gateway_ip(ip: IpAddr, net: &CompiledNetwork) -> bool {
    net.ordered_interfaces.iter().any(|i| {
        i.node_addresses.iter().any(|a| a.addr() == ip)
            || i.floating_vips.iter().any(|v| v.address.addr() == ip)
    })
}

fn resolve_route_interface(
    dst: IpAddr,
    in_iface: Option<&policy_ir::CompiledInterface>,
    in_vrf_mgmt: bool,
    mgmt_vrf: Option<&(String, u32)>,
    ir: &PolicyIr,
) -> Option<String> {
    let net = &ir.network;
    if in_vrf_mgmt && let Some((vrf_name, table_id)) = mgmt_vrf {
        for iface in &net.ordered_interfaces {
            if iface.master_vrf.as_deref() == Some(vrf_name.as_str())
                && (iface.node_addresses.iter().any(|a| a.contains(&dst))
                    || iface.floating_vips.iter().any(|v| v.address.contains(&dst)))
            {
                return Some(iface.name.clone());
            }
        }
        return best_route_in_table(dst, *table_id, net);
    }

    // Multi-Tenant VRF-Lite: маршрутизация строго внутри таблицы VRF входного интерфейса,
    // с разрешением `inter_vrf_leaks` в целевой VRF (совпадает с Linux `vrf_l3_rcv` + `inter_vrf_leaks`).
    if let Some(tenant_vrf_name) = in_iface.and_then(|i| {
        if i.kind == firewall_config::InterfaceKind::VrfTenant {
            Some(i.name.as_str())
        } else {
            i.master_vrf.as_deref().filter(|m| {
                net.by_name
                    .get(*m)
                    .is_some_and(|mv| mv.kind == firewall_config::InterfaceKind::VrfTenant)
            })
        }
    }) {
        return resolve_tenant_vrf_route(dst, tenant_vrf_name, ir, 0);
    }

    for iface in &net.ordered_interfaces {
        if iface.untagged_trunk || iface.master_vrf.is_some() {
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

fn resolve_tenant_vrf_route(
    dst: IpAddr,
    vrf_name: &str,
    ir: &PolicyIr,
    depth: usize,
) -> Option<String> {
    if depth > 2 {
        return None;
    }
    let net = &ir.network;
    // 1. Прямо подключённые подсети slave-интерфейсов данного VRF
    for iface in &net.ordered_interfaces {
        if iface.master_vrf.as_deref() == Some(vrf_name)
            && (iface.node_addresses.iter().any(|a| a.contains(&dst))
                || iface.floating_vips.iter().any(|v| v.address.contains(&dst)))
        {
            return Some(iface.name.clone());
        }
    }
    // 2. Статические маршруты в таблице этого VRF
    if let Some(table_id) = ir
        .tenant_vrfs
        .iter()
        .find(|t| t.name == vrf_name)
        .map(|t| t.table_id)
        .or_else(|| net.by_name.get(vrf_name).and_then(|i| i.vrf_table_id))
        && let Some(oif) = best_route_in_table(dst, table_id, net)
    {
        if net
            .by_name
            .get(&oif)
            .is_some_and(|i| i.kind == firewall_config::InterfaceKind::VrfTenant)
        {
            return resolve_tenant_vrf_route(dst, &oif, ir, depth + 1);
        }
        return Some(oif);
    }
    // 3. Явные маршруты утечки `inter_vrf_leaks` из этого VRF в целевой VRF
    if let Some(leak) = ir
        .inter_vrf_leaks
        .iter()
        .filter(|l| l.from_vrf == vrf_name && l.destination_cidr.contains(&dst))
        .max_by_key(|l| l.destination_cidr.prefix_len())
    {
        return resolve_tenant_vrf_route(dst, &leak.to_vrf, ir, depth + 1);
    }
    None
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
        // Fail-closed: неизвестный или не-адресный объект при отрицании не даёт совпадения!
        EndpointMatch::NegatedObjectRef(id) => ir
            .objects
            .address_sets
            .get(id)
            .is_some_and(|s| !s.contains_ip(ip)),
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
    env: &RuntimeEvaluationEnv,
) -> Option<IpAddr> {
    let iface = iface?;
    iface
        .node_addresses
        .iter()
        .map(|n| n.addr())
        .chain(iface.floating_vips.iter().map(|v| v.address.addr()))
        .chain(
            env.dynamic_iface_ips
                .get(&iface.name)
                .into_iter()
                .flatten()
                .copied(),
        )
        .find(|&a| a.is_ipv4() == match_family.is_ipv4())
}

fn preferred_snat_interface_ip(
    iface: Option<&policy_ir::CompiledInterface>,
    match_family: IpAddr,
    env: &RuntimeEvaluationEnv,
) -> Option<IpAddr> {
    let iface = iface?;
    // Приоритет: floating_vip нужного семейства (синхронно с VIP SNAT в nft_compiler) -> node_address -> dynamic_iface_ips.
    iface
        .floating_vips
        .iter()
        .map(|v| v.address.addr())
        .chain(iface.node_addresses.iter().map(|n| n.addr()))
        .chain(
            env.dynamic_iface_ips
                .get(&iface.name)
                .into_iter()
                .flatten()
                .copied(),
        )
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
        // Синхронно с `nft_compiler` (`raw-drop-v4mapped-*`): отклоняем `::1` и ВЕСЬ `::ffff:0:0/96`!
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some(),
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
                || v4.octets()[0] >= 240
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
        assigned_wan_mark: None,
        assigned_ips_mark: 0,
        assigned_qos_class: None,
        assigned_ct_zone: 0,
        reason: reason.into(),
    }
}

fn evaluate_multi_wan_pbr(
    ir: &PolicyIr,
    env: &RuntimeEvaluationEnv,
    pkt: &SimulatedPacket,
    ingress_zone: Option<&str>,
) -> Option<(u8, Option<u8>, Option<String>)> {
    let iz = ingress_zone?;
    let pkt_family = packet_family(pkt.src_ip, pkt.dst_ip)?;

    for rule in &ir.routing.pbr_rules {
        if rule.family != pkt_family || rule.ingress_zone != iz {
            continue;
        }
        if let Some(src_net) = rule.source_cidr
            && !src_net.contains(&pkt.src_ip)
        {
            continue;
        }
        if let Some(dst_net) = rule.destination_cidr
            && !dst_net.contains(&pkt.dst_ip)
        {
            continue;
        }
        if let Some(req_proto) = rule.protocol
            && l4_proto_to_iana(req_proto) != pkt.proto
        {
            continue;
        }
        if !rule.destination_ports.is_empty() {
            let Some(dport) = pkt.dst_port else {
                continue;
            };
            if !rule.destination_ports.iter().any(|pr| pr.contains(dport)) {
                continue;
            }
        }
        // Если bypass_local_routes = true и есть специфичный connected/static маршрут (не default) -> пропускаем PBR!
        if rule.bypass_local_routes && has_specific_local_route(pkt.dst_ip, &ir.network) {
            return None;
        }

        let grp = ir
            .routing
            .gateway_groups
            .iter()
            .find(|g| g.id == rule.target_group)?;
        let mut active: Vec<&firewall_config::WanGatewayConfig> = grp
            .members
            .iter()
            .filter_map(|m| {
                let gw = ir.routing.gateways.iter().find(|g| g.id == m.gateway)?;
                if env.down_wan_marks.contains(&gw.mark_id) {
                    None
                } else {
                    Some((m.tier, gw))
                }
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|(_, g)| g)
            .collect();
        if active.is_empty() {
            return match grp.on_all_down {
                firewall_config::AllDownPolicy::Blackhole => Some((0xFE, rule.qos_class_id, None)),
                firewall_config::AllDownPolicy::MainFallback => None,
            };
        }
        let chosen = match grp.mode {
            firewall_config::GatewayGroupMode::Failover => {
                // Выбираем минимальный tier
                let mut best: Option<(u8, &firewall_config::WanGatewayConfig)> = None;
                for m in &grp.members {
                    if let Some(gw) = ir.routing.gateways.iter().find(|g| g.id == m.gateway)
                        && !env.down_wan_marks.contains(&gw.mark_id)
                        && best.is_none_or(|(bt, _)| m.tier < bt)
                    {
                        best = Some((m.tier, gw));
                    }
                }
                best.map(|(_, g)| g)?
            }
            firewall_config::GatewayGroupMode::LoadBalance => {
                // Детерминированный sticky-хэш (`src_dst` или `five_tuple`)
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                let mut mix = |bytes: &[u8]| {
                    for &b in bytes {
                        hash ^= u64::from(b);
                        hash = hash.wrapping_mul(0x0100_0000_01b3);
                    }
                };
                match pkt.src_ip {
                    IpAddr::V4(v4) => mix(&v4.octets()),
                    IpAddr::V6(v6) => mix(&v6.octets()),
                }
                match pkt.dst_ip {
                    IpAddr::V4(v4) => mix(&v4.octets()),
                    IpAddr::V6(v6) => mix(&v6.octets()),
                }
                if grp.sticky == firewall_config::StickyMode::FiveTuple {
                    mix(&[pkt.proto]);
                    if let Some(sp) = pkt.src_port {
                        mix(&sp.to_be_bytes());
                    }
                    if let Some(dp) = pkt.dst_port {
                        mix(&dp.to_be_bytes());
                    }
                }
                let idx = usize::try_from(hash % (active.len() as u64)).unwrap_or(0);
                active.swap_remove(idx)
            }
        };
        return Some((
            chosen.mark_id,
            rule.qos_class_id,
            Some(chosen.interface.clone()),
        ));
    }
    None
}

fn has_specific_local_route(dst: IpAddr, net: &CompiledNetwork) -> bool {
    for iface in net.by_name.values() {
        if iface.master_vrf.is_some() {
            continue;
        }
        if iface
            .node_addresses
            .iter()
            .any(|n| n.prefix_len() > 0 && n.contains(&dst))
        {
            return true;
        }
    }
    net.routes.iter().any(|r| {
        r.table_id == 254 && r.destination.prefix_len() > 0 && r.destination.contains(&dst)
    })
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
