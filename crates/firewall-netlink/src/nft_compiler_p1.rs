//! Расширение компилятора `table inet firewall` для `P1 Enterprise`:
//! - `mangle_prerouting` / `mangle_output` (`Multi-WAN PBR`, симметрия WAN-ответов, исключение `Hairpin NAT` и системных VRF);
//! - `ips_forward` (`prio 5`) и `ips_mark_commit` (`prio 10`, сентинел `0x80000000` и ядерная защита `IPS_NO_FASTPATH`);
//! - `Split-Path` `nflog` tap (`<= 12` пакетов / `<= 12288 Б`) и `nf_flowtable @fastpath` строго после окна tap;
//! - `WireGuard` внешний UDP `SNAT` на `floating_vip`, guard пустого `@iface_addr_<wan>` на динамических WAN;
//! - узкие авто-правила `BGP`/`OSPF`/`BFD`/`RPKI-RTR` (`CS6` QoS) и `@posture_quarantine`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use firewall_config::{AddressFamily, InterfaceKind, L4Proto};
use ipnet::IpNet;
use packet_core::{PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP};
use policy_ir::PolicyIr;

use crate::nft_compiler::{
    IfaceSelector, NftChainHook, NftChainSpec, NftCompileEnv, NftFlowtableSpec, NftRuleSpec,
    NftSetSpec, build_iface_selector, build_v4_interval_elements, build_v6_interval_elements,
    iface_selector_exprs,
};
use crate::nft_expr::{
    CmpOp, CtLoadKey, MetaKey, NftExpr, PayloadBase, VerdictCode, ifname_padded, push_snat_v4,
    push_snat_v6,
};
use crate::uapi::{
    MARK_FLOW_ORIGIN_WAN, MARK_IPS_BYPASS, MARK_IPS_DEEP_DPI_REQ, MARK_IPS_L7_GUARD_REQ,
    MARK_IPS_MASK, MARK_IPS_NO_FASTPATH, MARK_STRICT_OVERRIDE, MARK_WAN_BLACKHOLE,
    META_IPS_VERDICT_PENDING, NF_ACCEPT, NF_INET_FORWARD, NF_INET_LOCAL_OUT, NF_INET_PRE_ROUTING,
    NF_IP_PRI_FLOWSPEC, NF_IP_PRI_IPS_FORWARD, NF_IP_PRI_IPS_MARK_COMMIT, NF_IP_PRI_MANGLE,
    NFPROTO_IPV4, NFPROTO_IPV6, NFT_CT_STATE_ESTABLISHED, NFT_CT_STATE_RELATED, NFT_REG_1,
    NFT_REG_2, NFT_SET_INTERVAL, NFT_TYPE_IP6ADDR, NFT_TYPE_IPADDR,
};

pub const SPLIT_PATH_NFLOG_GROUP: u16 = 20;

/// Дополняет скомпилированный план `table inet firewall` всеми цепочками, flowtable и правилами `P1 Enterprise`.
#[allow(clippy::too_many_arguments)]
pub fn append_p1_chains_and_rules(
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    flowtables: &mut Vec<NftFlowtableSpec>,
    chains: &mut Vec<NftChainSpec>,
    rules: &mut Vec<NftRuleSpec>,
) {
    // Правила `filter_forward`, которые ОБЯЗАНЫ выполняться ДО `fwd-ct-estab-accept` и пользовательских Allow:
    // 1) `@posture_quarantine` (remediation_allowlist accept + drop IPv4/IPv6 интервальных сетов);
    // 2) `Split-Path` nflog tap (`<= 12` пакетов / `<= 12288` Б);
    // 3) `nf_flowtable @fastpath` offload (`ct state established` && `ct bytes > 12288`).
    let mut pre_estab_forward_rules: Vec<NftRuleSpec> = Vec::new();

    // 1. Multi-WAN PBR: `mangle_prerouting` и `mangle_output` (`type route`)
    if !ir.routing.gateways.is_empty() || !ir.routing.pbr_rules.is_empty() {
        chains.push(NftChainSpec {
            name: "mangle_prerouting".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_PRE_ROUTING,
                priority: NF_IP_PRI_MANGLE,
                policy: NF_ACCEPT,
            }),
        });
        chains.push(NftChainSpec {
            name: "mangle_output".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "route".to_owned(),
                hooknum: NF_INET_LOCAL_OUT,
                priority: NF_IP_PRI_MANGLE,
                policy: NF_ACCEPT,
            }),
        });

        emit_mangle_prerouting(ir, env, ifaces_by_zone, sets, rules);
        emit_mangle_output(ir, rules);
    }

    // 1б. P2 BGP FlowSpec RX (`flowspec_ingress`, `NF_IP_PRI_FLOWSPEC = -250`, строго при наличии правил)
    if !ir.flowspec_rx_rules.is_empty() {
        chains.push(NftChainSpec {
            name: "flowspec_ingress".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_PRE_ROUTING,
                priority: NF_IP_PRI_FLOWSPEC,
                policy: NF_ACCEPT,
            }),
        });
        emit_flowspec_rx_rules(ir, rules);
    }

    // 2. Двухконтурный IPS: `ips_forward` (prio 5) + `ips_mark_commit` (prio 10, сентинел 0x80000000)
    if ir.ips.enabled {
        chains.push(NftChainSpec {
            name: "ips_forward".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_FORWARD,
                priority: NF_IP_PRI_IPS_FORWARD,
                policy: NF_ACCEPT,
            }),
        });
        chains.push(NftChainSpec {
            name: "ips_mark_commit".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_FORWARD,
                priority: NF_IP_PRI_IPS_MARK_COMMIT,
                policy: NF_ACCEPT,
            }),
        });
        emit_ips_chains(ir, rules);
    }

    // 3. Split-Path L7 Tap (`ct packets <= 12` & `ct bytes <= 12288`) в `filter_forward`
    if ir.telemetry.enabled {
        let exprs = vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Packets,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Lte,
                data: u64::from(ir.telemetry.first_packets_tap_limit)
                    .to_ne_bytes()
                    .to_vec(),
            },
            NftExpr::CtLoad {
                key: CtLoadKey::Bytes,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Lte,
                data: u64::from(ir.telemetry.first_bytes_tap_limit)
                    .to_ne_bytes()
                    .to_vec(),
            },
            NftExpr::Log {
                group: SPLIT_PATH_NFLOG_GROUP,
                prefix: "fw-l7-tap".to_owned(),
            },
        ];
        pre_estab_forward_rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: "p1-split-path-l7-tap".to_owned(),
            exprs,
        });
    }

    // 4. `nf_flowtable @fastpath` строго ПОСЛЕ окна `12 КБ` / `12` пакетов и ДО `fwd-ct-estab-accept`!
    if ir.flowtable.enabled && !ir.flowtable.devices.is_empty() {
        flowtables.push(NftFlowtableSpec {
            name: "fastpath".to_owned(),
            hooknum: 0, // NF_NETDEV_INGRESS = 0
            priority: 0,
            devices: ir.flowtable.devices.clone(),
            hw_offload: ir.flowtable.hw_offload,
        });

        // Только established TCP/UDP, прошедшие окно tap (`ct bytes > 12288`), без `IPS_NO_FASTPATH` и не в `@revoked_rule_gens`
        let exprs = vec![
            NftExpr::CtLoad {
                key: CtLoadKey::State,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: (NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED)
                    .to_ne_bytes()
                    .to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Neq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::CtLoad {
                key: CtLoadKey::Bytes,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Gt,
                data: u64::from(ir.flowtable.offload_after_bytes)
                    .to_ne_bytes()
                    .to_vec(),
            },
            // Проверка отсутствия бита `IPS_NO_FASTPATH` (0x2000)
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: MARK_IPS_NO_FASTPATH.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            // Проверка `ct label` не в `@revoked_rule_gens` перед выгрузкой в `@fastpath`
            NftExpr::CtLoad {
                key: CtLoadKey::Labels,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: "revoked_rule_gens".to_owned(),
                sreg: NFT_REG_1,
                invert: true,
            },
            NftExpr::FlowOffload {
                flowtable: "fastpath".to_owned(),
            },
        ];
        pre_estab_forward_rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: "p1-flowtable-offload-fastpath".to_owned(),
            exprs,
        });
    }

    // 5. WireGuard внешний UDP SNAT на `floating_vip` в `nat_postrouting`
    for iface in &ir.network.ordered_interfaces {
        if iface.kind == InterfaceKind::Wireguard
            && let Some(wg) = &iface.wireguard
            && let Some(snat_vip) = wg.external_snat_vip
        {
            let mut exprs = Vec::new();
            if let Some(wan_if) = &wg.egress_wan_interface {
                exprs.push(NftExpr::MetaLoad {
                    key: MetaKey::OifName,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: ifname_padded(wan_if),
                });
            }
            let nfproto = match snat_vip {
                IpAddr::V4(_) => NFPROTO_IPV4,
                IpAddr::V6(_) => NFPROTO_IPV6,
            };
            exprs.push(NftExpr::MetaLoad {
                key: MetaKey::NfProto,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![nfproto],
            });
            exprs.push(NftExpr::MetaLoad {
                key: MetaKey::L4Proto,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![PROTO_UDP],
            });
            exprs.push(NftExpr::PayloadLoad {
                base: PayloadBase::Transport,
                offset: 0,
                len: 2,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: wg.listen_port.to_be_bytes().to_vec(),
            });
            match snat_vip {
                IpAddr::V4(v4) => push_snat_v4(&mut exprs, v4, None),
                IpAddr::V6(v6) => push_snat_v6(&mut exprs, v6, None),
            }
            rules.push(NftRuleSpec {
                chain: "nat_postrouting".to_owned(),
                comment: format!("p1-wg-snat-vip-{}", iface.name),
                exprs,
            });
        }
    }

    // 6. Guard пустого `@iface_addr_<wan>` на динамических WAN (`PPPoE`/`DHCP`) против утечки RFC1918
    for iface in &ir.network.ordered_interfaces {
        if (iface.kind == InterfaceKind::Pppoe || iface.dhcp4_client)
            && iface.node_addresses.is_empty()
            && iface.floating_vips.is_empty()
            && env
                .dynamic_iface_ips
                .get(&iface.name)
                .is_none_or(Vec::is_empty)
        {
            let mut exprs = vec![
                NftExpr::MetaLoad {
                    key: MetaKey::OifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: ifname_padded(&iface.name),
                },
                NftExpr::Counter,
                NftExpr::ImmediateVerdict(VerdictCode::Drop),
            ];
            // Вставляем в начало `filter_forward` (после established, либо прямо в конец с пометкой)
            rules.insert(
                0,
                NftRuleSpec {
                    chain: "filter_forward".to_owned(),
                    comment: format!("p1-dyn-wan-empty-guard-{}", iface.name),
                    exprs: std::mem::take(&mut exprs),
                },
            );
        }
    }

    // 7. Узкие авто-правила control-plane `BIRD 2` (`BGP`/`OSPF`/`BFD`/`RPKI-RTR`) с `qos_class_id = 4` (`CS6`),
    // а также узкие `filter_input` допуски для `IPsec` (`UDP 500/4500`, `ESP 50`) и `DHCP Relay` (`UDP 67`).
    emit_bird2_control_plane_rules(ir, rules);
    emit_ipsec_and_dhcp_relay_input_rules(ir, rules);

    // 8. `@posture_quarantine` (Continuous Device Posture Gate) с сохранением `Remediation Allowlist`
    // вставляется в `raw_prerouting` сразу после `@edl_deny` (блокирует и INPUT, и FORWARD до DNAT,
    // полностью совпадая с эталонным оракулом `policy-core::evaluator`),
    // а Split-Path tap + `@fastpath` вставляются в `filter_forward` СТРОГО ДО `fwd-ct-estab-accept`!
    let mut quarantine_rules = Vec::new();
    emit_posture_quarantine_rules(ir, env, sets, &mut quarantine_rules);
    if !quarantine_rules.is_empty() {
        if let Some(pos) = rules
            .iter()
            .rposition(|r| r.chain == "raw_prerouting" && r.comment.starts_with("raw-edl-"))
        {
            rules.splice((pos + 1)..(pos + 1), quarantine_rules);
        } else {
            rules.extend(quarantine_rules);
        }
    }
    if !pre_estab_forward_rules.is_empty() {
        if let Some(pos) = rules
            .iter()
            .position(|r| r.chain == "filter_forward" && r.comment == "fwd-ct-estab-accept")
        {
            rules.splice(pos..pos, pre_estab_forward_rules);
        } else {
            rules.extend(pre_estab_forward_rules);
        }
    }
}

fn emit_mangle_prerouting(
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    rules: &mut Vec<NftRuleSpec>,
) {
    // 1. Восстановление `ct mark` -> `meta mark` для уже установленных потоков
    rules.push(NftRuleSpec {
        chain: "mangle_prerouting".to_owned(),
        comment: "p1-mangle-restore-ctmark".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Neq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::MetaSetMark { sreg: NFT_REG_1 },
            NftExpr::ImmediateVerdict(VerdictCode::Accept),
        ],
    });

    // 2. Входящая симметрия WAN (`FLOW_ORIGIN_WAN | ROUTE_STRICT_OVERRIDE | wan_id`)
    for gw in &ir.routing.gateways {
        let mark_val = u32::from(gw.mark_id) | MARK_FLOW_ORIGIN_WAN | MARK_STRICT_OVERRIDE;
        rules.push(NftRuleSpec {
            chain: "mangle_prerouting".to_owned(),
            comment: format!("p1-wan-inbound-symmetry-{}", gw.id),
            exprs: vec![
                NftExpr::MetaLoad {
                    key: MetaKey::IifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: ifname_padded(&gw.interface),
                },
                NftExpr::ImmediateData {
                    dreg: NFT_REG_1,
                    data: mark_val.to_ne_bytes().to_vec(),
                },
                NftExpr::CtSetMark { sreg: NFT_REG_1 },
                NftExpr::MetaSetMark { sreg: NFT_REG_1 },
                NftExpr::ImmediateVerdict(VerdictCode::Accept),
            ],
        });
    }

    // 3. Исключаем локальные адреса и `floating_vips` до PBR (защита `Hairpin NAT` и `INPUT`!)
    for local_net in &ir.network.all_local_and_vip_ips {
        let mut exprs = match local_net {
            IpNet::V4(v4) => vec![
                NftExpr::MetaLoad {
                    key: MetaKey::NfProto,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: vec![NFPROTO_IPV4],
                },
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: 16,
                    len: 4,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: v4.addr().octets().to_vec(),
                },
            ],
            IpNet::V6(v6) => vec![
                NftExpr::MetaLoad {
                    key: MetaKey::NfProto,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: vec![NFPROTO_IPV6],
                },
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: 24,
                    len: 16,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: v6.addr().octets().to_vec(),
                },
            ],
        };
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "mangle_prerouting".to_owned(),
            comment: format!("p1-pbr-skip-local-or-vip-{}", local_net.addr()),
            exprs,
        });
    }

    // 4. Исходящие правила PBR (`pbr_rules`, строгий first-match)
    for pbr in &ir.routing.pbr_rules {
        let Some(grp) = ir
            .routing
            .gateway_groups
            .iter()
            .find(|g| g.id == pbr.target_group)
        else {
            continue;
        };
        let target_mark_u8 = grp
            .members
            .iter()
            .filter_map(|m| {
                let gw = ir.routing.gateways.iter().find(|g| g.id == m.gateway)?;
                if env.down_wan_marks.contains(&gw.mark_id) {
                    None
                } else {
                    Some((m.tier, gw.mark_id))
                }
            })
            .min_by_key(|(t, _)| *t)
            .map_or(MARK_WAN_BLACKHOLE, |(_, m)| u32::from(m));

        let mut full_mark = target_mark_u8;
        if !pbr.bypass_local_routes {
            full_mark |= MARK_STRICT_OVERRIDE;
        }
        if let Some(qos_cls) = pbr.qos_class_id {
            full_mark |= u32::from(qos_cls) << 16;
        }

        let Some(zone_ifaces) = ifaces_by_zone.get(&pbr.ingress_zone) else {
            continue;
        };
        let Some(iif_sel) = build_iface_selector(&pbr.ingress_zone, zone_ifaces, sets) else {
            continue;
        };
        let iif_tag = match &iif_sel {
            IfaceSelector::Single(s) => s.as_str(),
            IfaceSelector::NamedSet(s) => s.as_str(),
        };
        let mut exprs = iface_selector_exprs(MetaKey::IifName, &iif_sel);
        exprs.extend([
            NftExpr::MetaLoad {
                key: MetaKey::NfProto,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![match pbr.family {
                    AddressFamily::Ipv4 => NFPROTO_IPV4,
                    AddressFamily::Ipv6 => NFPROTO_IPV6,
                }],
            },
        ]);
        if let Some(proto) = pbr.protocol {
            exprs.push(NftExpr::MetaLoad {
                key: MetaKey::L4Proto,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![l4_iana(proto)],
            });
        }
        exprs.push(NftExpr::ImmediateData {
            dreg: NFT_REG_1,
            data: full_mark.to_ne_bytes().to_vec(),
        });
        exprs.push(NftExpr::CtSetMark { sreg: NFT_REG_1 });
        exprs.push(NftExpr::MetaSetMark { sreg: NFT_REG_1 });
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "mangle_prerouting".to_owned(),
            comment: format!("p1-pbr-{}-{iif_tag}", pbr.id),
            exprs,
        });
    }
}

fn emit_mangle_output(ir: &PolicyIr, rules: &mut Vec<NftRuleSpec>) {
    // Безусловное исключение `lo`, `vrf-mgmt`, `vrf-telemetry` и всех `@vrf_slave_ifaces`!
    let mut skip_ifaces: BTreeSet<&str> = BTreeSet::from(["lo", "vrf-mgmt", "vrf-telemetry"]);
    for s in &ir.network.vrf_slave_ifaces {
        skip_ifaces.insert(s.as_str());
    }
    for ifname in skip_ifaces {
        rules.push(NftRuleSpec {
            chain: "mangle_output".to_owned(),
            comment: format!("p1-mangle-out-skip-{ifname}"),
            exprs: vec![
                NftExpr::MetaLoad {
                    key: MetaKey::OifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: ifname_padded(ifname),
                },
                NftExpr::ImmediateVerdict(VerdictCode::Accept),
            ],
        });
    }

    // Восстановление `ct mark` для ответных пакетов самого шлюза с `FLOW_ORIGIN_WAN`
    rules.push(NftRuleSpec {
        chain: "mangle_output".to_owned(),
        comment: "p1-mangle-out-wan-reply-symmetry".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_2,
                len: 4,
                mask: MARK_FLOW_ORIGIN_WAN.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_2,
                op: CmpOp::Neq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::MetaSetMark { sreg: NFT_REG_1 },
        ],
    });
}

fn emit_ips_chains(ir: &PolicyIr, rules: &mut Vec<NftRuleSpec>) {
    let l7_start = ir.ips.l7_guard_nfq_range.0;
    // Ограничиваем число очередей до 64 (согласовано с `exec_open_nfqueue_sockets`), чтобы не было необслуживаемых очередей.
    let l7_total = ir
        .ips
        .l7_guard_nfq_range
        .1
        .min(l7_start.saturating_add(63))
        .saturating_sub(l7_start)
        .saturating_add(1);
    let suri_start = ir.ips.suricata_nfq_range.0;
    let suri_total = ir
        .ips
        .suricata_nfq_range
        .1
        .saturating_sub(suri_start)
        .saturating_add(1);

    // 1. В `ips_forward` (prio 5): если выставлен `IPS_L7_GUARD_REQ` и нет `IPS_BYPASS` -> NFQUEUE (fail-closed, bypass=false)
    let l7_mask = MARK_IPS_L7_GUARD_REQ | MARK_IPS_BYPASS;
    rules.push(NftRuleSpec {
        chain: "ips_forward".to_owned(),
        comment: "p1-ips-l7-guard-nfqueue".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: l7_mask.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: MARK_IPS_L7_GUARD_REQ.to_ne_bytes().to_vec(),
            },
            NftExpr::Queue {
                num: l7_start,
                total: l7_total,
                bypass: false,
                // БЕЗ `NFT_QUEUE_FLAG_CPU_FANOUT`: ядро использует симметричный L3/L4 `nf_queue_hash`
                // после PREROUTING NAT, направляя C2S и S2C в одну и ту же очередь NFQUEUE!
                fanout: false,
            },
        ],
    });

    // 2. Контур 2 (`Suricata 8+`): `IPS_DEEP_DPI_REQ` (и если стоит `IPS_NO_FASTPATH` — всегда в NFQUEUE!)
    let suri_mask = MARK_IPS_DEEP_DPI_REQ | MARK_IPS_BYPASS;
    rules.push(NftRuleSpec {
        chain: "ips_forward".to_owned(),
        comment: "p1-ips-suricata-deep-nfqueue".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: suri_mask.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: MARK_IPS_DEEP_DPI_REQ.to_ne_bytes().to_vec(),
            },
            NftExpr::Queue {
                num: suri_start,
                total: suri_total,
                bypass: false,
                fanout: false,
            },
        ],
    });

    // 3. `ips_mark_commit` (prio 10):
    // Если сентинел `0x80000000` НЕ взведён — немедленно ACCEPT, не трогая `ct mark`!
    rules.push(NftRuleSpec {
        chain: "ips_mark_commit".to_owned(),
        comment: "p1-ips-commit-skip-without-sentinel".to_owned(),
        exprs: vec![
            NftExpr::MetaLoad {
                key: MetaKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: META_IPS_VERDICT_PENDING.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::ImmediateVerdict(VerdictCode::Accept),
        ],
    });

    // Если в `ct mark` стоит `IPS_NO_FASTPATH` (0x2000), ядерно подавляем бит `IPS_BYPASS` (0x1000) в `meta mark`!
    rules.push(NftRuleSpec {
        chain: "ips_mark_commit".to_owned(),
        comment: "p1-ips-suppress-bypass-when-no-fastpath".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: MARK_IPS_NO_FASTPATH.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Neq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::MetaLoad {
                key: MetaKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: (!MARK_IPS_BYPASS).to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::MetaSetMark { sreg: NFT_REG_1 },
        ],
    });

    // Фиксируем `meta mark & 0x7FFFFFFF` (без сентинела 0x80000000) в `ct mark` и очищаем сентинел в `meta mark`
    let clear_sentinel_mask = !META_IPS_VERDICT_PENDING;
    let _ = MARK_IPS_MASK;
    rules.push(NftRuleSpec {
        chain: "ips_mark_commit".to_owned(),
        comment: "p1-ips-commit-verdict-and-clear-sentinel".to_owned(),
        exprs: vec![
            NftExpr::MetaLoad {
                key: MetaKey::Mark,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: clear_sentinel_mask.to_ne_bytes().to_vec(),
                xor: 0u32.to_ne_bytes().to_vec(),
            },
            NftExpr::CtSetMark { sreg: NFT_REG_1 },
            NftExpr::MetaSetMark { sreg: NFT_REG_1 },
        ],
    });

    // Проставление IPS-битов `MARK_IPS_L7_GUARD_REQ`/`MARK_IPS_DEEP_DPI_REQ`/`MARK_IPS_NO_FASTPATH`
    // выполняется непосредственно в `compile_policy_rule` на каждом разрешающем правиле с `ips_profile`,
    // после чего пакет попадает в `ips_forward` (prio 5) и `ips_mark_commit` (prio 10).
}

fn emit_bird2_control_plane_rules(ir: &PolicyIr, rules: &mut Vec<NftRuleSpec>) {
    let Some(dyn_cfg) = &ir.dynamic_routing else {
        return;
    };
    let cs6_mark: u32 = 4u32 << 16; // qos_class_id = 4 (CS6)

    if dyn_cfg.bgp.enabled {
        for n in &dyn_cfg.bgp.neighbors {
            let (nfproto, saddr_offset, saddr_bytes): (u8, u32, Vec<u8>) = match n.peer_ip {
                IpAddr::V4(v4) => (NFPROTO_IPV4, 12, v4.octets().to_vec()),
                IpAddr::V6(v6) => (NFPROTO_IPV6, 8, v6.octets().to_vec()),
            };
            let mut exprs = vec![
                NftExpr::MetaLoad {
                    key: MetaKey::IifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: ifname_padded(&n.interface),
                },
                NftExpr::MetaLoad {
                    key: MetaKey::NfProto,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: vec![nfproto],
                },
                // Строгая привязка BGP TCP/179 к IP соседа (исключает открытие 179 для 0.0.0.0/0!)
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: saddr_offset,
                    len: u32::try_from(saddr_bytes.len()).unwrap_or(4),
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: saddr_bytes,
                },
                NftExpr::MetaLoad {
                    key: MetaKey::L4Proto,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: vec![PROTO_TCP],
                },
                NftExpr::PayloadLoad {
                    base: PayloadBase::Transport,
                    offset: 2,
                    len: 2,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: 179u16.to_be_bytes().to_vec(),
                },
                NftExpr::ImmediateData {
                    dreg: NFT_REG_1,
                    data: cs6_mark.to_ne_bytes().to_vec(),
                },
                NftExpr::MetaSetMark { sreg: NFT_REG_1 },
                NftExpr::Counter,
                NftExpr::ImmediateVerdict(VerdictCode::Accept),
            ];
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("p1-bird2-bgp-in-{}", n.id),
                exprs: std::mem::take(&mut exprs),
            });
        }
    }

    if dyn_cfg.ospf.enabled {
        for area in &dyn_cfg.ospf.areas {
            for oif in &area.interfaces {
                if oif.passive {
                    continue;
                }
                rules.push(NftRuleSpec {
                    chain: "filter_input".to_owned(),
                    comment: format!("p1-bird2-ospf-in-{}", oif.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&oif.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::L4Proto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![89u8], // OSPF IP proto 89
                        },
                        NftExpr::ImmediateData {
                            dreg: NFT_REG_1,
                            data: cs6_mark.to_ne_bytes().to_vec(),
                        },
                        NftExpr::MetaSetMark { sreg: NFT_REG_1 },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Accept),
                    ],
                });
            }
        }
    }
}

fn emit_ipsec_and_dhcp_relay_input_rules(ir: &PolicyIr, rules: &mut Vec<NftRuleSpec>) {
    if ir.ipsec.enabled {
        for tunnel in &ir.ipsec.tunnels {
            for &peer_ip in &tunnel.remote_addrs {
                let (nfproto, saddr_offset, saddr_bytes): (u8, u32, Vec<u8>) = match peer_ip {
                    IpAddr::V4(v4) => (NFPROTO_IPV4, 12, v4.octets().to_vec()),
                    IpAddr::V6(v6) => (NFPROTO_IPV6, 8, v6.octets().to_vec()),
                };
                for (label, port) in [("ike", 500u16), ("nat-t", 4500u16)] {
                    rules.push(NftRuleSpec {
                        chain: "filter_input".to_owned(),
                        comment: format!("p1-ipsec-{label}-in-{}", tunnel.id),
                        exprs: vec![
                            NftExpr::MetaLoad {
                                key: MetaKey::NfProto,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: vec![nfproto],
                            },
                            NftExpr::PayloadLoad {
                                base: PayloadBase::Network,
                                offset: saddr_offset,
                                len: u32::try_from(saddr_bytes.len()).unwrap_or(4),
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: saddr_bytes.clone(),
                            },
                            NftExpr::MetaLoad {
                                key: MetaKey::L4Proto,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: vec![PROTO_UDP],
                            },
                            NftExpr::PayloadLoad {
                                base: PayloadBase::Transport,
                                offset: 2,
                                len: 2,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: port.to_be_bytes().to_vec(),
                            },
                            NftExpr::Counter,
                            NftExpr::ImmediateVerdict(VerdictCode::Accept),
                        ],
                    });
                }
                rules.push(NftRuleSpec {
                    chain: "filter_input".to_owned(),
                    comment: format!("p1-ipsec-esp-in-{}", tunnel.id),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::NfProto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![nfproto],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: saddr_offset,
                            len: u32::try_from(saddr_bytes.len()).unwrap_or(4),
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: saddr_bytes,
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::L4Proto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![50u8], // ESP IP proto 50
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Accept),
                    ],
                });
            }
        }
    }

    if ir.dhcp_relay.enabled {
        for iface in &ir.dhcp_relay.downstream_interfaces {
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("p1-dhcp-relay-client-in-{iface}"),
                exprs: vec![
                    NftExpr::MetaLoad {
                        key: MetaKey::IifName,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: ifname_padded(iface),
                    },
                    NftExpr::MetaLoad {
                        key: MetaKey::L4Proto,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: vec![PROTO_UDP],
                    },
                    NftExpr::PayloadLoad {
                        base: PayloadBase::Transport,
                        offset: 2,
                        len: 2,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: 67u16.to_be_bytes().to_vec(),
                    },
                    NftExpr::Counter,
                    NftExpr::ImmediateVerdict(VerdictCode::Accept),
                ],
            });
        }
        for &srv_ip in &ir.dhcp_relay.upstream_servers {
            let (nfproto, saddr_offset, saddr_bytes): (u8, u32, Vec<u8>) = match srv_ip {
                IpAddr::V4(v4) => (NFPROTO_IPV4, 12, v4.octets().to_vec()),
                IpAddr::V6(v6) => (NFPROTO_IPV6, 8, v6.octets().to_vec()),
            };
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("p1-dhcp-relay-reply-in-{srv_ip}"),
                exprs: vec![
                    NftExpr::MetaLoad {
                        key: MetaKey::NfProto,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: vec![nfproto],
                    },
                    NftExpr::PayloadLoad {
                        base: PayloadBase::Network,
                        offset: saddr_offset,
                        len: u32::try_from(saddr_bytes.len()).unwrap_or(4),
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: saddr_bytes,
                    },
                    NftExpr::MetaLoad {
                        key: MetaKey::L4Proto,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: vec![PROTO_UDP],
                    },
                    NftExpr::PayloadLoad {
                        base: PayloadBase::Transport,
                        offset: 2,
                        len: 2,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: 67u16.to_be_bytes().to_vec(),
                    },
                    NftExpr::Counter,
                    NftExpr::ImmediateVerdict(VerdictCode::Accept),
                ],
            });
        }
    }
}

fn emit_posture_quarantine_rules(
    ir: &PolicyIr,
    env: &NftCompileEnv,
    sets: &mut Vec<NftSetSpec>,
    rules: &mut Vec<NftRuleSpec>,
) {
    if env.posture_quarantine.is_empty() {
        return;
    }
    let q_v4: Vec<ipnet::Ipv4Net> = env
        .posture_quarantine
        .iter()
        .filter_map(|n| match n {
            IpNet::V4(v4) => Some(*v4),
            IpNet::V6(_) => None,
        })
        .collect();
    let q_v6: Vec<ipnet::Ipv6Net> = env
        .posture_quarantine
        .iter()
        .filter_map(|n| match n {
            IpNet::V6(v6) => Some(*v6),
            IpNet::V4(_) => None,
        })
        .collect();
    let rem_v4: Vec<ipnet::Ipv4Net> = ir
        .xdr_posture
        .remediation_allowlist
        .iter()
        .chain(env.posture_remediation_allowlist.iter())
        .filter_map(|n| match n {
            IpNet::V4(v4) => Some(*v4),
            IpNet::V6(_) => None,
        })
        .collect();
    let rem_v6: Vec<ipnet::Ipv6Net> = ir
        .xdr_posture
        .remediation_allowlist
        .iter()
        .chain(env.posture_remediation_allowlist.iter())
        .filter_map(|n| match n {
            IpNet::V6(v6) => Some(*v6),
            IpNet::V4(_) => None,
        })
        .collect();

    if !q_v4.is_empty() {
        sets.push(NftSetSpec {
            name: "posture_quarantine_v4".to_owned(),
            flags: NFT_SET_INTERVAL,
            key_type: NFT_TYPE_IPADDR,
            key_len: 4,
            elements: build_v4_interval_elements(&q_v4),
        });
        let mut exprs = vec![
            NftExpr::MetaLoad {
                key: MetaKey::NfProto,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![NFPROTO_IPV4],
            },
            NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: "posture_quarantine_v4".to_owned(),
                sreg: NFT_REG_1,
                invert: false,
            },
        ];
        if !rem_v4.is_empty() {
            sets.push(NftSetSpec {
                name: "posture_remediation_v4".to_owned(),
                flags: NFT_SET_INTERVAL,
                key_type: NFT_TYPE_IPADDR,
                key_len: 4,
                elements: build_v4_interval_elements(&rem_v4),
            });
            // Не делаем безусловный `Accept` до зональных ACL!
            // Отбрасываем трафик карантинного хоста к любым целям ВНЕ `@posture_remediation_v4`,
            // а трафик к remediation-целям передаём дальше в `fwd-ct-estab-accept` и зональные ACL (совпадает с policy-core).
            exprs.push(NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 16,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Lookup {
                set_name: "posture_remediation_v4".to_owned(),
                sreg: NFT_REG_1,
                invert: true,
            });
        }
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "p1-posture-quarantine-drop-v4".to_owned(),
            exprs,
        });
    }

    if !q_v6.is_empty() {
        sets.push(NftSetSpec {
            name: "posture_quarantine_v6".to_owned(),
            flags: NFT_SET_INTERVAL,
            key_type: NFT_TYPE_IP6ADDR,
            key_len: 16,
            elements: build_v6_interval_elements(&q_v6),
        });
        let mut exprs = vec![
            NftExpr::MetaLoad {
                key: MetaKey::NfProto,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![NFPROTO_IPV6],
            },
            NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 8,
                len: 16,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: "posture_quarantine_v6".to_owned(),
                sreg: NFT_REG_1,
                invert: false,
            },
        ];
        if !rem_v6.is_empty() {
            sets.push(NftSetSpec {
                name: "posture_remediation_v6".to_owned(),
                flags: NFT_SET_INTERVAL,
                key_type: NFT_TYPE_IP6ADDR,
                key_len: 16,
                elements: build_v6_interval_elements(&rem_v6),
            });
            exprs.push(NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 24,
                len: 16,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Lookup {
                set_name: "posture_remediation_v6".to_owned(),
                sreg: NFT_REG_1,
                invert: true,
            });
        }
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "p1-posture-quarantine-drop-v6".to_owned(),
            exprs,
        });
    }
}

const fn l4_iana(p: L4Proto) -> u8 {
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

/// Компилирует проверенные правила `BGP FlowSpec RX` (`ROUTE-03`) в цепочку `flowspec_ingress`.
fn emit_flowspec_rx_rules(ir: &PolicyIr, rules: &mut Vec<NftRuleSpec>) {
    for fs in &ir.flowspec_rx_rules {
        let nfproto = match fs.family {
            AddressFamily::Ipv4 => NFPROTO_IPV4,
            AddressFamily::Ipv6 => NFPROTO_IPV6,
        };
        let mut exprs = vec![
            NftExpr::MetaLoad {
                key: MetaKey::NfProto,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![nfproto],
            },
        ];

        // Dst prefix match
        match fs.dst_prefix {
            IpNet::V4(v4) => {
                let mask = v4.netmask().octets();
                let net_addr = v4.network().octets();
                exprs.push(NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: 16,
                    len: 4,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 4,
                    mask: mask.to_vec(),
                    xor: vec![0; 4],
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: net_addr.to_vec(),
                });
            }
            IpNet::V6(v6) => {
                let mask = v6.netmask().octets();
                let net_addr = v6.network().octets();
                exprs.push(NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: 24,
                    len: 16,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 16,
                    mask: mask.to_vec(),
                    xor: vec![0; 16],
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: net_addr.to_vec(),
                });
            }
        }

        if let Some(src_prefix) = fs.src_prefix {
            match src_prefix {
                IpNet::V4(v4) => {
                    exprs.push(NftExpr::PayloadLoad {
                        base: PayloadBase::Network,
                        offset: 12,
                        len: 4,
                        dreg: NFT_REG_1,
                    });
                    exprs.push(NftExpr::BitwiseMaskXor {
                        sreg: NFT_REG_1,
                        dreg: NFT_REG_1,
                        len: 4,
                        mask: v4.netmask().octets().to_vec(),
                        xor: vec![0; 4],
                    });
                    exprs.push(NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: v4.network().octets().to_vec(),
                    });
                }
                IpNet::V6(v6) => {
                    exprs.push(NftExpr::PayloadLoad {
                        base: PayloadBase::Network,
                        offset: 8,
                        len: 16,
                        dreg: NFT_REG_1,
                    });
                    exprs.push(NftExpr::BitwiseMaskXor {
                        sreg: NFT_REG_1,
                        dreg: NFT_REG_1,
                        len: 16,
                        mask: v6.netmask().octets().to_vec(),
                        xor: vec![0; 16],
                    });
                    exprs.push(NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: v6.network().octets().to_vec(),
                    });
                }
            }
        }

        if let Some(proto) = fs.protocol {
            exprs.push(NftExpr::MetaLoad {
                key: MetaKey::L4Proto,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![l4_iana(proto)],
            });
        }
        if let Some(dport) = fs.dst_port {
            exprs.push(NftExpr::PayloadLoad {
                base: PayloadBase::Transport,
                offset: 2,
                len: 2,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: dport.to_be_bytes().to_vec(),
            });
        }

        match fs.action {
            firewall_config::FlowSpecAction::Drop => {
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            }
            firewall_config::FlowSpecAction::RateLimitBps(bps) => {
                // Грубая оценка пакетов/с (1500 Б/пакет), инвертированный limit сбрасывает превышение
                let pps = (bps / 12_000).max(1);
                exprs.push(NftExpr::Limit {
                    rate: pps,
                    unit_secs: 1,
                    burst: u32::try_from(pps.min(100_000)).unwrap_or(100_000),
                    invert: true,
                });
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            }
        }

        rules.push(NftRuleSpec {
            chain: "flowspec_ingress".to_owned(),
            comment: format!("p2-flowspec-rx-{}", fs.id),
            exprs,
        });
    }
}
