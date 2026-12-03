//! Детерминированный компилятор `PolicyIr` в канонический набор цепочек и наборов `table inet firewall`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use firewall_config::{
    AddressFamily, BogonsFilterMode, CrossVlanHairpinSnat, EndpointMatch, ExternalDestSelector,
    InterfaceKind, L4Proto, NatMode, PortRange, RevocationOverlayV1, RuleAction, RuleChain,
    SnatMode, SshMode, ZoneRole,
};
use ipnet::IpNet;
use packet_core::{PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP};
use policy_ir::{CompiledRule, CtRuleLabel, PolicyIr};
use serde::{Deserialize, Serialize};

use crate::error::NetlinkError;
use crate::nft_expr::{
    CmpOp, CtLoadKey, MetaKey, NftExpr, PayloadBase, VerdictCode, ifname_padded, push_dnat_v4,
    push_dnat_v6, push_snat_v4, push_snat_v6,
};
use crate::uapi::{
    NF_ACCEPT, NF_DROP, NF_INET_FORWARD, NF_INET_LOCAL_IN, NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING,
    NF_INET_PRE_ROUTING, NF_IP_PRI_FILTER, NF_IP_PRI_NAT_DST, NF_IP_PRI_NAT_SRC, NF_IP_PRI_RAW,
    NFPROTO_IPV4, NFPROTO_IPV6, NFT_CT_STATE_ESTABLISHED, NFT_CT_STATE_INVALID,
    NFT_CT_STATE_RELATED, NFT_REG_1, NFT_SET_INTERVAL, NFT_TYPE_CT_LABEL, NFT_TYPE_INET_SERVICE,
    NFT_TYPE_IP6ADDR, NFT_TYPE_IPADDR, NFTA_FIB_F_IIF, NFTA_FIB_F_PRESENT, NFTA_FIB_F_SADDR,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetElemSpec {
    pub key: Vec<u8>,
    pub is_interval_end: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftSetSpec {
    pub name: String,
    pub flags: u32,
    pub key_type: u32,
    pub key_len: u32,
    pub elements: Vec<SetElemSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftChainSpec {
    pub name: String,
    pub chain_type: String,
    pub hooknum: u32,
    pub priority: i32,
    pub policy: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRuleSpec {
    pub chain: String,
    pub comment: String,
    pub exprs: Vec<NftExpr>,
}

/// Полный компилированный план таблицы `inet` для `NFNL_SUBSYS_NFTABLES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNftTable {
    pub table_name: String,
    pub sets: Vec<NftSetSpec>,
    pub chains: Vec<NftChainSpec>,
    pub rules: Vec<NftRuleSpec>,
}

/// Динамические runtime-данные, учитываемые при компиляции правил `nf_tables`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NftCompileEnv {
    pub dynamic_iface_ips: BTreeMap<String, Vec<IpAddr>>,
    pub emergency_edl_deny: Vec<IpNet>,
    pub revocation_overlay: RevocationOverlayV1,
    pub revoked_ct_labels: BTreeSet<CtRuleLabel>,
    pub dual_bind_web_ports: Vec<u16>,
    pub dual_bind_ssh_ports: Vec<u16>,
    pub enable_nftrace: bool,
}

/// Генерирует каноническую структуру `table inet firewall` из `PolicyIr` и `NftCompileEnv`.
pub fn compile_policy_to_nft(
    ir: &PolicyIr,
    env: &NftCompileEnv,
    table_name: &str,
) -> Result<CompiledNftTable, NetlinkError> {
    let mut sets = Vec::new();
    let mut rules = Vec::new();
    let mut set_counter = 0u32;

    // 1. Базовые именованные наборы (`@revoked_rule_gens`, `@edl_deny_v4`, `@edl_deny_v6`)
    let all_revoked: BTreeSet<CtRuleLabel> = env.revoked_ct_labels.clone();
    sets.push(NftSetSpec {
        name: "revoked_rule_gens".to_owned(),
        flags: 0,
        key_type: NFT_TYPE_CT_LABEL,
        key_len: 16,
        elements: all_revoked
            .iter()
            .map(|l| SetElemSpec {
                key: l.to_be_bytes().to_vec(),
                is_interval_end: false,
            })
            .collect(),
    });

    let mut edl_v4 = Vec::new();
    let mut edl_v6 = Vec::new();
    for net in env
        .emergency_edl_deny
        .iter()
        .chain(env.revocation_overlay.revoked_cidrs.iter().map(|e| &e.cidr))
    {
        match net {
            IpNet::V4(v4) => edl_v4.push(*v4),
            IpNet::V6(v6) => edl_v6.push(*v6),
        }
    }
    sets.push(NftSetSpec {
        name: "edl_deny_v4".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IPADDR,
        key_len: 4,
        elements: build_v4_interval_elements(&edl_v4),
    });
    sets.push(NftSetSpec {
        name: "edl_deny_v6".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IP6ADDR,
        key_len: 16,
        elements: build_v6_interval_elements(&edl_v6),
    });

    // 2. Пять канонических цепочек Edition 33
    let chains = vec![
        NftChainSpec {
            name: "raw_prerouting".to_owned(),
            chain_type: "filter".to_owned(),
            hooknum: NF_INET_PRE_ROUTING,
            priority: NF_IP_PRI_RAW,
            policy: NF_ACCEPT,
        },
        NftChainSpec {
            name: "nat_prerouting".to_owned(),
            chain_type: "nat".to_owned(),
            hooknum: NF_INET_PRE_ROUTING,
            priority: NF_IP_PRI_NAT_DST,
            policy: NF_ACCEPT,
        },
        NftChainSpec {
            name: "filter_input".to_owned(),
            chain_type: "filter".to_owned(),
            hooknum: NF_INET_LOCAL_IN,
            priority: NF_IP_PRI_FILTER,
            policy: NF_DROP,
        },
        NftChainSpec {
            name: "filter_forward".to_owned(),
            chain_type: "filter".to_owned(),
            hooknum: NF_INET_FORWARD,
            priority: NF_IP_PRI_FILTER,
            policy: NF_DROP,
        },
        NftChainSpec {
            name: "filter_output".to_owned(),
            chain_type: "filter".to_owned(),
            hooknum: NF_INET_LOCAL_OUT,
            priority: NF_IP_PRI_FILTER,
            policy: NF_ACCEPT,
        },
        NftChainSpec {
            name: "nat_postrouting".to_owned(),
            chain_type: "nat".to_owned(),
            hooknum: NF_INET_POST_ROUTING,
            priority: NF_IP_PRI_NAT_SRC,
            policy: NF_ACCEPT,
        },
    ];

    // Индексы интерфейсов и зон
    let mut ifaces_by_zone: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for iface in &ir.network.ordered_interfaces {
        if let Some(z) = &iface.zone {
            ifaces_by_zone
                .entry(z.clone())
                .or_default()
                .push(iface.name.clone());
        }
    }
    let strict_wan_ifaces: Vec<String> = ir
        .zones
        .iter()
        .filter(|z| z.bogons_filter == BogonsFilterMode::Strict)
        .flat_map(|z| ifaces_by_zone.get(&z.name).into_iter().flatten().cloned())
        .collect();

    // ==================== RAW PREROUTING ====================
    if env.enable_nftrace {
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "diag-nftrace".to_owned(),
            exprs: vec![NftExpr::MetaSetNftrace(1)],
        });
    }

    // Loopback notrack accept на lo
    {
        let mut exprs = meta_eq_str(MetaKey::IifName, "lo");
        exprs.push(NftExpr::Notrack);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "raw-lo-notrack".to_owned(),
            exprs,
        });
    }

    // Fake PMTUD drop (v4: icmp type 3 code 4 mtu < 576; v6: icmpv6 type 2 mtu < 1280)
    // В network byte order TCP/ICMP payload offset 6 len 2 => mtu (< 576 BE = 0x0240)
    {
        let mut exprs = Vec::new();
        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMP));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[3u8, 4u8]));
        exprs.extend(payload_cmp(
            PayloadBase::Transport,
            6,
            2,
            CmpOp::Lt,
            &576u16.to_be_bytes(),
        ));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "raw-fake-pmtud-v4".to_owned(),
            exprs,
        });
    }
    {
        let mut exprs = Vec::new();
        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[2u8]));
        exprs.extend(payload_cmp(
            PayloadBase::Transport,
            4,
            4,
            CmpOp::Lt,
            &1280u32.to_be_bytes(),
        ));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "raw-fake-pmtud-v6".to_owned(),
            exprs,
        });
    }

    // ::ffff:0:0/96 IPv4-mapped IPv6 drop на входе
    let mut v4_mapped_bytes = [0u8; 12];
    v4_mapped_bytes[10] = 0xff;
    v4_mapped_bytes[11] = 0xff;
    {
        let mut exprs = Vec::new();
        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
        exprs.extend(payload_eq(PayloadBase::Network, 8, &v4_mapped_bytes));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "raw-drop-v4mapped-src".to_owned(),
            exprs,
        });
    }

    // Strict uRPF (fib saddr . iif oif missing drop) для интерфейсов без DHCPv4/SLAAC
    for iface in &ir.network.ordered_interfaces {
        if matches!(iface.kind, InterfaceKind::VrfMgmt | InterfaceKind::Loopback)
            || iface.untagged_trunk
            || iface.master_vrf.is_some()
            || iface.dhcp4_client
            || iface.wan_slaac
        {
            continue;
        }
        let mut exprs = Vec::new();
        exprs.extend(meta_eq_str(MetaKey::IifName, &iface.name));
        exprs.push(NftExpr::FibPresentOif {
            flags: NFTA_FIB_F_SADDR | NFTA_FIB_F_IIF | NFTA_FIB_F_PRESENT,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: 0u32.to_ne_bytes().to_vec(),
        });
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: format!("raw-urpf-{}", iface.name),
            exprs,
        });
    }

    // Strict Bogons v4/v6 для external зон с bogons_filter: strict
    if !strict_wan_ifaces.is_empty() {
        let bogon_v4: Vec<ipnet::Ipv4Net> = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "0.0.0.0/8",
        ]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
        let bogon_v4_set = next_set_name(&mut set_counter, "bogons_v4");
        sets.push(NftSetSpec {
            name: bogon_v4_set.clone(),
            flags: NFT_SET_INTERVAL,
            key_type: NFT_TYPE_IPADDR,
            key_len: 4,
            elements: build_v4_interval_elements(&bogon_v4),
        });
        for ifname in &strict_wan_ifaces {
            let mut exprs = Vec::new();
            exprs.extend(meta_eq_str(MetaKey::IifName, ifname));
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.push(NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Lookup {
                set_name: bogon_v4_set.clone(),
                sreg: NFT_REG_1,
                invert: false,
            });
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "raw_prerouting".to_owned(),
                comment: format!("raw-bogon-v4-{ifname}"),
                exprs,
            });
        }
    }

    // ==================== NAT PREROUTING (DNAT + 1:1 inbound) ====================
    for dnat in ir.dnat_rules.values() {
        let allowed_iifs = collect_rule_ifaces(
            &dnat.ingress_zone,
            dnat.ingress_interface.as_deref(),
            &ifaces_by_zone,
        );
        let hairpin_iifs = collect_zones_ifaces(&dnat.hairpin.zones, &ifaces_by_zone);
        let all_dnat_iifs: BTreeSet<String> =
            allowed_iifs.into_iter().chain(hairpin_iifs).collect();

        let ext_ips = resolve_external_dest_ips(&dnat.original_destination, ir, env);
        let l4 = l4_proto_to_iana(dnat.protocol);
        for ext_ip in ext_ips {
            let mut exprs = Vec::new();
            if !all_dnat_iifs.is_empty() && all_dnat_iifs.len() == 1 {
                if let Some(iif) = all_dnat_iifs.iter().next() {
                    exprs.extend(meta_eq_str(MetaKey::IifName, iif));
                }
            }
            match ext_ip {
                IpNet::V4(net4) if dnat.family == AddressFamily::Ipv4 => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                    exprs.extend(match_ip_net_v4(16, net4));
                    exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4));
                    exprs.extend(payload_eq(
                        PayloadBase::Transport,
                        2,
                        &dnat.original_port.to_be_bytes(),
                    ));
                    if let IpAddr::V4(t4) = dnat.translate_to {
                        push_dnat_v4(&mut exprs, t4, Some(dnat.translate_port));
                        rules.push(NftRuleSpec {
                            chain: "nat_prerouting".to_owned(),
                            comment: format!("dnat-{}", dnat.id),
                            exprs,
                        });
                    }
                }
                IpNet::V6(net6) if dnat.family == AddressFamily::Ipv6 => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                    exprs.extend(match_ip_net_v6(24, net6));
                    exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4));
                    exprs.extend(payload_eq(
                        PayloadBase::Transport,
                        2,
                        &dnat.original_port.to_be_bytes(),
                    ));
                    if let IpAddr::V6(t6) = dnat.translate_to {
                        push_dnat_v6(&mut exprs, t6, Some(dnat.translate_port));
                        rules.push(NftRuleSpec {
                            chain: "nat_prerouting".to_owned(),
                            comment: format!("dnat-{}", dnat.id),
                            exprs,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    for nat11 in &ir.one_to_one_nat {
        if let (IpAddr::V4(ext4), IpAddr::V4(int4)) = (nat11.external_ip, nat11.internal_ip) {
            let mut exprs = Vec::new();
            exprs.extend(meta_eq_str(MetaKey::IifName, &nat11.external_interface));
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(payload_eq(PayloadBase::Network, 16, &ext4.octets()));
            push_dnat_v4(&mut exprs, int4, None);
            rules.push(NftRuleSpec {
                chain: "nat_prerouting".to_owned(),
                comment: format!("1to1-dnat-{}", nat11.id),
                exprs,
            });
        } else if let (IpAddr::V6(ext6), IpAddr::V6(int6)) = (nat11.external_ip, nat11.internal_ip)
        {
            let mut exprs = Vec::new();
            exprs.extend(meta_eq_str(MetaKey::IifName, &nat11.external_interface));
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 24, &ext6.octets()));
            push_dnat_v6(&mut exprs, int6, None);
            rules.push(NftRuleSpec {
                chain: "nat_prerouting".to_owned(),
                comment: format!("1to1-dnat-{}", nat11.id),
                exprs,
            });
        }
    }

    // ==================== FILTER INPUT (Zero-Trust Management Plane) ====================
    // 1. iif "lo" accept
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-lo-accept".to_owned(),
        exprs: vec![
            meta_eq_str(MetaKey::IifName, "lo"),
            vec![NftExpr::ImmediateVerdict(VerdictCode::Accept)],
        ]
        .into_iter()
        .flatten()
        .collect(),
    });
    // 2. ct state invalid drop
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-ct-invalid-drop".to_owned(),
        exprs: ct_state_mask_rule(NFT_CT_STATE_INVALID, VerdictCode::Drop),
    });
    // 3. @revoked_rule_gens СТРОГО ДО established,related
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-revoked-ct-label-drop".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Labels,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: "revoked_rule_gens".to_owned(),
                sreg: NFT_REG_1,
                invert: false,
            },
            NftExpr::Counter,
            NftExpr::ImmediateVerdict(VerdictCode::Drop),
        ],
    });
    // 4. ct state established,related accept
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-ct-estab-accept".to_owned(),
        exprs: ct_state_mask_rule(
            NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED,
            VerdictCode::Accept,
        ),
    });

    // 5. floating_vips с input_policy: drop
    for vip in &ir.network.vip_input_drop_ips {
        let mut exprs = Vec::new();
        match vip {
            IpNet::V4(v4) => {
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.addr().octets()));
            }
            IpNet::V6(v6) => {
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.addr().octets()));
            }
        }
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: "input-vip-drop".to_owned(),
            exprs,
        });
    }

    // 6. ICMPv6 NDP (RS/RA/NS/NA: type 133..=136) для базовой связности IPv6
    for icmpv6_type in [133u8, 134, 135, 136] {
        let mut exprs = Vec::new();
        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[icmpv6_type]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: format!("input-ndp-{icmpv6_type}"),
            exprs,
        });
    }

    // 7. management_auth (Web Portal + SSH через vrf-mgmt или разрешённые зоны + Dual-Bind порты)
    emit_management_input_rules(ir, env, &ifaces_by_zone, &mut rules);

    // 8. Явные INPUT правила из PolicyIr
    for r in &ir.rules {
        if r.chain == RuleChain::Input && r.schedule_active {
            compile_policy_rule(
                r,
                "filter_input",
                ir,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== FILTER FORWARD (Канонический порядок Edition 33) ====================
    // Стадия 2: ct state invalid drop
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-ct-invalid-drop".to_owned(),
        exprs: ct_state_mask_rule(NFT_CT_STATE_INVALID, VerdictCode::Drop),
    });

    // EDL аварийные блокировки (src или dst в @edl_deny_v4/v6)
    for (dir_name, offset4, offset6) in [("src", 12u32, 8u32), ("dst", 16u32, 24u32)] {
        let mut e4 = Vec::new();
        e4.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
        e4.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: offset4,
            len: 4,
            dreg: NFT_REG_1,
        });
        e4.push(NftExpr::Lookup {
            set_name: "edl_deny_v4".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e4.push(NftExpr::Counter);
        e4.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-edl-v4-{dir_name}"),
            exprs: e4,
        });

        let mut e6 = Vec::new();
        e6.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
        e6.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: offset6,
            len: 16,
            dreg: NFT_REG_1,
        });
        e6.push(NftExpr::Lookup {
            set_name: "edl_deny_v6".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e6.push(NftExpr::Counter);
        e6.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-edl-v6-{dir_name}"),
            exprs: e6,
        });
    }

    // Стадия 3: Pre-established отзыв по @revoked_rule_gens СТРОГО ДО established,related (RULE-05)
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-revoked-ct-label-drop".to_owned(),
        exprs: vec![
            NftExpr::CtLoad {
                key: CtLoadKey::Labels,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: "revoked_rule_gens".to_owned(),
                sreg: NFT_REG_1,
                invert: false,
            },
            NftExpr::Counter,
            NftExpr::ImmediateVerdict(VerdictCode::Drop),
        ],
    });

    // Стадия 4: ct state established,related accept
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-ct-estab-accept".to_owned(),
        exprs: ct_state_mask_rule(
            NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED,
            VerdictCode::Accept,
        ),
    });

    // Динамический Path-MTU MSS Clamping (PATH-01):
    // tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-dynamic-mss-clamp".to_owned(),
        exprs: vec![
            meta_u8_eq(MetaKey::L4Proto, PROTO_TCP),
            vec![
                NftExpr::PayloadLoad {
                    base: PayloadBase::Transport,
                    offset: 13,
                    len: 1,
                    dreg: NFT_REG_1,
                },
                NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 1,
                    mask: vec![0x06], // SYN(0x02) | RST(0x04)
                    xor: vec![0x00],
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: vec![0x02], // == SYN
                },
                NftExpr::RtLoadTcpMss { dreg: NFT_REG_1 },
                NftExpr::ByteorderHton16 {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                },
                NftExpr::ExthdrWriteTcpOptMss { sreg: NFT_REG_1 },
            ],
        ]
        .into_iter()
        .flatten()
        .collect(),
    });

    // Запрет прямого обращения к внутреннему IP translate_to с внешней зоны без DNAT (`ct status & dnat == 0`)
    let ext_zones: BTreeSet<String> = ir
        .zones
        .iter()
        .filter(|z| z.role == ZoneRole::External)
        .map(|z| z.name.clone())
        .collect();
    for dnat in ir.dnat_rules.values() {
        for ext_z in &ext_zones {
            let ext_iifs = ifaces_by_zone.get(ext_z).cloned().unwrap_or_default();
            for ext_iif in ext_iifs {
                let mut exprs = Vec::new();
                exprs.extend(meta_eq_str(MetaKey::IifName, &ext_iif));
                exprs.push(NftExpr::CtLoad {
                    key: CtLoadKey::Status,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 4,
                    mask: crate::uapi::IPS_DST_NAT.to_ne_bytes().to_vec(),
                    xor: 0u32.to_ne_bytes().to_vec(),
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: 0u32.to_ne_bytes().to_vec(),
                });
                match dnat.translate_to {
                    IpAddr::V4(v4) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                        exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets()));
                    }
                    IpAddr::V6(v6) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                        exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets()));
                    }
                }
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
                rules.push(NftRuleSpec {
                    chain: "filter_forward".to_owned(),
                    comment: format!("fwd-anti-dnat-bypass-{}-{}", dnat.id, ext_iif),
                    exprs,
                });
            }
        }
    }

    // Fail-closed: блокируем новые пакеты через динамический WAN интерфейс без IP
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client
            && iface.node_addresses.is_empty()
            && env
                .dynamic_iface_ips
                .get(&iface.name)
                .is_none_or(Vec::is_empty)
        {
            let mut exprs = Vec::new();
            exprs.extend(meta_eq_str(MetaKey::OifName, &iface.name));
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "filter_forward".to_owned(),
                comment: format!("fwd-fail-closed-dynamic-{}", iface.name),
                exprs,
            });
        }
    }

    // Стадия 7: Канонические правила `FORWARD` в порядке декларации (`first-match`)
    for r in &ir.rules {
        if r.chain == RuleChain::Forward && r.schedule_active {
            compile_policy_rule(
                r,
                "filter_forward",
                ir,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== FILTER OUTPUT ====================
    for r in &ir.rules {
        if r.chain == RuleChain::Output && r.schedule_active {
            compile_policy_rule(
                r,
                "filter_output",
                ir,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== NAT POSTROUTING (Hairpin, 1:1 Outbound, SNAT) ====================
    for dnat in ir.dnat_rules.values() {
        let mut same_subnet_iifs = Vec::new();
        let mut cross_vlan_iifs = Vec::new();
        for hz in &dnat.hairpin.zones {
            for ifname in ifaces_by_zone.get(hz).into_iter().flatten() {
                if let Some(iface) = ir.network.by_name.get(ifname) {
                    let is_same_subnet = iface
                        .node_addresses
                        .iter()
                        .any(|n| n.contains(&dnat.translate_to));
                    if is_same_subnet {
                        same_subnet_iifs.push(ifname.clone());
                    } else {
                        cross_vlan_iifs.push(ifname.clone());
                    }
                }
            }
        }
        // 1) Same-subnet hairpin: всегда masquerade для исключения асимметрии L2
        for ifname in same_subnet_iifs {
            let mut exprs = Vec::new();
            exprs.extend(meta_eq_str(MetaKey::IifName, &ifname));
            exprs.extend(meta_eq_str(MetaKey::OifName, &ifname));
            match dnat.translate_to {
                IpAddr::V4(v4) => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                    exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets()));
                }
                IpAddr::V6(v6) => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                    exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets()));
                }
            }
            exprs.push(NftExpr::Masquerade);
            rules.push(NftRuleSpec {
                chain: "nat_postrouting".to_owned(),
                comment: format!("post-hairpin-same-{}-{}", dnat.id, ifname),
                exprs,
            });
        }
        // 2) Cross-VLAN hairpin: если GatewayIp -> masquerade, если PreserveClientIp -> оставляем IP клиента
        if dnat.hairpin.cross_vlan_snat == CrossVlanHairpinSnat::GatewayIp {
            let mut dst_iifs = Vec::new();
            for iface in &ir.network.ordered_interfaces {
                if iface
                    .node_addresses
                    .iter()
                    .any(|n| n.contains(&dnat.translate_to))
                {
                    dst_iifs.push(iface.name.clone());
                }
            }
            for src_if in cross_vlan_iifs {
                for dst_if in &dst_iifs {
                    let mut exprs = Vec::new();
                    exprs.extend(meta_eq_str(MetaKey::IifName, &src_if));
                    exprs.extend(meta_eq_str(MetaKey::OifName, dst_if));
                    match dnat.translate_to {
                        IpAddr::V4(v4) => {
                            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                            exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets()));
                        }
                        IpAddr::V6(v6) => {
                            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                            exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets()));
                        }
                    }
                    exprs.push(NftExpr::Masquerade);
                    rules.push(NftRuleSpec {
                        chain: "nat_postrouting".to_owned(),
                        comment: format!("post-hairpin-x-{}-{}", dnat.id, src_if),
                        exprs,
                    });
                }
            }
        }
    }

    // 1:1 Outbound SNAT
    for nat11 in &ir.one_to_one_nat {
        let mut exprs = Vec::new();
        exprs.extend(meta_eq_str(MetaKey::OifName, &nat11.external_interface));
        match (nat11.internal_ip, nat11.external_ip) {
            (IpAddr::V4(int4), IpAddr::V4(ext4)) => {
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                exprs.extend(payload_eq(PayloadBase::Network, 12, &int4.octets()));
                push_snat_v4(&mut exprs, ext4, None);
                rules.push(NftRuleSpec {
                    chain: "nat_postrouting".to_owned(),
                    comment: format!("1to1-snat-{}", nat11.id),
                    exprs,
                });
            }
            (IpAddr::V6(int6), IpAddr::V6(ext6)) => {
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                exprs.extend(payload_eq(PayloadBase::Network, 8, &int6.octets()));
                push_snat_v6(&mut exprs, ext6, None);
                rules.push(NftRuleSpec {
                    chain: "nat_postrouting".to_owned(),
                    comment: format!("1to1-snat-{}", nat11.id),
                    exprs,
                });
            }
            _ => {}
        }
    }

    // Явные SNAT правила
    for snat in &ir.snat_rules {
        if snat.mode == SnatMode::None {
            continue;
        }
        let oifs = collect_rule_ifaces(
            &snat.egress_zone,
            snat.egress_interface.as_deref(),
            &ifaces_by_zone,
        );
        let iifs: Vec<Option<String>> = if snat.ingress_zones.is_empty() {
            vec![None]
        } else {
            collect_zones_ifaces(&snat.ingress_zones, &ifaces_by_zone)
                .into_iter()
                .map(Some)
                .collect()
        };
        for oif in oifs {
            for maybe_iif in &iifs {
                let mut exprs = Vec::new();
                if let Some(iif) = maybe_iif {
                    exprs.extend(meta_eq_str(MetaKey::IifName, iif));
                }
                exprs.extend(meta_eq_str(MetaKey::OifName, &oif));
                match snat.family {
                    AddressFamily::Ipv4 => exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4)),
                    AddressFamily::Ipv6 => exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6)),
                }
                match snat.mode {
                    SnatMode::None => {}
                    SnatMode::InterfaceIp => {
                        exprs.push(NftExpr::Masquerade);
                    }
                    SnatMode::StaticIp | SnatMode::StaticPool => {
                        if let Some(pool) = snat.static_source {
                            match pool {
                                IpNet::V4(v4) if snat.family == AddressFamily::Ipv4 => {
                                    let min = v4.network();
                                    let max = (snat.mode == SnatMode::StaticPool)
                                        .then_some(v4.broadcast());
                                    push_snat_v4(&mut exprs, min, max);
                                }
                                IpNet::V6(v6) if snat.family == AddressFamily::Ipv6 => {
                                    let min = v6.network();
                                    let max = (snat.mode == SnatMode::StaticPool)
                                        .then_some(v6.broadcast());
                                    push_snat_v6(&mut exprs, min, max);
                                }
                                _ => continue,
                            }
                        }
                    }
                }
                rules.push(NftRuleSpec {
                    chain: "nat_postrouting".to_owned(),
                    comment: format!("snat-{}-{oif}", snat.id),
                    exprs,
                });
            }
        }
    }

    Ok(CompiledNftTable {
        table_name: table_name.to_owned(),
        sets,
        chains,
        rules,
    })
}

fn compile_policy_rule(
    rule: &CompiledRule,
    target_chain: &str,
    ir: &PolicyIr,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
    out_rules: &mut Vec<NftRuleSpec>,
) -> Result<(), NetlinkError> {
    let iifs: Vec<Option<String>> = if rule.chain == RuleChain::Output {
        vec![None]
    } else {
        let list = collect_rule_ifaces(
            &rule.ingress_zone,
            rule.ingress_interface.as_deref(),
            ifaces_by_zone,
        );
        if list.is_empty() {
            return Ok(());
        }
        list.into_iter().map(Some).collect()
    };

    let oifs: Vec<Option<String>> = if rule.chain == RuleChain::Input {
        vec![None]
    } else {
        let list = collect_rule_ifaces(
            &rule.egress_zone,
            rule.egress_interface.as_deref(),
            ifaces_by_zone,
        );
        if list.is_empty() {
            return Ok(());
        }
        list.into_iter().map(Some).collect()
    };

    let src_exprs = build_endpoint_exprs(&rule.source, rule.family, true, ir, sets, set_counter)?;
    let dst_exprs = if rule.nat_mode == NatMode::Dnat
        && let Some(dnat_id) = &rule.dnat_ref
        && let Some(dnat) = ir.dnat_rules.get(dnat_id)
    {
        let mut e = Vec::new();
        // После nat_prerouting dst IP уже переписан на dnat.translate_to!
        match dnat.translate_to {
            IpAddr::V4(v4) => e.extend(payload_eq(PayloadBase::Network, 16, &v4.octets())),
            IpAddr::V6(v6) => e.extend(payload_eq(PayloadBase::Network, 24, &v6.octets())),
        }
        e
    } else {
        build_endpoint_exprs(&rule.destination, rule.family, false, ir, sets, set_counter)?
    };

    let port_exprs = build_ports_exprs(&rule.destination_ports, sets, set_counter);

    for iif in &iifs {
        for oif in &oifs {
            let mut exprs = Vec::new();
            if let Some(iname) = iif {
                exprs.extend(meta_eq_str(MetaKey::IifName, iname));
            }
            if let Some(oname) = oif {
                exprs.extend(meta_eq_str(MetaKey::OifName, oname));
            }
            let nfproto = match rule.family {
                AddressFamily::Ipv4 => NFPROTO_IPV4,
                AddressFamily::Ipv6 => NFPROTO_IPV6,
            };
            exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
            exprs.extend(src_exprs.clone());
            exprs.extend(dst_exprs.clone());

            if let Some(proto) = rule.protocol {
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4_proto_to_iana(proto)));
            }
            exprs.extend(port_exprs.clone());

            if rule.nat_mode == NatMode::Dnat {
                exprs.push(NftExpr::CtLoad {
                    key: CtLoadKey::Status,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::BitwiseMaskXor {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                    len: 4,
                    mask: crate::uapi::IPS_DST_NAT.to_ne_bytes().to_vec(),
                    xor: 0u32.to_ne_bytes().to_vec(),
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Neq,
                    data: 0u32.to_ne_bytes().to_vec(),
                });
            }

            if rule.synproxy_enabled {
                exprs.push(NftExpr::Synproxy {
                    mss: 1460,
                    wscale: 7,
                });
            }

            if rule.action == RuleAction::Allow {
                // Навешиваем 128-бит CtRuleLabel (rule_uid || rule_gen)
                exprs.push(NftExpr::ImmediateData {
                    dreg: NFT_REG_1,
                    data: rule.ct_label.to_be_bytes().to_vec(),
                });
                exprs.push(NftExpr::CtSetLabel { sreg: NFT_REG_1 });
            }

            exprs.push(NftExpr::Counter);
            if rule.log_enabled {
                exprs.push(NftExpr::Log {
                    group: 10,
                    prefix: format!("fw:{} ", rule.id),
                });
            }
            let verdict = match rule.action {
                RuleAction::Allow => VerdictCode::Accept,
                RuleAction::Deny | RuleAction::Drop | RuleAction::Reject => VerdictCode::Drop,
            };
            exprs.push(NftExpr::ImmediateVerdict(verdict));

            out_rules.push(NftRuleSpec {
                chain: target_chain.to_owned(),
                comment: format!("rule:{}", rule.id),
                exprs,
            });
        }
    }

    Ok(())
}

fn emit_management_input_rules(
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    rules: &mut Vec<NftRuleSpec>,
) {
    let mut allowed_ifaces = BTreeSet::new();
    let vrf_name = ir.management_auth.listen_vrf.as_str();
    if vrf_name == "in-band" {
        for ifname in ifaces_by_zone.get("mgmt").into_iter().flatten() {
            allowed_ifaces.insert(ifname.clone());
        }
    } else {
        for iface in &ir.network.ordered_interfaces {
            if iface.name == vrf_name || iface.master_vrf.as_deref() == Some(vrf_name) {
                allowed_ifaces.insert(iface.name.clone());
            }
        }
    }

    let mut web_ports: BTreeSet<u16> = env.dual_bind_web_ports.iter().copied().collect();
    if ir.management_auth.web_portal.enabled {
        web_ports.insert(ir.management_auth.web_portal.port);
    }

    let mut ssh_ports: BTreeSet<u16> = env.dual_bind_ssh_ports.iter().copied().collect();
    if ir.management_auth.ssh.mode != SshMode::Disabled {
        ssh_ports.insert(ir.management_auth.ssh.port);
    }

    let mut all_ports: BTreeSet<u16> = web_ports;
    all_ports.extend(ssh_ports);

    for ifname in allowed_ifaces {
        for port in &all_ports {
            for cidr in &ir.management_auth.web_portal.allowed_cidrs {
                let mut exprs = Vec::new();
                // В `vrf-mgmt` ядро доставляет ingress-пакет в LOCAL_IN с `iifname == "vrf-mgmt"` или slave.
                exprs.extend(meta_eq_str(MetaKey::IifName, &ifname));
                match cidr {
                    IpNet::V4(v4) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                        exprs.extend(match_ip_net_v4(12, *v4));
                    }
                    IpNet::V6(v6) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                        exprs.extend(match_ip_net_v6(8, *v6));
                    }
                }
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &port.to_be_bytes()));
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
                rules.push(NftRuleSpec {
                    chain: "filter_input".to_owned(),
                    comment: format!("mgmt-{ifname}-{port}"),
                    exprs,
                });
            }
        }
    }
}

fn build_endpoint_exprs(
    ep: &EndpointMatch,
    family: AddressFamily,
    is_source: bool,
    ir: &PolicyIr,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
) -> Result<Vec<NftExpr>, NetlinkError> {
    let off4 = if is_source { 12 } else { 16 };
    let off6 = if is_source { 8 } else { 24 };
    let (id, invert) = match ep {
        EndpointMatch::Any => return Ok(Vec::new()),
        EndpointMatch::Cidr(cidr) => {
            return match (family, cidr) {
                (AddressFamily::Ipv4, IpNet::V4(v4)) => Ok(match_ip_net_v4(off4, *v4)),
                (AddressFamily::Ipv6, IpNet::V6(v6)) => Ok(match_ip_net_v6(off6, *v6)),
                _ => Err(NetlinkError::CompileError(format!(
                    "несовпадение семейства адреса для CIDR {cidr}"
                ))),
            };
        }
        EndpointMatch::ObjectRef(id) => (id.as_str(), false),
        EndpointMatch::NegatedObjectRef(id) => (id.as_str(), true),
    };

    let Some(obj) = ir.objects.address_sets.get(id) else {
        return Err(NetlinkError::CompileError(format!(
            "объект адреса '{id}' не найден в PolicyIr"
        )));
    };
    match family {
        AddressFamily::Ipv4 => {
            let set_name = next_set_name(set_counter, &format!("obj_{id}_v4"));
            sets.push(NftSetSpec {
                name: set_name.clone(),
                flags: NFT_SET_INTERVAL,
                key_type: NFT_TYPE_IPADDR,
                key_len: 4,
                elements: build_v4_interval_and_range_elements(&obj.v4_cidrs, &obj.v4_ranges),
            });
            Ok(vec![
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: off4,
                    len: 4,
                    dreg: NFT_REG_1,
                },
                NftExpr::Lookup {
                    set_name,
                    sreg: NFT_REG_1,
                    invert,
                },
            ])
        }
        AddressFamily::Ipv6 => {
            let set_name = next_set_name(set_counter, &format!("obj_{id}_v6"));
            sets.push(NftSetSpec {
                name: set_name.clone(),
                flags: NFT_SET_INTERVAL,
                key_type: NFT_TYPE_IP6ADDR,
                key_len: 16,
                elements: build_v6_interval_and_range_elements(&obj.v6_cidrs, &obj.v6_ranges),
            });
            Ok(vec![
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: off6,
                    len: 16,
                    dreg: NFT_REG_1,
                },
                NftExpr::Lookup {
                    set_name,
                    sreg: NFT_REG_1,
                    invert,
                },
            ])
        }
    }
}

fn build_ports_exprs(
    ports: &[PortRange],
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
) -> Vec<NftExpr> {
    if ports.is_empty() {
        return Vec::new();
    }
    if ports.len() == 1 && ports[0].start == ports[0].end {
        return payload_eq(PayloadBase::Transport, 2, &ports[0].start.to_be_bytes());
    }
    let set_name = next_set_name(set_counter, "ports");
    let elements = build_port_interval_elements(ports);
    sets.push(NftSetSpec {
        name: set_name.clone(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_INET_SERVICE,
        key_len: 2,
        elements,
    });
    vec![
        NftExpr::PayloadLoad {
            base: PayloadBase::Transport,
            offset: 2,
            len: 2,
            dreg: NFT_REG_1,
        },
        NftExpr::Lookup {
            set_name,
            sreg: NFT_REG_1,
            invert: false,
        },
    ]
}

fn ct_state_mask_rule(state_mask: u32, verdict: VerdictCode) -> Vec<NftExpr> {
    vec![
        NftExpr::CtLoad {
            key: CtLoadKey::State,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: state_mask.to_ne_bytes().to_vec(),
            xor: 0u32.to_ne_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Neq,
            data: 0u32.to_ne_bytes().to_vec(),
        },
        NftExpr::Counter,
        NftExpr::ImmediateVerdict(verdict),
    ]
}

fn meta_u8_eq(key: MetaKey, val: u8) -> Vec<NftExpr> {
    vec![
        NftExpr::MetaLoad {
            key,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: vec![val],
        },
    ]
}

fn meta_eq_str(key: MetaKey, s: &str) -> Vec<NftExpr> {
    vec![
        NftExpr::MetaLoad {
            key,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: ifname_padded(s),
        },
    ]
}

fn payload_eq(base: PayloadBase, offset: u32, bytes: &[u8]) -> Vec<NftExpr> {
    vec![
        NftExpr::PayloadLoad {
            base,
            offset,
            len: u32::try_from(bytes.len()).unwrap_or(1),
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: bytes.to_vec(),
        },
    ]
}

fn payload_cmp(base: PayloadBase, offset: u32, len: u32, op: CmpOp, bytes: &[u8]) -> Vec<NftExpr> {
    vec![
        NftExpr::PayloadLoad {
            base,
            offset,
            len,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op,
            data: bytes.to_vec(),
        },
    ]
}

fn match_ip_net_v4(offset: u32, net: ipnet::Ipv4Net) -> Vec<NftExpr> {
    if net.prefix_len() == 32 {
        return payload_eq(PayloadBase::Network, offset, &net.addr().octets());
    }
    let mask = net.netmask().octets();
    let network = net.network().octets();
    vec![
        NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset,
            len: 4,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: mask.to_vec(),
            xor: 0u32.to_be_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: network.to_vec(),
        },
    ]
}

fn match_ip_net_v6(offset: u32, net: ipnet::Ipv6Net) -> Vec<NftExpr> {
    if net.prefix_len() == 128 {
        return payload_eq(PayloadBase::Network, offset, &net.addr().octets());
    }
    let mask = net.netmask().octets();
    let network = net.network().octets();
    vec![
        NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset,
            len: 16,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 16,
            mask: mask.to_vec(),
            xor: [0u8; 16].to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: network.to_vec(),
        },
    ]
}

fn next_set_name(counter: &mut u32, hint: &str) -> String {
    *counter += 1;
    let clean: String = hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(16)
        .collect();
    format!("s{}_{clean}", *counter)
}

fn collect_rule_ifaces(
    zone: &str,
    explicit: Option<&str>,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(e) = explicit {
        return vec![e.to_owned()];
    }
    ifaces_by_zone.get(zone).cloned().unwrap_or_default()
}

fn collect_zones_ifaces(
    zones: &[String],
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for z in zones {
        if let Some(list) = ifaces_by_zone.get(z) {
            out.extend(list.iter().cloned());
        }
    }
    out
}

fn resolve_external_dest_ips(
    sel: &ExternalDestSelector,
    ir: &PolicyIr,
    env: &NftCompileEnv,
) -> Vec<IpNet> {
    match sel {
        ExternalDestSelector::Cidr(c) => vec![*c],
        ExternalDestSelector::InterfaceIp(ifname) => {
            let mut out = Vec::new();
            if let Some(iface) = ir.network.by_name.get(ifname) {
                for n in &iface.node_addresses {
                    out.push(IpNet::from(n.addr()));
                }
                for v in &iface.floating_vips {
                    out.push(IpNet::from(v.address.addr()));
                }
            }
            if let Some(dyn_ips) = env.dynamic_iface_ips.get(ifname) {
                for ip in dyn_ips {
                    out.push(IpNet::from(*ip));
                }
            }
            out
        }
    }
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

fn build_v4_interval_elements(nets: &[ipnet::Ipv4Net]) -> Vec<SetElemSpec> {
    build_v4_interval_and_range_elements(nets, &[])
}

fn build_v4_interval_and_range_elements(
    nets: &[ipnet::Ipv4Net],
    ip_ranges: &[(Ipv4Addr, Ipv4Addr)],
) -> Vec<SetElemSpec> {
    let mut ranges: Vec<(u32, u32)> = nets
        .iter()
        .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
        .chain(ip_ranges.iter().map(|&(a, b)| {
            let ua = u32::from(a);
            let ub = u32::from(b);
            if ua <= ub { (ua, ub) } else { (ub, ua) }
        }))
        .collect();
    merge_ranges(&mut ranges);
    let mut elems = Vec::new();
    for (start, end) in ranges {
        elems.push(SetElemSpec {
            key: Ipv4Addr::from(start).octets().to_vec(),
            is_interval_end: false,
        });
        if end < u32::MAX {
            elems.push(SetElemSpec {
                key: Ipv4Addr::from(end + 1).octets().to_vec(),
                is_interval_end: true,
            });
        }
    }
    elems
}

fn build_v6_interval_elements(nets: &[ipnet::Ipv6Net]) -> Vec<SetElemSpec> {
    build_v6_interval_and_range_elements(nets, &[])
}

fn build_v6_interval_and_range_elements(
    nets: &[ipnet::Ipv6Net],
    ip_ranges: &[(Ipv6Addr, Ipv6Addr)],
) -> Vec<SetElemSpec> {
    let mut ranges: Vec<(u128, u128)> = nets
        .iter()
        .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
        .chain(ip_ranges.iter().map(|&(a, b)| {
            let ua = u128::from(a);
            let ub = u128::from(b);
            if ua <= ub { (ua, ub) } else { (ub, ua) }
        }))
        .collect();
    merge_ranges(&mut ranges);
    let mut elems = Vec::new();
    for (start, end) in ranges {
        elems.push(SetElemSpec {
            key: Ipv6Addr::from(start).octets().to_vec(),
            is_interval_end: false,
        });
        if end < u128::MAX {
            elems.push(SetElemSpec {
                key: Ipv6Addr::from(end + 1).octets().to_vec(),
                is_interval_end: true,
            });
        }
    }
    elems
}

fn build_port_interval_elements(ports: &[PortRange]) -> Vec<SetElemSpec> {
    let mut ranges: Vec<(u16, u16)> = ports.iter().map(|p| (p.start, p.end)).collect();
    merge_ranges(&mut ranges);
    let mut elems = Vec::new();
    for (start, end) in ranges {
        elems.push(SetElemSpec {
            key: start.to_be_bytes().to_vec(),
            is_interval_end: false,
        });
        if end < u16::MAX {
            elems.push(SetElemSpec {
                key: (end + 1).to_be_bytes().to_vec(),
                is_interval_end: true,
            });
        }
    }
    elems
}

fn merge_ranges<T>(ranges: &mut Vec<(T, T)>)
where
    T: Copy + Ord + std::ops::Sub<Output = T> + From<u8>,
{
    if ranges.is_empty() {
        return;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for &(s, e) in &ranges[1..] {
        let adjacent = s <= cur.1 || (s > T::from(0) && (s - T::from(1)) <= cur.1);
        if adjacent {
            if e > cur.1 {
                cur.1 = e;
            }
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    *ranges = merged;
}
