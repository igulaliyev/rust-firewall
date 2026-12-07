//! Pure-Rust компилятор монопольной L2-таблицы `table bridge firewall` (`NFPROTO_BRIDGE = 7`)
//! для профиля `P2 VLAN-aware Bridge + SVI` / `Transparent Bridge` (**строго без `br_netfilter`**):
//! - Правило №1 (RFC 6980 / RFC 7113): безусловный отброс IPv6-фрагментов (`ip6 nexthdr 44`);
//! - `IPv6 RA Guard` (`mitm6`): отброс `nd-router-advert (134)` и `nd-redirect (137)` с untrusted-портов;
//! - `DHCP / DHCPv6 Snooping`: ответы сервера с `trusted_dhcp` → `nflog` (группа `21`) + `accept`,
//!   с остальных портов → `log("L2_ROGUE_DHCP") + drop`;
//! - `DAI` (`@dai_bindings_v4`, ключ 28 Б: `ifname(16) + mac(6) + pad(2) + ipv4(4)`) и
//!   `NDP Inspection` (`@ndp_bindings_v6`, ключ 40 Б: `ifname(16) + mac(6) + pad(2) + ipv6(16)`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use packet_core::{PROTO_ICMPV6, PROTO_UDP};
use policy_ir::{PolicyIr, parse_mac_str};

use crate::nft_compiler::{
    CompiledNftTable, NftChainHook, NftChainSpec, NftRuleSpec, NftSetSpec, SetElemSpec,
};
use crate::nft_expr::{CmpOp, MetaKey, NftExpr, PayloadBase, VerdictCode, ifname_padded};
use crate::uapi::{
    ETH_P_8021AD, ETH_P_8021Q, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, NF_ACCEPT, NF_BR_FORWARD,
    NF_BR_PRE_ROUTING, NF_BR_PRI_FILTER_BRIDGED, NF_BR_PRI_FIRST, NFPROTO_BRIDGE, NFT_REG_1,
    NFT_REG_2, NFT_REG32_06, NFT_TYPE_INTEGER,
};

/// Группа `nfnetlink_log` для пассивного DHCPv4/DHCPv6 Snooping и алертов `L2_ROGUE_DHCP`.
pub const BRIDGE_DHCP_SNOOP_NFLOG_GROUP: u16 = 21;

/// Кодирует 28-байтный ключ элемента `@dai_bindings_v4`: `ifname(16) + mac(6) + 0x0000 + ipv4(4)`.
#[must_use]
pub fn encode_dai_v4_key(ifname: &str, mac: [u8; 6], ip: Ipv4Addr) -> Vec<u8> {
    let mut key = Vec::with_capacity(28);
    key.extend_from_slice(&ifname_padded(ifname));
    key.extend_from_slice(&mac);
    key.extend_from_slice(&[0u8, 0u8]);
    key.extend_from_slice(&ip.octets());
    key
}

/// Кодирует 40-байтный ключ элемента `@ndp_bindings_v6`: `ifname(16) + mac(6) + 0x0000 + ipv6(16)`.
#[must_use]
pub fn encode_ndp_v6_key(ifname: &str, mac: [u8; 6], ip: Ipv6Addr) -> Vec<u8> {
    let mut key = Vec::with_capacity(40);
    key.extend_from_slice(&ifname_padded(ifname));
    key.extend_from_slice(&mac);
    key.extend_from_slice(&[0u8, 0u8]);
    key.extend_from_slice(&ip.octets());
    key
}

/// Компилирует монопольную таблицу `table bridge <table_name>` из `PolicyIr::bridge_profiles`.
#[must_use]
pub fn compile_bridge_table(ir: &PolicyIr, table_name: &str) -> CompiledNftTable {
    let chains = vec![
        NftChainSpec {
            name: "bridge_prerouting".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_BR_PRE_ROUTING,
                priority: NF_BR_PRI_FIRST,
                policy: NF_ACCEPT,
            }),
        },
        NftChainSpec {
            name: "bridge_forward".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_BR_FORWARD,
                priority: NF_BR_PRI_FILTER_BRIDGED,
                policy: NF_ACCEPT,
            }),
        },
    ];

    let mut dai_v4_elems = Vec::new();
    let mut ndp_v6_elems = Vec::new();
    for bp in &ir.bridge_profiles {
        for bind in &bp.static_bindings {
            let Some(mac) = parse_mac_str(&bind.mac) else {
                continue;
            };
            match bind.ip {
                IpAddr::V4(v4) => dai_v4_elems.push(SetElemSpec {
                    key: encode_dai_v4_key(&bind.port, mac, v4),
                    is_interval_end: false,
                }),
                IpAddr::V6(v6) => ndp_v6_elems.push(SetElemSpec {
                    key: encode_ndp_v6_key(&bind.port, mac, v6),
                    is_interval_end: false,
                }),
            }
        }
    }

    let sets = vec![
        NftSetSpec {
            name: "dai_bindings_v4".to_owned(),
            flags: 0,
            key_type: NFT_TYPE_INTEGER,
            key_len: 28,
            elements: dai_v4_elems,
        },
        NftSetSpec {
            name: "ndp_bindings_v6".to_owned(),
            flags: 0,
            key_type: NFT_TYPE_INTEGER,
            key_len: 40,
            elements: ndp_v6_elems,
        },
    ];

    let mut rules = Vec::new();

    // ПРАВИЛО №1 (IFACE-05, RFC 6980 / RFC 7113):
    // Без br_netfilter ядро не пересобирает IPv6-фрагменты на L2 — отбрасываем любой пакет,
    // содержащий Fragment Header (44) в ЛЮБОМ месте цепочки IPv6 Extension Headers (`exthdr frag exists`)!
    rules.push(NftRuleSpec {
        chain: "bridge_prerouting".to_owned(),
        comment: "p2-bridge-drop-ipv6-frag-rfc6980".to_owned(),
        exprs: vec![
            NftExpr::MetaLoad {
                key: MetaKey::Protocol,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: ETH_P_IPV6.to_be_bytes().to_vec(),
            },
            NftExpr::ExthdrIpv6Present {
                hdr_type: 44,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![1u8],
            },
            NftExpr::Counter,
            NftExpr::ImmediateVerdict(VerdictCode::Drop),
        ],
    });

    // ПРАВИЛО №2: отбрасываем IPv4-фрагменты (MF или non-zero fragment offset: `frag-off & 0x3fff != 0`),
    // исключая обход L2 DHCP Guard через фрагментацию на уровне L2.
    rules.push(NftRuleSpec {
        chain: "bridge_prerouting".to_owned(),
        comment: "p2-bridge-drop-ipv4-frag".to_owned(),
        exprs: vec![
            NftExpr::MetaLoad {
                key: MetaKey::Protocol,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: ETH_P_IP.to_be_bytes().to_vec(),
            },
            NftExpr::PayloadLoad {
                base: PayloadBase::Network,
                offset: 6,
                len: 2,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 2,
                mask: vec![0x3f, 0xff],
                xor: vec![0x00, 0x00],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Neq,
                data: vec![0x00, 0x00],
            },
            NftExpr::Counter,
            NftExpr::ImmediateVerdict(VerdictCode::Drop),
        ],
    });

    // ПРАВИЛО №3 (Защита от double-tagged QinQ обхода L2-фильтров):
    // Ядро снимает в `skb->vlan_tci` только внешний тег; вложенные 802.1Q / 802.1ad кадры
    // оставляют `meta protocol == 0x8100 / 0x88a8` и обходят проверки `0x0800/0x86dd/0x0806` — отбрасываем!
    for (tag, eth_proto) in [("8021q", ETH_P_8021Q), ("8021ad", ETH_P_8021AD)] {
        rules.push(NftRuleSpec {
            chain: "bridge_prerouting".to_owned(),
            comment: format!("p2-bridge-drop-qinq-double-tag-{tag}"),
            exprs: vec![
                NftExpr::MetaLoad {
                    key: MetaKey::Protocol,
                    dreg: NFT_REG_1,
                },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: eth_proto.to_be_bytes().to_vec(),
                },
                NftExpr::Counter,
                NftExpr::ImmediateVerdict(VerdictCode::Drop),
            ],
        });
    }

    for bp in &ir.bridge_profiles {
        for port in &bp.ports {
            // 1. IPv6 RA Guard (`mitm6`): nd-router-advert (134) и nd-redirect (137)
            // Используем `meta l4proto == icmpv6` и `PayloadBase::Transport` — ядро само проходит IPv6 Extension Headers!
            if port.ra_guard && !port.trusted_ra {
                for (label, icmp_type) in [("ra", 134u8), ("redirect", 137u8)] {
                    rules.push(NftRuleSpec {
                        chain: "bridge_prerouting".to_owned(),
                        comment: format!("p2-bridge-raguard-{}-{label}", port.name),
                        exprs: vec![
                            NftExpr::MetaLoad {
                                key: MetaKey::IifName,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: ifname_padded(&port.name),
                            },
                            NftExpr::MetaLoad {
                                key: MetaKey::Protocol,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: ETH_P_IPV6.to_be_bytes().to_vec(),
                            },
                            NftExpr::MetaLoad {
                                key: MetaKey::L4Proto,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: vec![PROTO_ICMPV6],
                            },
                            NftExpr::PayloadLoad {
                                base: PayloadBase::Transport,
                                offset: 0,
                                len: 1,
                                dreg: NFT_REG_1,
                            },
                            NftExpr::Cmp {
                                sreg: NFT_REG_1,
                                op: CmpOp::Eq,
                                data: vec![icmp_type],
                            },
                            NftExpr::Counter,
                            NftExpr::ImmediateVerdict(VerdictCode::Drop),
                        ],
                    });
                }
            }

            // 2. DHCPv4 (client dport 68 / server sport 67) и DHCPv6 (client dport 546 / server sport 547)
            // Используем `meta l4proto == udp` и `PayloadBase::Transport` (защита от IP options и IPv6 ExtHdrs).
            if port.trusted_dhcp {
                // Доверенный uplink: копируем ответы DHCP/DHCPv6 сервера (dport 68 / 546) в nflog (группа 21)
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-dhcp4-snoop-trusted-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IP,
                        2,
                        68,
                        true,
                        "fw-dhcp4-snoop",
                    ),
                });
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-dhcp6-snoop-trusted-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IPV6,
                        2,
                        546,
                        true,
                        "fw-dhcp6-snoop",
                    ),
                });
            } else if port.dhcp_snooping {
                // Недоверенный access-порт: блокируем любой Rogue DHCP/DHCPv6 Server независимо от эфемерного sport!
                // Дропаем по целевому клиентскому порту (`dport == 68` / `546`) И по серверному порту (`sport == 67` / `547`).
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-rogue-dhcp4-dport-drop-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IP,
                        2,
                        68,
                        false,
                        "L2_ROGUE_DHCP",
                    ),
                });
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-rogue-dhcp4-sport-drop-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IP,
                        0,
                        67,
                        false,
                        "L2_ROGUE_DHCP",
                    ),
                });
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-rogue-dhcp6-dport-drop-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IPV6,
                        2,
                        546,
                        false,
                        "L2_ROGUE_DHCP",
                    ),
                });
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-rogue-dhcp6-sport-drop-{}", port.name),
                    exprs: bridge_udp_port_exprs(
                        &port.name,
                        ETH_P_IPV6,
                        0,
                        547,
                        false,
                        "L2_ROGUE_DHCP",
                    ),
                });
            }

            // 3. DAI (`Dynamic ARP Inspection`): проверка (iifname, ether saddr, arp spa) И (iifname, arp sha, arp spa) в `@dai_bindings_v4`
            if port.dai && !port.trusted_dhcp {
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-dai-enforce-{}", port.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&port.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::Protocol,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ETH_P_ARP.to_be_bytes().to_vec(),
                        },
                        // Собираем 28-байтный составной ключ в смежных регистрах REG_1 (0..16), REG_2 (16..24), REG32_06 (24..28)
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::LinkLayer,
                            offset: 6,
                            len: 6,
                            dreg: NFT_REG_2,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: 14,
                            len: 4,
                            dreg: NFT_REG32_06,
                        },
                        NftExpr::Lookup {
                            set_name: "dai_bindings_v4".to_owned(),
                            sreg: NFT_REG_1,
                            invert: true,
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Drop),
                    ],
                });
                // Второе правило DAI: проверяем ARP Sender Hardware Address (`arp.sha` по смещению Network+8) в `@dai_bindings_v4`
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-dai-arp-sha-enforce-{}", port.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&port.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::Protocol,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ETH_P_ARP.to_be_bytes().to_vec(),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: 8,
                            len: 6,
                            dreg: NFT_REG_2,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: 14,
                            len: 4,
                            dreg: NFT_REG32_06,
                        },
                        NftExpr::Lookup {
                            set_name: "dai_bindings_v4".to_owned(),
                            sreg: NFT_REG_1,
                            invert: true,
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Drop),
                    ],
                });
            }

            // 4. NDP Inspection (`nd-neighbor-advert` type 136 + опция Target Link-Layer Address type 2,
            // а также non-DAD `nd-neighbor-solicit` type 135) против `@ndp_bindings_v6`:
            // проверяем ICMPv6 Target Address / `ip6.saddr` через `meta l4proto == icmpv6` + `PayloadBase::Transport`.
            if port.ndp_inspection && !port.trusted_ra {
                // 4а. NA (type 136): `(iifname, ether.saddr, target_address)` обязан быть в `@ndp_bindings_v6`
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-ndp-inspect-{}", port.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&port.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::Protocol,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ETH_P_IPV6.to_be_bytes().to_vec(),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::L4Proto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![PROTO_ICMPV6],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 0,
                            len: 1,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![136u8],
                        },
                        // 40-байтный ключ: ifname (0..16), ether saddr (16..24), ICMPv6 NA Target Address (24..40)
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::LinkLayer,
                            offset: 6,
                            len: 6,
                            dreg: NFT_REG_2,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 8,
                            len: 16,
                            dreg: NFT_REG32_06,
                        },
                        NftExpr::Lookup {
                            set_name: "ndp_bindings_v6".to_owned(),
                            sreg: NFT_REG_1,
                            invert: true,
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Drop),
                    ],
                });

                // 4б. NA (type 136) с опцией Target Link-Layer Address (RFC 4861 §4.6.1: type=2, len=1 на offset 24):
                // проверяем `(iifname, option_mac[Transport+26..32], target_address)` против `@ndp_bindings_v6`,
                // исключая подмену MAC внутри ICMPv6 NA при легитимном L2 `ether.saddr`.
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-ndp-inspect-na-tlla-{}", port.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&port.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::Protocol,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ETH_P_IPV6.to_be_bytes().to_vec(),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::L4Proto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![PROTO_ICMPV6],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 0,
                            len: 1,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![136u8],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 24,
                            len: 2,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![2u8, 1u8],
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 26,
                            len: 6,
                            dreg: NFT_REG_2,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 8,
                            len: 16,
                            dreg: NFT_REG32_06,
                        },
                        NftExpr::Lookup {
                            set_name: "ndp_bindings_v6".to_owned(),
                            sreg: NFT_REG_1,
                            invert: true,
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Drop),
                    ],
                });

                // 4в. Non-DAD Neighbor Solicitation (type 135, `ip6.saddr != ::`):
                // предотвращает отравление кэша соседей через поддельный NS (RFC 4861 §7.2.3).
                rules.push(NftRuleSpec {
                    chain: "bridge_prerouting".to_owned(),
                    comment: format!("p2-bridge-ndp-inspect-ns-{}", port.name),
                    exprs: vec![
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ifname_padded(&port.name),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::Protocol,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: ETH_P_IPV6.to_be_bytes().to_vec(),
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::L4Proto,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![PROTO_ICMPV6],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Transport,
                            offset: 0,
                            len: 1,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Eq,
                            data: vec![135u8],
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: 8,
                            len: 16,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::Cmp {
                            sreg: NFT_REG_1,
                            op: CmpOp::Neq,
                            data: vec![0u8; 16],
                        },
                        NftExpr::MetaLoad {
                            key: MetaKey::IifName,
                            dreg: NFT_REG_1,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::LinkLayer,
                            offset: 6,
                            len: 6,
                            dreg: NFT_REG_2,
                        },
                        NftExpr::PayloadLoad {
                            base: PayloadBase::Network,
                            offset: 8,
                            len: 16,
                            dreg: NFT_REG32_06,
                        },
                        NftExpr::Lookup {
                            set_name: "ndp_bindings_v6".to_owned(),
                            sreg: NFT_REG_1,
                            invert: true,
                        },
                        NftExpr::Counter,
                        NftExpr::ImmediateVerdict(VerdictCode::Drop),
                    ],
                });
            }
        }
    }

    CompiledNftTable {
        table_name: table_name.to_owned(),
        table_family: NFPROTO_BRIDGE,
        sets,
        maps: Vec::new(),
        flowtables: Vec::new(),
        chains,
        rules,
    }
}

fn bridge_udp_port_exprs(
    ifname: &str,
    eth_proto: u16,
    transport_port_offset: u32,
    port: u16,
    allow_trusted: bool,
    log_prefix: &str,
) -> Vec<NftExpr> {
    let mut exprs = vec![
        NftExpr::MetaLoad {
            key: MetaKey::IifName,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: ifname_padded(ifname),
        },
        NftExpr::MetaLoad {
            key: MetaKey::Protocol,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: eth_proto.to_be_bytes().to_vec(),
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
            offset: transport_port_offset,
            len: 2,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: CmpOp::Eq,
            data: port.to_be_bytes().to_vec(),
        },
        NftExpr::Log {
            group: BRIDGE_DHCP_SNOOP_NFLOG_GROUP,
            prefix: log_prefix.to_owned(),
        },
        NftExpr::Counter,
    ];
    exprs.push(NftExpr::ImmediateVerdict(if allow_trusted {
        VerdictCode::Accept
    } else {
        VerdictCode::Drop
    }));
    exprs
}
