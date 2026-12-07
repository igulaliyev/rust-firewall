//! Детерминированный компилятор `PolicyIr` в канонический набор цепочек и наборов `table inet firewall`
//! + `table arp firewall` + аварийную таблицу `Boot Lockdown`.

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
    IPS_DST_NAT, NF_ACCEPT, NF_ARP_IN, NF_DROP, NF_INET_FORWARD, NF_INET_LOCAL_IN,
    NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NF_IP_PRI_FILTER,
    NF_IP_PRI_NAT_DST, NF_IP_PRI_NAT_SRC, NF_IP_PRI_RAW, NFPROTO_ARP, NFPROTO_INET, NFPROTO_IPV4,
    NFPROTO_IPV6, NFT_CT_STATE_ESTABLISHED, NFT_CT_STATE_INVALID, NFT_CT_STATE_RELATED,
    NFT_CT_STATE_UNTRACKED, NFT_REG_1, NFT_REG_2, NFT_REJECT_ICMPX_ADMIN_PROHIBITED,
    NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_TCP_RST, NFT_SET_INTERVAL, NFT_SET_MAP, NFT_TYPE_CT_LABEL,
    NFT_TYPE_IFNAME, NFT_TYPE_INET_SERVICE, NFT_TYPE_INTEGER, NFT_TYPE_IP6ADDR, NFT_TYPE_IPADDR,
    NFTA_FIB_F_DADDR, NFTA_FIB_F_IIF, NFTA_FIB_F_PRESENT, NFTA_FIB_F_SADDR, RTN_BROADCAST,
    RTN_LOCAL,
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

/// Элемент словаря `nf_tables` (`NFT_SET_MAP`: ключ -> значение).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapElemSpec {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Именованный словарь `nf_tables` (`NFT_SET_MAP`, например `@vrf_iface_to_zone`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftMapSpec {
    pub name: String,
    pub flags: u32,
    pub key_type: u32,
    pub key_len: u32,
    pub data_type: u32,
    pub data_len: u32,
    pub elements: Vec<MapElemSpec>,
}

/// Описание базового Netfilter-хука цепочки (`None` для регулярных подцепочек вроде `check_wan_bogons`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftChainHook {
    pub chain_type: String,
    pub hooknum: u32,
    pub priority: i32,
    pub policy: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftChainSpec {
    pub name: String,
    pub hook: Option<NftChainHook>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftRuleSpec {
    pub chain: String,
    pub comment: String,
    pub exprs: Vec<NftExpr>,
}

const fn default_inet_family() -> u8 {
    NFPROTO_INET
}

/// Описание ядерного `nf_flowtable` (`NFT_MSG_NEWFLOWTABLE`) для ускорения потоков после tap-окна.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NftFlowtableSpec {
    pub name: String,
    pub hooknum: u32,
    pub priority: i32,
    pub devices: Vec<String>,
    #[serde(default)]
    pub hw_offload: bool,
}

/// Полный компилированный план таблицы `inet`, `arp` или `bridge` для `NFNL_SUBSYS_NFTABLES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledNftTable {
    pub table_name: String,
    #[serde(default = "default_inet_family")]
    pub table_family: u8,
    pub sets: Vec<NftSetSpec>,
    #[serde(default)]
    pub maps: Vec<NftMapSpec>,
    #[serde(default)]
    pub flowtables: Vec<NftFlowtableSpec>,
    pub chains: Vec<NftChainSpec>,
    pub rules: Vec<NftRuleSpec>,
}

/// Обязательный узкий фильтр диагностики `nftrace` (защита от DoS шины Netlink на боевых потоках).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftraceFilter {
    #[serde(default)]
    pub iif: Option<String>,
    #[serde(default)]
    pub src_ip: Option<IpAddr>,
    #[serde(default)]
    pub dst_ip: Option<IpAddr>,
    #[serde(default)]
    pub l4_proto: Option<u8>,
    #[serde(default)]
    pub dst_port: Option<u16>,
}

impl NftraceFilter {
    /// Возвращает `true`, если задан хотя бы один сужающий предикат (не пустой глобальный trace).
    #[must_use]
    pub fn has_any_selector(&self) -> bool {
        self.iif.is_some()
            || self.src_ip.is_some()
            || self.dst_ip.is_some()
            || self.l4_proto.is_some()
            || self.dst_port.is_some()
    }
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
    #[serde(default)]
    pub nftrace_filter: Option<NftraceFilter>,
    /// Текущее время Unix (сек) для фильтрации просроченных `expires_at_unix` в `RevocationOverlayV1`.
    #[serde(default)]
    pub now_unix: Option<u64>,
    /// Недоступные Multi-WAN шлюзы (`mark_id`), исключаемые при компиляции PBR-целей.
    #[serde(default)]
    pub down_wan_marks: BTreeSet<u8>,
    /// Карантинные подсети/хосты (`@posture_quarantine` из `Signed Posture Feed`).
    #[serde(default)]
    pub posture_quarantine: Vec<IpNet>,
    /// Дополнительные remediation-подсети runtime-окружения (объединяются с `ir.xdr_posture.remediation_allowlist`).
    #[serde(default)]
    pub posture_remediation_allowlist: Vec<IpNet>,
    /// Признак узла HA Standby (не поднимать `floating_vips` при согласовании датаплейна).
    #[serde(default)]
    pub ha_standby: bool,
    /// Активные IP-адреса, перехваченные защитным DNS-прокси (`@dns_snoop_ip_v4/v6`).
    #[serde(default)]
    pub dns_snoop_ips: Vec<IpAddr>,
}

/// Генерирует минимальную таблицу раннего `Boot Lockdown` (политика `DROP` на `INPUT`/`FORWARD`/`OUTPUT`,
/// разрешён только локальный loopback `lo`).
#[must_use]
pub fn build_bootstrap_lockdown_table(table_name: &str) -> CompiledNftTable {
    let chains = vec![
        NftChainSpec {
            name: "filter_input".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_IN,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
        NftChainSpec {
            name: "filter_forward".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_FORWARD,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
        NftChainSpec {
            name: "filter_output".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_OUT,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
    ];

    let mut rules = Vec::new();
    let mut in_lo = meta_eq_str(MetaKey::IifName, "lo");
    in_lo.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "lockdown-in-lo".to_owned(),
        exprs: in_lo,
    });
    let mut out_lo = meta_eq_str(MetaKey::OifName, "lo");
    out_lo.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
    rules.push(NftRuleSpec {
        chain: "filter_output".to_owned(),
        comment: "lockdown-out-lo".to_owned(),
        exprs: out_lo,
    });

    CompiledNftTable {
        table_name: table_name.to_owned(),
        table_family: NFPROTO_INET,
        sets: Vec::new(),
        maps: Vec::new(),
        flowtables: Vec::new(),
        chains,
        rules,
    }
}

/// Генерирует L2/ARP таблицу `table arp firewall` (`NFPROTO_ARP`, `NF_ARP_IN`):
/// - блокирует ARP на нетерминированных `untagged_trunk` портах;
/// - отбрасывает спуфинг ARP с multicast/broadcast/loopback sender IP (ARP offset 14 len 4).
#[must_use]
pub fn compile_arp_table(ir: &PolicyIr, table_name: &str) -> CompiledNftTable {
    let chains = vec![NftChainSpec {
        name: "arp_input".to_owned(),
        hook: Some(NftChainHook {
            chain_type: "filter".to_owned(),
            hooknum: NF_ARP_IN,
            priority: NF_IP_PRI_FILTER,
            policy: NF_ACCEPT,
        }),
    }];
    let mut rules = Vec::new();

    for iface in &ir.network.ordered_interfaces {
        if iface.untagged_trunk {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "arp_input".to_owned(),
                comment: format!("arp-drop-trunk-{}", iface.name),
                exprs,
            });
        }
    }

    // В Ethernet/IPv4 ARP-заголовке проверяем ar_hrd=1, ar_pro=0x0800, ar_hln=6, ar_pln=4
    // перед загрузкой Sender Protocol Address (ar$spa, смещение 14, 4 байта).
    // Блокируем ARP от 127.0.0.0/8, 224.0.0.0/4 и 240.0.0.0/4 (loopback/multicast/broadcast/reserved),
    // а также ARP Reply (ar_op == 2) с ar$spa в 0.0.0.0/8 (сохраняя RFC 5227 ARP Probe Request ar_op == 1).
    for (label, cidr_str) in [
        ("arp-drop-spa-loopback", "127.0.0.0/8"),
        ("arp-drop-spa-multicast", "224.0.0.0/4"),
        ("arp-drop-spa-reserved", "240.0.0.0/4"),
    ] {
        if let Ok(net4) = cidr_str.parse::<ipnet::Ipv4Net>() {
            let mut exprs = payload_eq(PayloadBase::Network, 0, &[0x00, 0x01, 0x08, 0x00, 6, 4]);
            exprs.extend(match_ip_net_v4(14, net4));
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "arp_input".to_owned(),
                comment: label.to_owned(),
                exprs,
            });
        }
    }
    if let Ok(zero_net) = "0.0.0.0/8".parse::<ipnet::Ipv4Net>() {
        let mut exprs = payload_eq(
            PayloadBase::Network,
            0,
            &[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02],
        );
        exprs.extend(match_ip_net_v4(14, zero_net));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "arp_input".to_owned(),
            comment: "arp-drop-reply-spa-zero".to_owned(),
            exprs,
        });
    }

    CompiledNftTable {
        table_name: table_name.to_owned(),
        table_family: NFPROTO_ARP,
        sets: Vec::new(),
        maps: Vec::new(),
        flowtables: Vec::new(),
        chains,
        rules,
    }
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
    let mut all_revoked: BTreeSet<CtRuleLabel> = env.revoked_ct_labels.clone();
    for &(uid, rgen) in &env.revocation_overlay.revoked_ct_labels {
        all_revoked.insert(CtRuleLabel::new(uid, rgen));
    }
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
    for net in &env.emergency_edl_deny {
        match net {
            IpNet::V4(v4) => edl_v4.push(*v4),
            IpNet::V6(v6) => edl_v6.push(*v6),
        }
    }
    for entry in &env.revocation_overlay.revoked_cidrs {
        if let (Some(now), Some(exp)) = (env.now_unix, entry.expires_at_unix)
            && exp <= now
        {
            continue;
        }
        match entry.cidr {
            IpNet::V4(v4) => edl_v4.push(v4),
            IpNet::V6(v6) => edl_v6.push(v6),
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

    // Динамические наборы `@dns_snoop_ip_v4` / `@dns_snoop_ip_v6` (обновляются синхронно из `firewall-dns-proxy`)
    let mut snoop_v4 = BTreeSet::new();
    let mut snoop_v6 = BTreeSet::new();
    for &ip in &env.dns_snoop_ips {
        match ip {
            IpAddr::V4(v4) => {
                snoop_v4.insert(v4.octets());
            }
            IpAddr::V6(v6) => {
                snoop_v6.insert(v6.octets());
            }
        }
    }
    sets.push(NftSetSpec {
        name: "dns_snoop_ip_v4".to_owned(),
        flags: 0,
        key_type: NFT_TYPE_IPADDR,
        key_len: 4,
        elements: snoop_v4
            .into_iter()
            .map(|oct| SetElemSpec {
                key: oct.to_vec(),
                is_interval_end: false,
            })
            .collect(),
    });
    sets.push(NftSetSpec {
        name: "dns_snoop_ip_v6".to_owned(),
        flags: 0,
        key_type: NFT_TYPE_IP6ADDR,
        key_len: 16,
        elements: snoop_v6
            .into_iter()
            .map(|oct| SetElemSpec {
                key: oct.to_vec(),
                is_interval_end: false,
            })
            .collect(),
    });

    // Полные bogons-наборы v4 и v6 (исключая RFC 5737 / RFC 3849 тестовые WAN-подсети, согласованно с policy-core)
    let fullbogons_v4: Vec<ipnet::Ipv4Net> = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]
    .iter()
    .filter_map(|s| s.parse().ok())
    .collect();
    let fullbogons_v6: Vec<ipnet::Ipv6Net> = [
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .iter()
    .filter_map(|s| s.parse().ok())
    .collect();

    sets.push(NftSetSpec {
        name: "fullbogons_v4".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IPADDR,
        key_len: 4,
        elements: build_v4_interval_elements(&fullbogons_v4),
    });
    sets.push(NftSetSpec {
        name: "fullbogons_v6".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IP6ADDR,
        key_len: 16,
        elements: build_v6_interval_elements(&fullbogons_v6),
    });

    // Наборы link-local / multicast / broadcast / unspecified для Stage 0 transit drop в filter_forward
    let transit_drop_v4: Vec<ipnet::Ipv4Net> = [
        "0.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ]
    .iter()
    .filter_map(|s| s.parse().ok())
    .collect();
    let transit_drop_v6: Vec<ipnet::Ipv6Net> = ["::/128", "fe80::/10", "ff00::/8"]
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    sets.push(NftSetSpec {
        name: "transit_drop_v4".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IPADDR,
        key_len: 4,
        elements: build_v4_interval_elements(&transit_drop_v4),
    });
    sets.push(NftSetSpec {
        name: "transit_drop_v6".to_owned(),
        flags: NFT_SET_INTERVAL,
        key_type: NFT_TYPE_IP6ADDR,
        key_len: 16,
        elements: build_v6_interval_elements(&transit_drop_v6),
    });

    // 2. Канонические цепочки Edition 33 (вкл. `raw_output`, регулярную подцепочку `check_wan_bogons` и `filter_output policy drop`)
    let mut chains = vec![
        NftChainSpec {
            name: "raw_prerouting".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_PRE_ROUTING,
                priority: NF_IP_PRI_RAW,
                policy: NF_ACCEPT,
            }),
        },
        NftChainSpec {
            name: "raw_output".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_OUT,
                priority: NF_IP_PRI_RAW,
                policy: NF_ACCEPT,
            }),
        },
        NftChainSpec {
            name: "check_wan_bogons".to_owned(),
            hook: None,
        },
        NftChainSpec {
            name: "nat_prerouting".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "nat".to_owned(),
                hooknum: NF_INET_PRE_ROUTING,
                priority: NF_IP_PRI_NAT_DST,
                policy: NF_ACCEPT,
            }),
        },
        NftChainSpec {
            name: "filter_input".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_IN,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
        NftChainSpec {
            name: "filter_forward".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_FORWARD,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
        NftChainSpec {
            name: "filter_output".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "filter".to_owned(),
                hooknum: NF_INET_LOCAL_OUT,
                priority: NF_IP_PRI_FILTER,
                policy: NF_DROP,
            }),
        },
        NftChainSpec {
            name: "nat_postrouting".to_owned(),
            hook: Some(NftChainHook {
                chain_type: "nat".to_owned(),
                hooknum: NF_INET_POST_ROUTING,
                priority: NF_IP_PRI_NAT_SRC,
                policy: NF_ACCEPT,
            }),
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
    let zones_by_name: BTreeMap<&str, &firewall_config::ZoneConfig> =
        ir.zones.iter().map(|z| (z.name.as_str(), z)).collect();

    // ==================== RAW OUTPUT ====================
    {
        let mut exprs = meta_eq_str(MetaKey::OifName, "lo");
        exprs.push(NftExpr::Notrack);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "raw_output".to_owned(),
            comment: "raw-out-lo-notrack".to_owned(),
            exprs,
        });
    }
    // P2 Multi-Tenant VRF-Lite: привязка ct zone по oif (slave + master VRF) в raw_output
    let mut maps: Vec<NftMapSpec> = Vec::new();
    if !ir.vrf_iface_to_zone.is_empty() {
        let map_elems: Vec<MapElemSpec> = ir
            .vrf_iface_to_zone
            .iter()
            .map(|(ifname, &zone)| MapElemSpec {
                key: ifname_padded(ifname),
                value: zone.to_ne_bytes().to_vec(),
            })
            .collect();
        maps.push(NftMapSpec {
            name: "vrf_iface_to_zone".to_owned(),
            flags: NFT_SET_MAP,
            key_type: NFT_TYPE_IFNAME,
            key_len: 16,
            data_type: NFT_TYPE_INTEGER,
            data_len: 2,
            elements: map_elems,
        });
        rules.push(NftRuleSpec {
            chain: "raw_output".to_owned(),
            comment: "p2-vrf-ct-zone-oif".to_owned(),
            exprs: vec![
                NftExpr::MetaLoad {
                    key: MetaKey::OifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::LookupMap {
                    set_name: "vrf_iface_to_zone".to_owned(),
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_2,
                },
                NftExpr::CtSetZone { sreg: NFT_REG_2 },
            ],
        });
    }
    // Аварийные блокировки EDL в raw_output СТРОГО после lo и ДО NDP/MLD/conntrack!
    emit_edl_drop_rules("raw_output", "raw-out-edl", &mut rules);

    // ==================== RAW PREROUTING ====================
    if env.enable_nftrace {
        let mut exprs = Vec::new();
        if let Some(flt) = &env.nftrace_filter {
            if let Some(iif) = &flt.iif {
                exprs.extend(meta_eq_str(MetaKey::IifName, iif));
            }
            if let Some(sip) = flt.src_ip {
                match sip {
                    IpAddr::V4(v4) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                        exprs.extend(payload_eq(PayloadBase::Network, 12, &v4.octets()));
                    }
                    IpAddr::V6(v6) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                        exprs.extend(payload_eq(PayloadBase::Network, 8, &v6.octets()));
                    }
                }
            }
            if let Some(dip) = flt.dst_ip {
                match dip {
                    IpAddr::V4(v4) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                        exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets()));
                    }
                    IpAddr::V6(v6) => {
                        exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                        exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets()));
                    }
                }
            }
            if let Some(proto) = flt.l4_proto {
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, proto));
            }
            if let Some(dport) = flt.dst_port {
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &dport.to_be_bytes()));
            }
        }
        // Обязательный rate-limit 50/s на трассировку nftrace (DIAG-02)
        exprs.push(NftExpr::Limit {
            rate: 50,
            unit_secs: 1,
            burst: 50,
            invert: false,
        });
        exprs.push(NftExpr::MetaSetNftrace(1));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "diag-nftrace".to_owned(),
            exprs,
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

    // Двусторонний Loopback anti-spoofing вне lo: 127.0.0.0/8, ::1, ::ffff:0:0/96 на saddr И daddr!
    if let Ok(lo4_net) = "127.0.0.0/8".parse::<ipnet::Ipv4Net>() {
        for (dir, off) in [("src", 12u32), ("dst", 16u32)] {
            let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4);
            exprs.extend(match_ip_net_v4(off, lo4_net));
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "raw_prerouting".to_owned(),
                comment: format!("raw-drop-loopback-v4-{dir}"),
                exprs,
            });
        }
    }
    for (dir, off) in [("src", 8u32), ("dst", 24u32)] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(
            PayloadBase::Network,
            off,
            &Ipv6Addr::LOCALHOST.octets(),
        ));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: format!("raw-drop-loopback-v6-{dir}"),
            exprs,
        });
    }
    let mut v4_mapped_bytes = [0u8; 12];
    v4_mapped_bytes[10] = 0xff;
    v4_mapped_bytes[11] = 0xff;
    for (dir, off) in [("src", 8u32), ("dst", 24u32)] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, off, &v4_mapped_bytes));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: format!("raw-drop-v4mapped-{dir}"),
            exprs,
        });
    }

    // Стадия 2 (P2 Multi-Tenant VRF-Lite): ct zone set iif map @vrf_iface_to_zone (slave Pass 1 + master Pass 2)
    if !ir.vrf_iface_to_zone.is_empty() {
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: "p2-vrf-ct-zone-iif".to_owned(),
            exprs: vec![
                NftExpr::MetaLoad {
                    key: MetaKey::IifName,
                    dreg: NFT_REG_1,
                },
                NftExpr::LookupMap {
                    set_name: "vrf_iface_to_zone".to_owned(),
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_2,
                },
                NftExpr::CtSetZone { sreg: NFT_REG_2 },
            ],
        });
    }

    // Fake PMTUD drop (v4: icmp type 3 code 4 mtu < 576; v6: icmpv6 type 2 mtu < 1280)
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

    // Глобальный @edl_deny_v4/v6 (saddr и daddr) СТРОГО ДО check_wan_bogons и любых bootstrap-исключений!
    emit_edl_drop_rules("raw_prerouting", "raw-edl", &mut rules);

    // Антиспуфинг локальных адресов шлюза (fib saddr type == RTN_LOCAL) вне lo на не-VRF интерфейсах
    for iface in &ir.network.ordered_interfaces {
        if matches!(iface.kind, InterfaceKind::VrfMgmt | InterfaceKind::Loopback)
            || iface.untagged_trunk
            || iface.master_vrf.is_some()
        {
            continue;
        }
        for (tag, nfproto) in [("v4", NFPROTO_IPV4), ("v6", NFPROTO_IPV6)] {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
            exprs.push(NftExpr::FibAddrType {
                flags: NFTA_FIB_F_SADDR,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: u32::from(RTN_LOCAL).to_ne_bytes().to_vec(),
            });
            exprs.push(NftExpr::Counter);
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
            rules.push(NftRuleSpec {
                chain: "raw_prerouting".to_owned(),
                comment: format!("raw-drop-local-saddr-{tag}-{}", iface.name),
                exprs,
            });
        }
    }

    // По-семейный uRPF: Strict на LAN/single-WAN и Loose (`!NFTA_FIB_F_IIF`) на multi-WAN (> 1 внешнего интерфейса).
    let wan_iface_count = ir
        .network
        .ordered_interfaces
        .iter()
        .filter(|i| {
            !i.untagged_trunk
                && i.zone
                    .as_deref()
                    .and_then(|z| zones_by_name.get(z))
                    .is_some_and(|zc| {
                        matches!(zc.role, ZoneRole::External | ZoneRole::ExternalDedicated)
                    })
        })
        .count();
    for iface in &ir.network.ordered_interfaces {
        if matches!(iface.kind, InterfaceKind::VrfMgmt | InterfaceKind::Loopback)
            || iface.untagged_trunk
            || iface.master_vrf.is_some()
        {
            continue;
        }
        let is_ext_iface = iface
            .zone
            .as_deref()
            .and_then(|z| zones_by_name.get(z))
            .is_some_and(|zc| matches!(zc.role, ZoneRole::External | ZoneRole::ExternalDedicated));
        let urpf_flags = if is_ext_iface && wan_iface_count > 1 {
            NFTA_FIB_F_SADDR | NFTA_FIB_F_PRESENT
        } else {
            NFTA_FIB_F_SADDR | NFTA_FIB_F_IIF | NFTA_FIB_F_PRESENT
        };
        if !iface.dhcp4_client {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.push(NftExpr::FibPresentOif {
                flags: urpf_flags,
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
                comment: format!("raw-urpf-v4-{}", iface.name),
                exprs,
            });
        }
        if !iface.wan_slaac {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.push(NftExpr::FibPresentOif {
                flags: urpf_flags,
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
                comment: format!("raw-urpf-v6-{}", iface.name),
                exprs,
            });
        }
    }

    // Переход в подцепочку `check_wan_bogons` для внешних зон с `bogons_filter: strict`
    for ifname in &strict_wan_ifaces {
        let mut exprs = meta_eq_str(MetaKey::IifName, ifname);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Jump(
            "check_wan_bogons".to_owned(),
        )));
        rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: format!("raw-jump-wan-bogons-{ifname}"),
            exprs,
        });
    }

    // SYNPROXY notrack в raw_prerouting для чистых TCP SYN активных правил synproxy_enabled
    for r in &ir.rules {
        if r.synproxy_enabled
            && r.schedule_active
            && r.action == RuleAction::Allow
            && matches!(r.chain, RuleChain::Input | RuleChain::Forward)
        {
            emit_synproxy_notrack_rules(
                r,
                ir,
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== SUBCHAIN: check_wan_bogons ====================
    // 1. DHCPv4 bootstrap Return (только на dhcp4_client, UDP 67->68, fib daddr type local|broadcast)
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client {
            for (tag, rtn_type) in [("local", RTN_LOCAL), ("bcast", RTN_BROADCAST)] {
                let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
                exprs.extend(payload_eq(PayloadBase::Transport, 0, &67u16.to_be_bytes()));
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &68u16.to_be_bytes()));
                exprs.push(NftExpr::FibAddrType {
                    flags: NFTA_FIB_F_DADDR,
                    dreg: NFT_REG_1,
                });
                exprs.push(NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Eq,
                    data: u32::from(rtn_type).to_ne_bytes().to_vec(),
                });
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Return));
                rules.push(NftRuleSpec {
                    chain: "check_wan_bogons".to_owned(),
                    comment: format!("bogon-ret-dhcp4-{}-{tag}", iface.name),
                    exprs,
                });
            }
        }
    }
    // 2. NDP NS/NA (135, 136, hoplimit=255, code=0) -> Return
    for ndp_type in [135u8, 136] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[ndp_type, 0u8]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Return));
        rules.push(NftRuleSpec {
            chain: "check_wan_bogons".to_owned(),
            comment: format!("bogon-ret-ndp-{ndp_type}"),
            exprs,
        });
    }
    // 3. SLAAC RA (134, hoplimit=255, code=0) строго на wan_slaac интерфейсах -> Return
    for iface in &ir.network.ordered_interfaces {
        if iface.wan_slaac {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &[134u8, 0u8]));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Return));
            rules.push(NftRuleSpec {
                chain: "check_wan_bogons".to_owned(),
                comment: format!("bogon-ret-slaac-ra-{}", iface.name),
                exprs,
            });
        }
    }
    // 3b. DHCPv6 клиент (UDP 547 -> 546 от fe80::/10) строго на wan_slaac интерфейсах -> Return
    if let Ok(fe80_net) = "fe80::/10".parse::<ipnet::Ipv6Net>() {
        for iface in &ir.network.ordered_interfaces {
            if iface.wan_slaac {
                let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                exprs.extend(match_ip_net_v6(8, fe80_net));
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
                exprs.extend(payload_eq(PayloadBase::Transport, 0, &547u16.to_be_bytes()));
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &546u16.to_be_bytes()));
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Return));
                rules.push(NftRuleSpec {
                    chain: "check_wan_bogons".to_owned(),
                    comment: format!("bogon-ret-dhcp6-{}", iface.name),
                    exprs,
                });
            }
        }
    }
    // 4. MLD (130, 131, 132, 143, hoplimit=1) строго с saddr == ::/128 или fe80::/10 (RFC 2710/3810) -> Return
    let mld_src_nets: Vec<(&str, ipnet::Ipv6Net)> = [("::/128", "unspec"), ("fe80::/10", "ll")]
        .into_iter()
        .filter_map(|(s, tag)| s.parse::<ipnet::Ipv6Net>().ok().map(|n| (tag, n)))
        .collect();
    for mld_type in [130u8, 131, 132, 143] {
        for (src_tag, src_net) in &mld_src_nets {
            let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
            exprs.extend(match_ip_net_v6(8, *src_net));
            exprs.extend(payload_eq(PayloadBase::Network, 7, &[1u8]));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &[mld_type]));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Return));
            rules.push(NftRuleSpec {
                chain: "check_wan_bogons".to_owned(),
                comment: format!("bogon-ret-mld-{mld_type}-{src_tag}"),
                exprs,
            });
        }
    }
    // 5. Drop saddr in @fullbogons_v4 и @fullbogons_v6
    {
        let mut e4 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4);
        e4.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: 12,
            len: 4,
            dreg: NFT_REG_1,
        });
        e4.push(NftExpr::Lookup {
            set_name: "fullbogons_v4".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e4.push(NftExpr::Counter);
        e4.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "check_wan_bogons".to_owned(),
            comment: "bogon-drop-v4".to_owned(),
            exprs: e4,
        });

        let mut e6 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        e6.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: 8,
            len: 16,
            dreg: NFT_REG_1,
        });
        e6.push(NftExpr::Lookup {
            set_name: "fullbogons_v6".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e6.push(NftExpr::Counter);
        e6.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "check_wan_bogons".to_owned(),
            comment: "bogon-drop-v6".to_owned(),
            exprs: e6,
        });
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
        if all_dnat_iifs.is_empty() {
            continue;
        }

        let ext_ips = resolve_external_dest_ips(&dnat.original_destination, ir, env);
        let l4 = l4_proto_to_iana(dnat.protocol);
        let all_dnat_list: Vec<String> = all_dnat_iifs.into_iter().collect();
        let Some(iif_sel) = build_iface_selector(&dnat.ingress_zone, &all_dnat_list, &mut sets)
        else {
            continue;
        };
        let iif_tag = match &iif_sel {
            IfaceSelector::Single(s) => s.as_str(),
            IfaceSelector::NamedSet(s) => s.as_str(),
        };
        for ext_ip in &ext_ips {
            let mut exprs = iface_selector_exprs(MetaKey::IifName, &iif_sel);
            match ext_ip {
                IpNet::V4(net4) if dnat.family == AddressFamily::Ipv4 => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                    exprs.extend(match_ip_net_v4(16, *net4));
                    exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4));
                    exprs.extend(payload_eq(
                        PayloadBase::Transport,
                        2,
                        &dnat.original_port.to_be_bytes(),
                    ));
                    if let IpAddr::V4(t4) = dnat.translate_to {
                        exprs.push(NftExpr::Counter);
                        push_dnat_v4(&mut exprs, t4, Some(dnat.translate_port));
                        rules.push(NftRuleSpec {
                            chain: "nat_prerouting".to_owned(),
                            comment: format!("dnat-{}-{iif_tag}", dnat.id),
                            exprs,
                        });
                    }
                }
                IpNet::V6(net6) if dnat.family == AddressFamily::Ipv6 => {
                    exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                    exprs.extend(match_ip_net_v6(24, *net6));
                    exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4));
                    exprs.extend(payload_eq(
                        PayloadBase::Transport,
                        2,
                        &dnat.original_port.to_be_bytes(),
                    ));
                    if let IpAddr::V6(t6) = dnat.translate_to {
                        exprs.push(NftExpr::Counter);
                        push_dnat_v6(&mut exprs, t6, Some(dnat.translate_port));
                        rules.push(NftRuleSpec {
                            chain: "nat_prerouting".to_owned(),
                            comment: format!("dnat-{}-{iif_tag}", dnat.id),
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
            let mut exprs = meta_eq_str(MetaKey::IifName, &nat11.external_interface);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(payload_eq(PayloadBase::Network, 16, &ext4.octets()));
            exprs.push(NftExpr::Counter);
            push_dnat_v4(&mut exprs, int4, None);
            rules.push(NftRuleSpec {
                chain: "nat_prerouting".to_owned(),
                comment: format!("1to1-dnat-{}", nat11.id),
                exprs,
            });
        } else if let (IpAddr::V6(ext6), IpAddr::V6(int6)) = (nat11.external_ip, nat11.internal_ip)
        {
            let mut exprs = meta_eq_str(MetaKey::IifName, &nat11.external_interface);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 24, &ext6.octets()));
            exprs.push(NftExpr::Counter);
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
    {
        let mut exprs = meta_eq_str(MetaKey::IifName, "lo");
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: "input-lo-accept".to_owned(),
            exprs,
        });
    }

    // 2. Ролевой допуск untracked ICMPv6 NDP и MLD СТРОГО ВЫШЕ @vip_input_drop и ct state invalid!
    for ndp_type in [135u8, 136] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[ndp_type, 0u8]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: format!("input-ndp-{ndp_type}"),
            exprs,
        });
    }
    for iface in &ir.network.ordered_interfaces {
        if iface.ipv6_ra_server {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &[133u8, 0u8]));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("input-ndp-rs-{}", iface.name),
                exprs,
            });
        }
        if iface.wan_slaac {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &[134u8, 0u8]));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("input-ndp-slaac-ra-{}", iface.name),
                exprs,
            });
        }
    }
    // Безусловный drop Rogue RA (134) на прочих интерфейсах и ICMPv6 Redirect (137)
    for bad_ndp in [134u8, 137] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[bad_ndp]));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: format!("input-drop-icmpv6-{bad_ndp}"),
            exprs,
        });
    }
    // MLD (130, 131, 132, 143, hoplimit=1)
    for mld_type in [130u8, 131, 132, 143] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, 7, &[1u8]));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[mld_type]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_input".to_owned(),
            comment: format!("input-mld-{mld_type}"),
            exprs,
        });
    }

    // 3. floating_vips с input_policy: drop (после NDP, но до ct established и порталов)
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

    // 3b. Pre-invalid SYNPROXY для Input правил с synproxy_enabled (ct state invalid,untracked)
    for r in &ir.rules {
        if r.chain == RuleChain::Input
            && r.synproxy_enabled
            && r.schedule_active
            && r.action == RuleAction::Allow
        {
            emit_synproxy_filter_rules(
                r,
                "filter_input",
                ir,
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // 4. ct state invalid drop
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-ct-invalid-drop".to_owned(),
        exprs: ct_state_mask_rule(NFT_CT_STATE_INVALID, VerdictCode::Drop),
    });

    // 5. @revoked_rule_gens СТРОГО ДО established,related
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-revoked-ct-label-drop".to_owned(),
        exprs: revoked_ct_label_drop_exprs(),
    });

    // 6. ct state established,related accept
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: "input-ct-estab-accept".to_owned(),
        exprs: ct_state_mask_rule(
            NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED,
            VerdictCode::Accept,
        ),
    });

    // 7. DHCPv4 клиент (UDP 67 -> 68 на dhcp4_client) и DHCPv6 клиент (UDP 547 -> 546 от fe80::/10 на wan_slaac)
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &67u16.to_be_bytes()));
            exprs.extend(payload_eq(PayloadBase::Transport, 2, &68u16.to_be_bytes()));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("input-dhcp4-client-{}", iface.name),
                exprs,
            });
        }
        if iface.wan_slaac
            && let Ok(fe80_net) = "fe80::/10".parse::<ipnet::Ipv6Net>()
        {
            let mut exprs = meta_eq_str(MetaKey::IifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(match_ip_net_v6(8, fe80_net));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &547u16.to_be_bytes()));
            exprs.extend(payload_eq(PayloadBase::Transport, 2, &546u16.to_be_bytes()));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_input".to_owned(),
                comment: format!("input-dhcp6-client-{}", iface.name),
                exprs,
            });
        }
    }

    // 7b. Локальный сервер Kea DHCPv4 (UDP dport 67) и DHCPv6 (UDP dport 547) на настроенных интерфейсах
    if ir.dhcp_server.enabled {
        let mut seen_v4_if = BTreeSet::new();
        for sub4 in &ir.dhcp_server.subnets4 {
            if seen_v4_if.insert(sub4.interface.as_str()) {
                let mut exprs = meta_eq_str(MetaKey::IifName, &sub4.interface);
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &67u16.to_be_bytes()));
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
                rules.push(NftRuleSpec {
                    chain: "filter_input".to_owned(),
                    comment: format!("input-dhcp4-server-{}", sub4.interface),
                    exprs,
                });
            }
        }
        let mut seen_v6_if = BTreeSet::new();
        for sub6 in &ir.dhcp_server.subnets6 {
            if seen_v6_if.insert(sub6.interface.as_str()) {
                let mut exprs = meta_eq_str(MetaKey::IifName, &sub6.interface);
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
                exprs.extend(payload_eq(PayloadBase::Transport, 2, &547u16.to_be_bytes()));
                exprs.push(NftExpr::Counter);
                exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
                rules.push(NftRuleSpec {
                    chain: "filter_input".to_owned(),
                    comment: format!("input-dhcp6-server-{}", sub6.interface),
                    exprs,
                });
            }
        }
    }

    // 8. Раздельные правила Web Portal (`web_portal.allowed_cidrs`) и SSH (`ssh.allowed_cidrs`)
    emit_management_input_rules(ir, env, &ifaces_by_zone, &mut rules);

    // 9. Явные INPUT правила из PolicyIr
    for r in &ir.rules {
        if r.chain == RuleChain::Input && r.schedule_active {
            compile_policy_rule(
                r,
                "filter_input",
                ir,
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== FILTER FORWARD (Канонический порядок Edition 33) ====================
    // Стадия 0: запрет транзита link-local / multicast / broadcast / unspecified (src и dst)
    for (dir_name, off4, off6) in [("src", 12u32, 8u32), ("dst", 16u32, 24u32)] {
        let mut e4 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4);
        e4.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: off4,
            len: 4,
            dreg: NFT_REG_1,
        });
        e4.push(NftExpr::Lookup {
            set_name: "transit_drop_v4".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e4.push(NftExpr::Counter);
        e4.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-stage0-transit-v4-{dir_name}"),
            exprs: e4,
        });

        let mut e6 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        e6.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: off6,
            len: 16,
            dreg: NFT_REG_1,
        });
        e6.push(NftExpr::Lookup {
            set_name: "transit_drop_v6".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e6.push(NftExpr::Counter);
        e6.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-stage0-transit-v6-{dir_name}"),
            exprs: e6,
        });
    }
    // Стадия 0b: запрет утечки fullbogons наружу через строгий WAN (`oifname in strict_wan && daddr in @fullbogons`)
    for ifname in &strict_wan_ifaces {
        let mut e4 = meta_eq_str(MetaKey::OifName, ifname);
        e4.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
        e4.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: 16,
            len: 4,
            dreg: NFT_REG_1,
        });
        e4.push(NftExpr::Lookup {
            set_name: "fullbogons_v4".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e4.push(NftExpr::Counter);
        e4.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-stage0-egress-bogon-v4-{ifname}"),
            exprs: e4,
        });

        let mut e6 = meta_eq_str(MetaKey::OifName, ifname);
        e6.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
        e6.push(NftExpr::PayloadLoad {
            base: PayloadBase::Network,
            offset: 24,
            len: 16,
            dreg: NFT_REG_1,
        });
        e6.push(NftExpr::Lookup {
            set_name: "fullbogons_v6".to_owned(),
            sreg: NFT_REG_1,
            invert: false,
        });
        e6.push(NftExpr::Counter);
        e6.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_forward".to_owned(),
            comment: format!("fwd-stage0-egress-bogon-v6-{ifname}"),
            exprs: e6,
        });
    }

    // Стадия 1b: Pre-invalid SYNPROXY для Forward правил с synproxy_enabled (ct state invalid,untracked)
    for r in &ir.rules {
        if r.chain == RuleChain::Forward
            && r.synproxy_enabled
            && r.schedule_active
            && r.action == RuleAction::Allow
        {
            emit_synproxy_filter_rules(
                r,
                "filter_forward",
                ir,
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // Стадия 2: ct state invalid drop
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-ct-invalid-drop".to_owned(),
        exprs: ct_state_mask_rule(NFT_CT_STATE_INVALID, VerdictCode::Drop),
    });

    // EDL аварийные блокировки (src и dst в @edl_deny_v4/v6)
    emit_edl_drop_rules("filter_forward", "fwd-edl", &mut rules);

    // Стадия 3: Pre-established отзыв по @revoked_rule_gens СТРОГО ДО established,related (RULE-05)
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-revoked-ct-label-drop".to_owned(),
        exprs: revoked_ct_label_drop_exprs(),
    });

    // Динамический Path-MTU MSS Clamping (PATH-01):
    // В Linux 6.12 `nft_exthdr_tcp_set_eval` нативно проверяет `if (ntohs(old) <= ntohs(new)) return;`,
    // поэтому никогда не увеличивает меньший клиентский MSS.
    // Зажимаем по входящему MTU (`iif`/`sdif` для tenant VRF) и по динамическому Path-MTU маршрута (`oif`, `rt tcpmss`).
    for iface in &ir.network.ordered_interfaces {
        let is_mgmt_vrf_slave = iface.master_vrf.as_deref().is_some_and(|vname| {
            ir.network.by_name.get(vname).is_some_and(|m| {
                matches!(m.kind, InterfaceKind::VrfMgmt | InterfaceKind::VrfTelemetry)
            })
        });
        if matches!(
            iface.kind,
            InterfaceKind::VrfMgmt | InterfaceKind::VrfTelemetry | InterfaceKind::Loopback
        ) || iface.untagged_trunk
            || is_mgmt_vrf_slave
        {
            continue;
        }
        let eff_mtu = if iface.kind == InterfaceKind::VrfTenant {
            ir.network
                .ordered_interfaces
                .iter()
                .filter(|s| {
                    s.master_vrf.as_deref() == Some(iface.name.as_str()) && !s.untagged_trunk
                })
                .map(|s| s.mtu)
                .min()
                .map_or(iface.mtu, |m| m.min(iface.mtu))
        } else {
            iface.mtu
        };
        let max_mss_v4 = eff_mtu.saturating_sub(40).max(536);
        let max_mss_v6 = eff_mtu.saturating_sub(60).max(1220);
        for (tag, nfproto, max_mss, min_mss) in [
            ("v4", NFPROTO_IPV4, max_mss_v4, 536u16),
            ("v6", NFPROTO_IPV6, max_mss_v6, 1220u16),
        ] {
            // 1) Ingress clamp по MTU входного интерфейса (`iif` или `sdif` для tenant-VRF slave) —
            // покрывает асимметрию `iif.mtu < oif.mtu`, проверяя `tcp option maxseg size > max_mss`.
            if iface.kind != InterfaceKind::VrfTenant {
                let in_meta = input_iface_meta_key(&iface.name, ir);
                let mut in_exprs = meta_eq_str(in_meta, &iface.name);
                in_exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
                in_exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
                in_exprs.extend([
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
                        data: vec![0x02],
                    },
                    NftExpr::ExthdrLoadTcpOptMss { dreg: NFT_REG_1 },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Gt,
                        data: max_mss.to_be_bytes().to_vec(),
                    },
                    NftExpr::ImmediateData {
                        dreg: NFT_REG_1,
                        data: max_mss.to_be_bytes().to_vec(),
                    },
                    NftExpr::ExthdrWriteTcpOptMss { sreg: NFT_REG_1 },
                ]);
                rules.push(NftRuleSpec {
                    chain: "filter_forward".to_owned(),
                    comment: format!("fwd-iif-mss-clamp-{tag}-{}", iface.name),
                    exprs: in_exprs,
                });
            } else {
                // Для VRF-мастера (`oifname == vrf-*` при inter-VRF leak до `vrf_xmit`) ставим
                // явный потолок MSS по минимальному MTU slave-интерфейсов этого VRF.
                let mut vrf_out_exprs = meta_eq_str(MetaKey::OifName, &iface.name);
                vrf_out_exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
                vrf_out_exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
                vrf_out_exprs.extend([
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
                        mask: vec![0x06],
                        xor: vec![0x00],
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Eq,
                        data: vec![0x02],
                    },
                    NftExpr::ExthdrLoadTcpOptMss { dreg: NFT_REG_1 },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Gt,
                        data: max_mss.to_be_bytes().to_vec(),
                    },
                    NftExpr::ImmediateData {
                        dreg: NFT_REG_1,
                        data: max_mss.to_be_bytes().to_vec(),
                    },
                    NftExpr::ExthdrWriteTcpOptMss { sreg: NFT_REG_1 },
                ]);
                rules.push(NftRuleSpec {
                    chain: "filter_forward".to_owned(),
                    comment: format!("fwd-vrf-mss-clamp-{tag}-{}", iface.name),
                    exprs: vrf_out_exprs,
                });
            }

            // 2) Egress dynamic clamp по `rt tcpmss` маршрута (`oif`) — сравниваем с RFC-минимумом
            // `min_mss` (536 / 1220), а НЕ с `max_mss` (1460), чтобы при стандартном Ethernet MTU 1500
            // и туннельном Path-MTU 1400 (`rt tcpmss = 1360`) правило гарантированно срабатывало на SYN MSS=1460;
            // при этом ядро в `nft_exthdr_tcp_set_eval` само не позволяет увеличить меньший MSS.
            let mut out_exprs = meta_eq_str(MetaKey::OifName, &iface.name);
            out_exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
            out_exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
            out_exprs.extend([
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
                    data: vec![0x02],
                },
                NftExpr::ExthdrLoadTcpOptMss { dreg: NFT_REG_1 },
                NftExpr::Cmp {
                    sreg: NFT_REG_1,
                    op: CmpOp::Gt,
                    data: min_mss.to_be_bytes().to_vec(),
                },
                NftExpr::RtLoadTcpMss { dreg: NFT_REG_1 },
                NftExpr::ByteorderHton16 {
                    sreg: NFT_REG_1,
                    dreg: NFT_REG_1,
                },
                NftExpr::ExthdrWriteTcpOptMss { sreg: NFT_REG_1 },
            ]);
            rules.push(NftRuleSpec {
                chain: "filter_forward".to_owned(),
                comment: format!("fwd-dynamic-mss-clamp-{tag}-{}", iface.name),
                exprs: out_exprs,
            });
        }
    }

    // Стадия 4: ct state established,related accept
    rules.push(NftRuleSpec {
        chain: "filter_forward".to_owned(),
        comment: "fwd-ct-estab-accept".to_owned(),
        exprs: ct_state_mask_rule(
            NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED,
            VerdictCode::Accept,
        ),
    });

    // Fail-closed: блокируем новые пакеты через динамический WAN интерфейс без IP
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client
            && iface.node_addresses.is_empty()
            && env
                .dynamic_iface_ips
                .get(&iface.name)
                .is_none_or(Vec::is_empty)
        {
            let mut exprs = meta_eq_str(MetaKey::OifName, &iface.name);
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
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== FILTER OUTPUT (policy DROP, PATH-02) ====================
    // 1. oif "lo" accept
    {
        let mut exprs = meta_eq_str(MetaKey::OifName, "lo");
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_output".to_owned(),
            comment: "output-lo-accept".to_owned(),
            exprs,
        });
    }
    // 2. ICMPv6 NDP: 133/135/136 (hl=255, code=0), 134 СТРОГО на внутренних ipv6_ra_server, drop Rogue RA & 137!
    for ndp_type in [133u8, 135, 136] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[ndp_type, 0u8]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_output".to_owned(),
            comment: format!("output-ndp-{ndp_type}"),
            exprs,
        });
    }
    for iface in &ir.network.ordered_interfaces {
        let is_external = iface
            .zone
            .as_deref()
            .and_then(|z| zones_by_name.get(z))
            .is_some_and(|zc| matches!(zc.role, ZoneRole::External | ZoneRole::ExternalDedicated));
        if iface.ipv6_ra_server && !is_external {
            let mut exprs = meta_eq_str(MetaKey::OifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(payload_eq(PayloadBase::Network, 7, &[255u8]));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &[134u8, 0u8]));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_output".to_owned(),
                comment: format!("output-ra-lan-{}", iface.name),
                exprs,
            });
        }
    }
    // Безусловный запрет исходящего Rogue RA (134) на WAN/прочих и Redirect (137)
    for bad_out in [134u8, 137] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[bad_out]));
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
        rules.push(NftRuleSpec {
            chain: "filter_output".to_owned(),
            comment: format!("output-drop-icmpv6-{bad_out}"),
            exprs,
        });
    }
    for mld_type in [130u8, 131, 132, 143] {
        let mut exprs = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
        exprs.extend(payload_eq(PayloadBase::Network, 7, &[1u8]));
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_ICMPV6));
        exprs.extend(payload_eq(PayloadBase::Transport, 0, &[mld_type]));
        exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
        rules.push(NftRuleSpec {
            chain: "filter_output".to_owned(),
            comment: format!("output-mld-{mld_type}"),
            exprs,
        });
    }
    // 3. ct state invalid -> @edl_deny -> @revoked_rule_gens -> established,related
    rules.push(NftRuleSpec {
        chain: "filter_output".to_owned(),
        comment: "output-ct-invalid-drop".to_owned(),
        exprs: ct_state_mask_rule(NFT_CT_STATE_INVALID, VerdictCode::Drop),
    });
    emit_edl_drop_rules("filter_output", "output-edl", &mut rules);
    rules.push(NftRuleSpec {
        chain: "filter_output".to_owned(),
        comment: "output-revoked-ct-label-drop".to_owned(),
        exprs: revoked_ct_label_drop_exprs(),
    });
    rules.push(NftRuleSpec {
        chain: "filter_output".to_owned(),
        comment: "output-ct-estab-accept".to_owned(),
        exprs: ct_state_mask_rule(
            NFT_CT_STATE_ESTABLISHED | NFT_CT_STATE_RELATED,
            VerdictCode::Accept,
        ),
    });
    // 4. DHCPv4 клиент (UDP 68 -> 67) и DHCPv6 клиент (UDP 546 -> 547 на wan_slaac)
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client {
            let mut exprs = meta_eq_str(MetaKey::OifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &68u16.to_be_bytes()));
            exprs.extend(payload_eq(PayloadBase::Transport, 2, &67u16.to_be_bytes()));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_output".to_owned(),
                comment: format!("output-dhcp4-client-{}", iface.name),
                exprs,
            });
        }
        if iface.wan_slaac {
            let mut exprs = meta_eq_str(MetaKey::OifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &546u16.to_be_bytes()));
            exprs.extend(payload_eq(PayloadBase::Transport, 2, &547u16.to_be_bytes()));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "filter_output".to_owned(),
                comment: format!("output-dhcp6-client-{}", iface.name),
                exprs,
            });
        }
    }
    // 5. Явные правила OUTPUT
    for r in &ir.rules {
        if r.chain == RuleChain::Output && r.schedule_active {
            compile_policy_rule(
                r,
                "filter_output",
                ir,
                env,
                &ifaces_by_zone,
                &mut sets,
                &mut set_counter,
                &mut rules,
            )?;
        }
    }

    // ==================== NAT POSTROUTING (DHCPv4 Bypass, Hairpin, 1:1 Outbound, SNAT) ====================
    // Исключаем исходящие пакеты DHCPv4-клиента (0.0.0.0:68 -> 255.255.255.255:67) из SNAT/Masquerade,
    // чтобы `nf_nat_masquerade_ipv4` не сбрасывал DHCPDISCOVER до получения первого IP на WAN.
    for iface in &ir.network.ordered_interfaces {
        if iface.dhcp4_client {
            let mut exprs = meta_eq_str(MetaKey::OifName, &iface.name);
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_UDP));
            exprs.extend(payload_eq(PayloadBase::Transport, 0, &68u16.to_be_bytes()));
            exprs.extend(payload_eq(PayloadBase::Transport, 2, &67u16.to_be_bytes()));
            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
            rules.push(NftRuleSpec {
                chain: "nat_postrouting".to_owned(),
                comment: format!("post-dhcp4-client-bypass-{}", iface.name),
                exprs,
            });
        }
    }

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
        for ifname in same_subnet_iifs {
            let mut exprs = meta_eq_str(MetaKey::IifName, &ifname);
            exprs.extend(meta_eq_str(MetaKey::OifName, &ifname));
            exprs.extend(ct_status_dnat_check(true));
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
                    let mut exprs = meta_eq_str(MetaKey::IifName, &src_if);
                    exprs.extend(meta_eq_str(MetaKey::OifName, dst_if));
                    exprs.extend(ct_status_dnat_check(true));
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

    for nat11 in &ir.one_to_one_nat {
        let mut exprs = meta_eq_str(MetaKey::OifName, &nat11.external_interface);
        match (nat11.internal_ip, nat11.external_ip) {
            (IpAddr::V4(int4), IpAddr::V4(ext4)) => {
                exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
                exprs.extend(payload_eq(PayloadBase::Network, 12, &int4.octets()));
                exprs.push(NftExpr::Counter);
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
                exprs.push(NftExpr::Counter);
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

    for snat in &ir.snat_rules {
        if snat.mode == SnatMode::None {
            continue;
        }
        let oifs = collect_rule_ifaces(
            &snat.egress_zone,
            snat.egress_interface.as_deref(),
            &ifaces_by_zone,
        );
        let iif_selector: Option<IfaceSelector> = if snat.ingress_zones.is_empty() {
            None
        } else {
            let iif_list = collect_zones_ifaces(&snat.ingress_zones, &ifaces_by_zone);
            if iif_list.is_empty() {
                continue;
            }
            let hint = snat.ingress_zones.first().map_or("snat", String::as_str);
            build_iface_selector(hint, &iif_list, &mut sets)
        };
        for oif in oifs {
            let mut exprs = Vec::new();
            if let Some(ref sel) = iif_selector {
                exprs.extend(iface_selector_exprs(MetaKey::IifName, sel));
            }
            exprs.extend(meta_eq_str(MetaKey::OifName, &oif));
            match snat.family {
                AddressFamily::Ipv4 => exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4)),
                AddressFamily::Ipv6 => exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6)),
            }
            match snat.mode {
                SnatMode::None => {}
                SnatMode::InterfaceIp => {
                    // В HA и при наличии floating_vips нужного семейства используем явный VIP SNAT вместо masquerade!
                    let matching_vip = ir.network.by_name.get(&oif).and_then(|iface| {
                        iface
                            .floating_vips
                            .iter()
                            .find_map(|v| match (v.address, snat.family) {
                                (IpNet::V4(v4), AddressFamily::Ipv4) => Some(IpAddr::V4(v4.addr())),
                                (IpNet::V6(v6), AddressFamily::Ipv6) => Some(IpAddr::V6(v6.addr())),
                                _ => None,
                            })
                    });
                    match matching_vip {
                        Some(IpAddr::V4(v4)) => {
                            exprs.push(NftExpr::Counter);
                            push_snat_v4(&mut exprs, v4, None);
                        }
                        Some(IpAddr::V6(v6)) => {
                            exprs.push(NftExpr::Counter);
                            push_snat_v6(&mut exprs, v6, None);
                        }
                        None => {
                            exprs.push(NftExpr::Counter);
                            exprs.push(NftExpr::Masquerade);
                        }
                    }
                }
                SnatMode::StaticIp | SnatMode::StaticPool => {
                    if let Some(pool) = snat.static_source {
                        match pool {
                            IpNet::V4(v4) if snat.family == AddressFamily::Ipv4 => {
                                let min = v4.network();
                                let max =
                                    (snat.mode == SnatMode::StaticPool).then_some(v4.broadcast());
                                exprs.push(NftExpr::Counter);
                                push_snat_v4(&mut exprs, min, max);
                            }
                            IpNet::V6(v6) if snat.family == AddressFamily::Ipv6 => {
                                let min = v6.network();
                                let max =
                                    (snat.mode == SnatMode::StaticPool).then_some(v6.broadcast());
                                exprs.push(NftExpr::Counter);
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

    let mut flowtables = Vec::new();
    crate::nft_compiler_p1::append_p1_chains_and_rules(
        ir,
        env,
        &ifaces_by_zone,
        &mut sets,
        &mut flowtables,
        &mut chains,
        &mut rules,
    );

    Ok(CompiledNftTable {
        table_name: table_name.to_owned(),
        table_family: NFPROTO_INET,
        sets,
        maps,
        flowtables,
        chains,
        rules,
    })
}

fn emit_edl_drop_rules(chain: &str, comment_prefix: &str, rules: &mut Vec<NftRuleSpec>) {
    for (dir_name, offset4, offset6) in [("src", 12u32, 8u32), ("dst", 16u32, 24u32)] {
        let mut e4 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4);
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
            chain: chain.to_owned(),
            comment: format!("{comment_prefix}-v4-{dir_name}"),
            exprs: e4,
        });

        let mut e6 = meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6);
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
            chain: chain.to_owned(),
            comment: format!("{comment_prefix}-v6-{dir_name}"),
            exprs: e6,
        });
    }
}

fn revoked_ct_label_drop_exprs() -> Vec<NftExpr> {
    vec![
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
    ]
}

fn ct_status_dnat_check(require_dnat: bool) -> Vec<NftExpr> {
    vec![
        NftExpr::CtLoad {
            key: CtLoadKey::Status,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: IPS_DST_NAT.to_ne_bytes().to_vec(),
            xor: 0u32.to_ne_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: if require_dnat { CmpOp::Neq } else { CmpOp::Eq },
            data: 0u32.to_ne_bytes().to_vec(),
        },
    ]
}

fn resolve_ipv6_prefixes_from_iface(
    iface_name: &str,
    ir: &PolicyIr,
    env: &NftCompileEnv,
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

fn input_iface_meta_key(ifname: &str, ir: &PolicyIr) -> MetaKey {
    if ir
        .network
        .by_name
        .get(ifname)
        .is_some_and(|i| i.master_vrf.is_some())
    {
        MetaKey::SdifName
    } else {
        MetaKey::IifName
    }
}

/// Селектор совпадения интерфейса(ов): одиночный `Cmp::Eq` или переиспользуемый `NFT_TYPE_IFNAME` сет
/// `@zone_<name>_<hash>` для исключения декартова взрыва `|iifs| × |oifs|`.
#[derive(Clone, Debug)]
pub(crate) enum IfaceSelector {
    Single(String),
    NamedSet(String),
}

/// Создаёт (или переиспользует) именованный `NFT_TYPE_IFNAME` сет при `>= 2` интерфейсах,
/// либо возвращает `IfaceSelector::Single` при ровно 1 интерфейсе.
pub(crate) fn build_iface_selector(
    hint: &str,
    ifaces: &[String],
    sets: &mut Vec<NftSetSpec>,
) -> Option<IfaceSelector> {
    let unique: BTreeSet<&str> = ifaces.iter().map(String::as_str).collect();
    if unique.is_empty() {
        return None;
    }
    if unique.len() == 1 {
        return unique
            .into_iter()
            .next()
            .map(|s| IfaceSelector::Single(s.to_owned()));
    }
    let mut h: u32 = 0x811c_9dc5;
    for name in &unique {
        for b in name.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0193);
    }
    let clean: String = hint
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(12)
        .collect();
    let set_name = format!("zone_{clean}_{h:08x}");
    if !sets.iter().any(|s| s.name == set_name) {
        sets.push(NftSetSpec {
            name: set_name.clone(),
            flags: 0,
            key_type: NFT_TYPE_IFNAME,
            key_len: 16,
            elements: unique
                .into_iter()
                .map(|n| SetElemSpec {
                    key: ifname_padded(n),
                    is_interval_end: false,
                })
                .collect(),
        });
    }
    Some(IfaceSelector::NamedSet(set_name))
}

pub(crate) fn iface_selector_exprs(meta_key: MetaKey, sel: &IfaceSelector) -> Vec<NftExpr> {
    match sel {
        IfaceSelector::Single(name) => meta_eq_str(meta_key, name),
        IfaceSelector::NamedSet(set_name) => vec![
            NftExpr::MetaLoad {
                key: meta_key,
                dreg: NFT_REG_1,
            },
            NftExpr::Lookup {
                set_name: set_name.clone(),
                sreg: NFT_REG_1,
                invert: false,
            },
        ],
    }
}

/// Разделяет входные интерфейсы на обычные (`IifName`) и VRF-slaves (`SdifName`) и сворачивает каждую
/// группу в `Single` или именованный сет `@zone_*` (максимум 2 селектора вместо `|iifs|`).
fn build_partitioned_ingress_selectors(
    zone_hint: &str,
    iifs: &[String],
    ir: &PolicyIr,
    sets: &mut Vec<NftSetSpec>,
) -> Vec<(MetaKey, IfaceSelector)> {
    let mut normal_iifs = Vec::new();
    let mut vrf_sdifs = Vec::new();
    for ifname in iifs {
        if input_iface_meta_key(ifname, ir) == MetaKey::SdifName {
            vrf_sdifs.push(ifname.clone());
        } else {
            normal_iifs.push(ifname.clone());
        }
    }
    let mut out = Vec::with_capacity(2);
    if let Some(sel) = build_iface_selector(zone_hint, &normal_iifs, sets) {
        out.push((MetaKey::IifName, sel));
    }
    if let Some(sel) = build_iface_selector(&format!("{zone_hint}_vrf"), &vrf_sdifs, sets) {
        out.push((MetaKey::SdifName, sel));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_synproxy_notrack_rules(
    rule: &CompiledRule,
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
    out_rules: &mut Vec<NftRuleSpec>,
) -> Result<(), NetlinkError> {
    let iifs = collect_rule_ifaces(
        &rule.ingress_zone,
        rule.ingress_interface.as_deref(),
        ifaces_by_zone,
    );
    if iifs.is_empty() {
        return Ok(());
    }
    let prefix_variants: Vec<Option<[u8; 8]>> = if let Some(p_iface) = &rule.prefix_from_interface
        && rule.family == AddressFamily::Ipv6
    {
        let resolved = resolve_ipv6_prefixes_from_iface(p_iface, ir, env);
        if resolved.is_empty() {
            return Ok(());
        }
        resolved.into_iter().map(Some).collect()
    } else {
        vec![None]
    };
    let src_exprs = build_endpoint_exprs(&rule.source, rule.family, true, ir, sets, set_counter)?;
    let dst_exprs =
        build_endpoint_exprs(&rule.destination, rule.family, false, ir, sets, set_counter)?;
    let dst_port_exprs =
        build_ports_exprs(&rule.destination_ports, 2, "sp_dports", sets, set_counter);
    let src_port_exprs = build_ports_exprs(&rule.src_ports, 0, "sp_sports", sets, set_counter);
    let nfproto = match rule.family {
        AddressFamily::Ipv4 => NFPROTO_IPV4,
        AddressFamily::Ipv6 => NFPROTO_IPV6,
    };

    let Some(iif_sel) = build_iface_selector(&rule.ingress_zone, &iifs, sets) else {
        return Ok(());
    };
    for &prefix8 in &prefix_variants {
        let mut exprs = iface_selector_exprs(MetaKey::IifName, &iif_sel);
        exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
        exprs.extend(src_exprs.clone());
        exprs.extend(dst_exprs.clone());
        if let Some(p8) = prefix8 {
            exprs.extend(payload_eq(PayloadBase::Network, 24, &p8));
        }
        if let Some(suffix) = rule.destination_ipv6_suffix
            && rule.family == AddressFamily::Ipv6
        {
            exprs.extend(payload_eq(
                PayloadBase::Network,
                32,
                &suffix.octets()[8..16],
            ));
        }
        exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
        exprs.extend(src_port_exprs.clone());
        exprs.extend(dst_port_exprs.clone());
        // Только чистый TCP SYN (FIN=0x01, SYN=0x02, RST=0x04, ACK=0x10 -> mask 0x17 == 0x02)
        exprs.extend([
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
                mask: vec![0x17],
                xor: vec![0x00],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: CmpOp::Eq,
                data: vec![0x02],
            },
            NftExpr::Notrack,
        ]);
        out_rules.push(NftRuleSpec {
            chain: "raw_prerouting".to_owned(),
            comment: format!("raw-synproxy-notrack-{}", rule.id),
            exprs,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_synproxy_filter_rules(
    rule: &CompiledRule,
    target_chain: &str,
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
    out_rules: &mut Vec<NftRuleSpec>,
) -> Result<(), NetlinkError> {
    let iifs = collect_rule_ifaces(
        &rule.ingress_zone,
        rule.ingress_interface.as_deref(),
        ifaces_by_zone,
    );
    if iifs.is_empty() {
        return Ok(());
    }
    let oifs: Vec<Option<String>> = if rule.chain == RuleChain::Input {
        vec![None]
    } else {
        let mut list = collect_rule_ifaces(
            &rule.egress_zone,
            rule.egress_interface.as_deref(),
            ifaces_by_zone,
        );
        if list.is_empty() {
            return Ok(());
        }
        // При меж-VRF маршрутизации (`inter_vrf_leaks`: `ip route ... dev <to_vrf>`) в `NF_INET_FORWARD`
        // выходным устройством (`oifname`) является мастер-интерфейс целевого VRF (`<to_vrf>`), а не slave-порт.
        if rule.egress_interface.is_none() && !ir.inter_vrf_leaks.is_empty() {
            let mut extra_vrfs = Vec::new();
            for ifname in &list {
                if let Some(vrf_m) = ir
                    .network
                    .by_name
                    .get(ifname)
                    .and_then(|i| i.master_vrf.as_deref())
                {
                    let leak_matches = ir.inter_vrf_leaks.iter().any(|l| {
                        l.to_vrf == vrf_m
                            && (l.required_forward_rule_id == rule.id
                                || ir.network.ordered_interfaces.iter().any(|si| {
                                    si.zone.as_deref() == Some(rule.ingress_zone.as_str())
                                        && si.master_vrf.as_deref() == Some(l.from_vrf.as_str())
                                }))
                    });
                    if leak_matches && !extra_vrfs.iter().any(|v| v == vrf_m) {
                        extra_vrfs.push(vrf_m.to_owned());
                    }
                }
            }
            for vrf_m in extra_vrfs {
                if !list.iter().any(|n| n == &vrf_m) {
                    list.push(vrf_m);
                }
            }
        }
        list.into_iter().map(Some).collect()
    };
    let prefix_variants: Vec<Option<[u8; 8]>> = if let Some(p_iface) = &rule.prefix_from_interface
        && rule.family == AddressFamily::Ipv6
    {
        let resolved = resolve_ipv6_prefixes_from_iface(p_iface, ir, env);
        if resolved.is_empty() {
            return Ok(());
        }
        resolved.into_iter().map(Some).collect()
    } else {
        vec![None]
    };
    let src_exprs = build_endpoint_exprs(&rule.source, rule.family, true, ir, sets, set_counter)?;
    let dst_exprs =
        build_endpoint_exprs(&rule.destination, rule.family, false, ir, sets, set_counter)?;
    let dst_port_exprs =
        build_ports_exprs(&rule.destination_ports, 2, "spf_dports", sets, set_counter);
    let src_port_exprs = build_ports_exprs(&rule.src_ports, 0, "spf_sports", sets, set_counter);
    let nfproto = match rule.family {
        AddressFamily::Ipv4 => NFPROTO_IPV4,
        AddressFamily::Ipv6 => NFPROTO_IPV6,
    };

    // Группируем входные и выходные интерфейсы по `(MetaKey, MTU)`, чтобы при одинаковом MTU (обычно 1500)
    // все интерфейсы зоны сворачивались в один именованный сет `@zone_*`, сохраняя точный `mss` при разных MTU.
    let mut in_by_meta_mtu: BTreeMap<(bool /* is_sdif */, u16), Vec<String>> = BTreeMap::new();
    for iname in &iifs {
        let is_sdif = input_iface_meta_key(iname, ir) == MetaKey::SdifName;
        let mtu = ir.network.by_name.get(iname).map_or(1500u16, |i| i.mtu);
        in_by_meta_mtu
            .entry((is_sdif, mtu))
            .or_default()
            .push(iname.clone());
    }
    let mut out_by_mtu: BTreeMap<Option<u16>, Vec<Option<String>>> = BTreeMap::new();
    for oif in &oifs {
        match oif {
            None => {
                out_by_mtu.entry(None).or_default().push(None);
            }
            Some(oname) => {
                let mtu = ir.network.by_name.get(oname).map_or(1500u16, |i| i.mtu);
                out_by_mtu
                    .entry(Some(mtu))
                    .or_default()
                    .push(Some(oname.clone()));
            }
        }
    }

    let in_groups: Vec<(MetaKey, u16, IfaceSelector)> = in_by_meta_mtu
        .into_iter()
        .filter_map(|((is_sdif, mtu), names)| {
            let mk = if is_sdif {
                MetaKey::SdifName
            } else {
                MetaKey::IifName
            };
            let hint = if is_sdif {
                format!("{}_vrf", rule.ingress_zone)
            } else {
                rule.ingress_zone.clone()
            };
            build_iface_selector(&hint, &names, sets).map(|sel| (mk, mtu, sel))
        })
        .collect();
    let out_groups: Vec<(Option<u16>, Option<IfaceSelector>)> = out_by_mtu
        .into_iter()
        .filter_map(|(maybe_mtu, names)| match maybe_mtu {
            None => Some((None, None)),
            Some(mtu) => {
                let raw: Vec<String> = names.into_iter().flatten().collect();
                build_iface_selector(&rule.egress_zone, &raw, sets)
                    .map(|sel| (Some(mtu), Some(sel)))
            }
        })
        .collect();

    for (in_meta, in_mtu, in_sel) in &in_groups {
        for (out_mtu, out_sel) in &out_groups {
            let eff_mtu = out_mtu.map_or(*in_mtu, |om| (*in_mtu).min(om));
            let mss = match rule.family {
                AddressFamily::Ipv4 => eff_mtu.saturating_sub(40).max(536),
                AddressFamily::Ipv6 => eff_mtu.saturating_sub(60).max(1220),
            };
            for &prefix8 in &prefix_variants {
                let mut exprs = iface_selector_exprs(*in_meta, in_sel);
                if let Some(osel) = out_sel {
                    exprs.extend(iface_selector_exprs(MetaKey::OifName, osel));
                }
                exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
                exprs.extend(src_exprs.clone());
                exprs.extend(dst_exprs.clone());
                if let Some(p8) = prefix8 {
                    exprs.extend(payload_eq(PayloadBase::Network, 24, &p8));
                }
                if let Some(suffix) = rule.destination_ipv6_suffix
                    && rule.family == AddressFamily::Ipv6
                {
                    exprs.extend(payload_eq(
                        PayloadBase::Network,
                        32,
                        &suffix.octets()[8..16],
                    ));
                }
                exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
                exprs.extend(src_port_exprs.clone());
                exprs.extend(dst_port_exprs.clone());
                // `ct state invalid,untracked` СТРОГО ДО ct state invalid drop!
                exprs.extend([
                    NftExpr::CtLoad {
                        key: CtLoadKey::State,
                        dreg: NFT_REG_1,
                    },
                    NftExpr::BitwiseMaskXor {
                        sreg: NFT_REG_1,
                        dreg: NFT_REG_1,
                        len: 4,
                        mask: (NFT_CT_STATE_INVALID | NFT_CT_STATE_UNTRACKED)
                            .to_ne_bytes()
                            .to_vec(),
                        xor: 0u32.to_ne_bytes().to_vec(),
                    },
                    NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: CmpOp::Neq,
                        data: 0u32.to_ne_bytes().to_vec(),
                    },
                    NftExpr::Synproxy { mss, wscale: 7 },
                    NftExpr::Counter,
                ]);
                out_rules.push(NftRuleSpec {
                    chain: target_chain.to_owned(),
                    comment: format!("synproxy-{}", rule.id),
                    exprs,
                });
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compile_policy_rule(
    rule: &CompiledRule,
    target_chain: &str,
    ir: &PolicyIr,
    env: &NftCompileEnv,
    ifaces_by_zone: &BTreeMap<String, Vec<String>>,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
    out_rules: &mut Vec<NftRuleSpec>,
) -> Result<(), NetlinkError> {
    let iif_selectors: Vec<Option<(MetaKey, IfaceSelector)>> = if rule.chain == RuleChain::Output {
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
        build_partitioned_ingress_selectors(&rule.ingress_zone, &list, ir, sets)
            .into_iter()
            .map(Some)
            .collect()
    };

    let oif_selectors: Vec<Option<IfaceSelector>> = if rule.chain == RuleChain::Input {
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
        let mut out_sels = Vec::new();
        if let Some(zone_sel) = build_iface_selector(&rule.egress_zone, &list, sets) {
            out_sels.push(Some(zone_sel));
        }
        // При меж-VRF маршрутизации (`inter_vrf_leaks`: `ip route ... dev <to_vrf>`) в `NF_INET_FORWARD`
        // выходным устройством (`oifname`) является мастер-интерфейс целевого VRF (`<to_vrf>`), а не slave-порт.
        // Сохраняем мастер целевого VRF как отдельный `Single` селектор (`Cmp::Eq`).
        if rule.egress_interface.is_none() && !ir.inter_vrf_leaks.is_empty() {
            let mut extra_vrfs = Vec::new();
            for ifname in &list {
                if let Some(vrf_m) = ir
                    .network
                    .by_name
                    .get(ifname)
                    .and_then(|i| i.master_vrf.as_deref())
                {
                    let leak_matches = ir.inter_vrf_leaks.iter().any(|l| {
                        l.to_vrf == vrf_m
                            && (l.required_forward_rule_id == rule.id
                                || ir.network.ordered_interfaces.iter().any(|si| {
                                    si.zone.as_deref() == Some(rule.ingress_zone.as_str())
                                        && si.master_vrf.as_deref() == Some(l.from_vrf.as_str())
                                }))
                    });
                    if leak_matches && !extra_vrfs.iter().any(|v| v == vrf_m) {
                        extra_vrfs.push(vrf_m.to_owned());
                    }
                }
            }
            for vrf_m in extra_vrfs {
                if !list.iter().any(|n| n == &vrf_m) {
                    out_sels.push(Some(IfaceSelector::Single(vrf_m)));
                }
            }
        }
        out_sels
    };

    // Fail-closed разрешение динамического IPv6 /64 префикса интерфейса (`prefix_from_interface`)
    let prefix_variants: Vec<Option<[u8; 8]>> = if let Some(p_iface) = &rule.prefix_from_interface
        && rule.family == AddressFamily::Ipv6
    {
        let resolved = resolve_ipv6_prefixes_from_iface(p_iface, ir, env);
        if resolved.is_empty() {
            return Ok(());
        }
        resolved.into_iter().map(Some).collect()
    } else {
        vec![None]
    };

    let src_exprs = build_endpoint_exprs(&rule.source, rule.family, true, ir, sets, set_counter)?;
    let dnat_target = if rule.nat_mode == NatMode::Dnat
        && let Some(dnat_id) = &rule.dnat_ref
    {
        ir.dnat_rules.get(dnat_id)
    } else {
        None
    };
    let nat11_target = if rule.nat_mode == NatMode::Dnat
        && dnat_target.is_none()
        && let Some(dnat_id) = &rule.dnat_ref
    {
        ir.one_to_one_nat.iter().find(|b| b.id == *dnat_id)
    } else {
        None
    };

    let mut dst_exprs = Vec::new();
    if let Some(dnat) = dnat_target {
        // После nat_prerouting dst IP уже переписан на dnat.translate_to!
        match dnat.translate_to {
            IpAddr::V4(v4) => dst_exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets())),
            IpAddr::V6(v6) => dst_exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets())),
        }
        // Не игнорируем дополнительный предикат rule.destination, если он задан!
        if rule.destination != EndpointMatch::Any {
            dst_exprs.extend(build_endpoint_exprs(
                &rule.destination,
                rule.family,
                false,
                ir,
                sets,
                set_counter,
            )?);
        }
    } else if let Some(nat11) = nat11_target {
        match nat11.internal_ip {
            IpAddr::V4(v4) => dst_exprs.extend(payload_eq(PayloadBase::Network, 16, &v4.octets())),
            IpAddr::V6(v6) => dst_exprs.extend(payload_eq(PayloadBase::Network, 24, &v6.octets())),
        }
        if rule.destination != EndpointMatch::Any {
            dst_exprs.extend(build_endpoint_exprs(
                &rule.destination,
                rule.family,
                false,
                ir,
                sets,
                set_counter,
            )?);
        }
    } else {
        dst_exprs.extend(build_endpoint_exprs(
            &rule.destination,
            rule.family,
            false,
            ir,
            sets,
            set_counter,
        )?);
    }

    let dst_port_exprs = if rule.destination_ports.is_empty() {
        Vec::new()
    } else {
        build_ports_exprs(&rule.destination_ports, 2, "dports", sets, set_counter)
    };
    let src_port_exprs = build_ports_exprs(&rule.src_ports, 0, "sports", sets, set_counter);
    let syn_limit_expr = rule.per_src_syn_rate.as_deref().and_then(parse_rate_limit);

    // Если задано несколько icmp_types — генерируем по варианту на каждый тип (или один без типа).
    let icmp_variants: Vec<Option<u8>> = if rule.icmp_types.is_empty() {
        vec![None]
    } else {
        rule.icmp_types.iter().copied().map(Some).collect()
    };

    for maybe_iif_sel in &iif_selectors {
        for maybe_oif_sel in &oif_selectors {
            for &prefix8 in &prefix_variants {
                for &maybe_icmp_type in &icmp_variants {
                    let mut base_exprs = Vec::new();
                    if let Some((in_meta, in_sel)) = maybe_iif_sel {
                        base_exprs.extend(iface_selector_exprs(*in_meta, in_sel));
                    }
                    if let Some(out_sel) = maybe_oif_sel {
                        base_exprs.extend(iface_selector_exprs(MetaKey::OifName, out_sel));
                    }
                    let nfproto = match rule.family {
                        AddressFamily::Ipv4 => NFPROTO_IPV4,
                        AddressFamily::Ipv6 => NFPROTO_IPV6,
                    };
                    base_exprs.extend(meta_u8_eq(MetaKey::NfProto, nfproto));
                    base_exprs.extend(src_exprs.clone());
                    base_exprs.extend(dst_exprs.clone());

                    // Динамический верхний /64 префикс интерфейса (`prefix_from_interface`: offset 24, len 8)
                    if let Some(p8) = prefix8 {
                        base_exprs.extend(payload_eq(PayloadBase::Network, 24, &p8));
                    }

                    // Поддержка динамического IPv6 суффикса (нижние 64 бита IPv6 dst: offset 32, len 8)
                    if let Some(suffix) = rule.destination_ipv6_suffix
                        && rule.family == AddressFamily::Ipv6
                    {
                        let octs = suffix.octets();
                        base_exprs.extend(payload_eq(PayloadBase::Network, 32, &octs[8..16]));
                    }

                    if let Some(proto) = rule.protocol {
                        base_exprs.extend(meta_u8_eq(MetaKey::L4Proto, l4_proto_to_iana(proto)));
                    } else if let Some(dnat) = dnat_target {
                        base_exprs.extend(meta_u8_eq(
                            MetaKey::L4Proto,
                            l4_proto_to_iana(dnat.protocol),
                        ));
                    }

                    base_exprs.extend(src_port_exprs.clone());
                    if let Some(dnat) = dnat_target {
                        // Жёсткая проверка dnat.translate_port на L4 dport И доп. rule.destination_ports (если заданы)
                        base_exprs.extend(payload_eq(
                            PayloadBase::Transport,
                            2,
                            &dnat.translate_port.to_be_bytes(),
                        ));
                        base_exprs.extend(dst_port_exprs.clone());
                    } else {
                        base_exprs.extend(dst_port_exprs.clone());
                    }

                    if let Some(itype) = maybe_icmp_type {
                        base_exprs.extend(payload_eq(PayloadBase::Transport, 0, &[itype]));
                    }

                    // В FORWARD жёстко разделяем NatMode::Dnat (ct status & IPS_DST_NAT != 0)
                    // и NatMode::Routed (ct status & IPS_DST_NAT == 0)!
                    if rule.chain == RuleChain::Forward {
                        match rule.nat_mode {
                            NatMode::Dnat => base_exprs.extend(ct_status_dnat_check(true)),
                            NatMode::Routed => base_exprs.extend(ct_status_dnat_check(false)),
                        }
                    }

                    // Для Allow-правила с per_src_syn_rate сначала эмитим правило `limit rate over ... drop`,
                    // чтобы превышение лимита немедленно отбрасывалось, а не проваливалось в нижние правила!
                    if rule.action == RuleAction::Allow
                        && let Some(NftExpr::Limit {
                            rate,
                            unit_secs,
                            burst,
                            ..
                        }) = syn_limit_expr
                    {
                        let mut drop_exprs = base_exprs.clone();
                        drop_exprs.push(NftExpr::Limit {
                            rate,
                            unit_secs,
                            burst,
                            invert: true,
                        });
                        drop_exprs.push(NftExpr::Counter);
                        drop_exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
                        out_rules.push(NftRuleSpec {
                            chain: target_chain.to_owned(),
                            comment: format!("rule:{}:ratelimit-drop", rule.id),
                            exprs: drop_exprs,
                        });
                    }

                    let mut exprs = base_exprs;
                    if rule.action != RuleAction::Allow
                        && let Some(lim) = &syn_limit_expr
                    {
                        exprs.push(lim.clone());
                    }

                    if rule.action == RuleAction::Allow {
                        // Навешиваем 128-бит CtRuleLabel (rule_uid || rule_gen)
                        exprs.push(NftExpr::ImmediateData {
                            dreg: NFT_REG_1,
                            data: rule.ct_label.to_be_bytes().to_vec(),
                        });
                        exprs.push(NftExpr::CtSetLabel { sreg: NFT_REG_1 });

                        // Если включён P1 IPS и у правила задан ips_profile — выставляем биты ct mark (OR без затирания WAN/QoS бит!)
                        if ir.ips.enabled
                            && let Some(ref prof_id) = rule.ips_profile
                            && let Some(prof) = ir.ips.profiles.iter().find(|p| &p.id == prof_id)
                        {
                            let mut ips_bits = match prof.engine {
                                firewall_config::IpsEngine::L7Guard => {
                                    crate::uapi::MARK_IPS_L7_GUARD_REQ
                                }
                                firewall_config::IpsEngine::SuricataDeep => {
                                    crate::uapi::MARK_IPS_DEEP_DPI_REQ
                                }
                            };
                            if prof.force_no_fastpath {
                                ips_bits |= crate::uapi::MARK_IPS_NO_FASTPATH;
                            }
                            exprs.push(NftExpr::CtLoad {
                                key: CtLoadKey::Mark,
                                dreg: NFT_REG_1,
                            });
                            // (mark & !ips_bits) ^ ips_bits == mark | ips_bits
                            exprs.push(NftExpr::BitwiseMaskXor {
                                sreg: NFT_REG_1,
                                dreg: NFT_REG_1,
                                len: 4,
                                mask: (!ips_bits).to_ne_bytes().to_vec(),
                                xor: ips_bits.to_ne_bytes().to_vec(),
                            });
                            exprs.push(NftExpr::CtSetMark { sreg: NFT_REG_1 });
                        }
                    }

                    exprs.push(NftExpr::Counter);
                    if rule.log_enabled {
                        exprs.push(NftExpr::Log {
                            group: 10,
                            prefix: format!("fw:{} ", rule.id),
                        });
                    }

                    match rule.action {
                        RuleAction::Allow => {
                            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
                        }
                        RuleAction::Deny | RuleAction::Drop => {
                            exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Drop));
                        }
                        RuleAction::Reject => {
                            let (reject_type, icmp_code) = if rule.protocol == Some(L4Proto::Tcp) {
                                (NFT_REJECT_TCP_RST, 0)
                            } else {
                                (NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_ICMPX_ADMIN_PROHIBITED)
                            };
                            exprs.push(NftExpr::Reject {
                                reject_type,
                                icmp_code,
                            });
                        }
                    }

                    out_rules.push(NftRuleSpec {
                        chain: target_chain.to_owned(),
                        comment: format!("rule:{}", rule.id),
                        exprs,
                    });
                }
            }
        }
    }

    Ok(())
}

/// Разбирает строку лимита вида `"50/second"`, `"100/s"`, `"600/minute"` в `NftExpr::Limit`.
fn parse_rate_limit(spec: &str) -> Option<NftExpr> {
    let (num_str, unit_str) = spec.trim().split_once('/')?;
    let rate: u64 = num_str.trim().parse().ok()?;
    if rate == 0 {
        return None;
    }
    let unit_secs = match unit_str.trim().to_ascii_lowercase().as_str() {
        "s" | "sec" | "second" | "seconds" => 1,
        "m" | "min" | "minute" | "minutes" => 60,
        "h" | "hr" | "hour" | "hours" => 3600,
        _ => return None,
    };
    let burst = u32::try_from(rate.clamp(5, 1024)).unwrap_or(5);
    Some(NftExpr::Limit {
        rate,
        unit_secs,
        burst,
        invert: false,
    })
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

    // 1. Web Portal — строго по `web_portal.allowed_cidrs` (и 0 правил, если web_portal выключен или CIDRs пусты)
    if ir.management_auth.web_portal.enabled {
        let mut web_ports: BTreeSet<u16> = env.dual_bind_web_ports.iter().copied().collect();
        web_ports.insert(ir.management_auth.web_portal.port);
        for ifname in &allowed_ifaces {
            for port in &web_ports {
                for cidr in &ir.management_auth.web_portal.allowed_cidrs {
                    emit_mgmt_port_rule(
                        ifname,
                        *cidr,
                        *port,
                        &format!("mgmt-web-{ifname}-{port}"),
                        rules,
                    );
                }
            }
        }
    }

    // 2. OpenSSH — строго по `ssh.allowed_cidrs` (0 правил при `SshMode::Disabled` или пустых `ssh.allowed_cidrs`)
    if ir.management_auth.ssh.mode != SshMode::Disabled {
        let mut ssh_ports: BTreeSet<u16> = env.dual_bind_ssh_ports.iter().copied().collect();
        ssh_ports.insert(ir.management_auth.ssh.port);
        for ifname in &allowed_ifaces {
            for port in &ssh_ports {
                for cidr in &ir.management_auth.ssh.allowed_cidrs {
                    emit_mgmt_port_rule(
                        ifname,
                        *cidr,
                        *port,
                        &format!("mgmt-ssh-{ifname}-{port}"),
                        rules,
                    );
                }
            }
        }
    }
}

fn emit_mgmt_port_rule(
    ifname: &str,
    cidr: IpNet,
    port: u16,
    comment: &str,
    rules: &mut Vec<NftRuleSpec>,
) {
    let mut exprs = meta_eq_str(MetaKey::IifName, ifname);
    match cidr {
        IpNet::V4(v4) => {
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV4));
            exprs.extend(match_ip_net_v4(12, v4));
        }
        IpNet::V6(v6) => {
            exprs.extend(meta_u8_eq(MetaKey::NfProto, NFPROTO_IPV6));
            exprs.extend(match_ip_net_v6(8, v6));
        }
    }
    exprs.extend(meta_u8_eq(MetaKey::L4Proto, PROTO_TCP));
    exprs.extend(payload_eq(PayloadBase::Transport, 2, &port.to_be_bytes()));
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::ImmediateVerdict(VerdictCode::Accept));
    rules.push(NftRuleSpec {
        chain: "filter_input".to_owned(),
        comment: comment.to_owned(),
        exprs,
    });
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

    if ir.objects.kind_by_id.get(id) == Some(&firewall_config::ObjectKind::Domain) {
        return match family {
            AddressFamily::Ipv4 => Ok(vec![
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: off4,
                    len: 4,
                    dreg: NFT_REG_1,
                },
                NftExpr::Lookup {
                    set_name: "dns_snoop_ip_v4".to_owned(),
                    sreg: NFT_REG_1,
                    invert,
                },
            ]),
            AddressFamily::Ipv6 => Ok(vec![
                NftExpr::PayloadLoad {
                    base: PayloadBase::Network,
                    offset: off6,
                    len: 16,
                    dreg: NFT_REG_1,
                },
                NftExpr::Lookup {
                    set_name: "dns_snoop_ip_v6".to_owned(),
                    sreg: NFT_REG_1,
                    invert,
                },
            ]),
        };
    }

    let Some(obj) = ir.objects.address_sets.get(id) else {
        return Err(NetlinkError::CompileError(format!(
            "объект адреса '{id}' не найден в PolicyIr"
        )));
    };
    match family {
        AddressFamily::Ipv4 => {
            // Дедупликация именованного NFT_SET_INTERVAL по ObjectRef + семейству (P2 оптимизация памяти ядра)
            let set_name = canonical_object_set_name(id, "v4");
            if !sets.iter().any(|s| s.name == set_name) {
                let _ = set_counter;
                sets.push(NftSetSpec {
                    name: set_name.clone(),
                    flags: NFT_SET_INTERVAL,
                    key_type: NFT_TYPE_IPADDR,
                    key_len: 4,
                    elements: build_v4_interval_and_range_elements(&obj.v4_cidrs, &obj.v4_ranges),
                });
            }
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
            let set_name = canonical_object_set_name(id, "v6");
            if !sets.iter().any(|s| s.name == set_name) {
                let _ = set_counter;
                sets.push(NftSetSpec {
                    name: set_name.clone(),
                    flags: NFT_SET_INTERVAL,
                    key_type: NFT_TYPE_IP6ADDR,
                    key_len: 16,
                    elements: build_v6_interval_and_range_elements(&obj.v6_cidrs, &obj.v6_ranges),
                });
            }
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
    transport_offset: u32,
    set_hint: &str,
    sets: &mut Vec<NftSetSpec>,
    set_counter: &mut u32,
) -> Vec<NftExpr> {
    if ports.is_empty() {
        return Vec::new();
    }
    if ports.len() == 1 && ports[0].start == ports[0].end {
        return payload_eq(
            PayloadBase::Transport,
            transport_offset,
            &ports[0].start.to_be_bytes(),
        );
    }
    let set_name = next_set_name(set_counter, set_hint);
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
            offset: transport_offset,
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

fn canonical_object_set_name(id: &str, fam_tag: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for b in id.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(0x0100_0193);
    }
    let clean: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(12)
        .collect();
    format!("obj_{clean}_{h:08x}_{fam_tag}")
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

pub(crate) fn build_v4_interval_elements(nets: &[ipnet::Ipv4Net]) -> Vec<SetElemSpec> {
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
    // По контракту Linux `nft_set_rbtree`/`pipapo`: если первый интервал начинается > 0, нужен замыкающий 0-элемент с INTERVAL_END!
    if let Some(&(first_start, _)) = ranges.first()
        && first_start > 0
    {
        elems.push(SetElemSpec {
            key: vec![0u8; 4],
            is_interval_end: true,
        });
    }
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

pub(crate) fn build_v6_interval_elements(nets: &[ipnet::Ipv6Net]) -> Vec<SetElemSpec> {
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
    if let Some(&(first_start, _)) = ranges.first()
        && first_start > 0
    {
        elems.push(SetElemSpec {
            key: vec![0u8; 16],
            is_interval_end: true,
        });
    }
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
    if let Some(&(first_start, _)) = ranges.first()
        && first_start > 0
    {
        elems.push(SetElemSpec {
            key: vec![0u8; 2],
            is_interval_end: true,
        });
    }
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
