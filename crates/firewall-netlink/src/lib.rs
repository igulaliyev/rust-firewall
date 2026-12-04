//! 100% Pure-Rust Netlink Data Plane (`NFNL_SUBSYS_NFTABLES`, `ctnetlink`, `rtnetlink`, `nflog/nftrace`).
//! Запрещены любые вызовы `nft`/`ip`/`conntrack` CLI и любые GPL C-библиотеки (`libnftables`/`libnftnl`).

pub mod ct_client;
pub mod error;
pub mod nflog_trace;
pub mod nft_batch;
pub mod nft_compiler;
pub mod nft_expr;
pub mod nl_wire;
pub mod rt_reconciler;
pub mod uapi;

pub use ct_client::{ConntrackEntrySummary, CtNetlinkClient, parse_conntrack_entry};
pub use error::NetlinkError;
pub use nflog_trace::{
    NflogEvent, NftraceEvent, decode_nflog_packet, decode_nftrace_event, truncate_ip_l3_l4,
};
pub use nft_batch::NftNetlinkClient;
pub use nft_compiler::{
    CompiledNftTable, NftChainHook, NftChainSpec, NftCompileEnv, NftRuleSpec, NftSetSpec,
    NftraceFilter, SetElemSpec, build_bootstrap_lockdown_table, compile_arp_table,
    compile_policy_to_nft,
};
pub use nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas, iter_nlmsgs};
pub use rt_reconciler::{ReconcilePlan, RtNetlinkClient, build_reconcile_plan};

#[cfg(test)]
mod tests {
    use firewall_config::{
        AddressFamily, BogonsFilterMode, EndpointMatch, InterfaceConfig, InterfaceKind, L4Proto,
        NatMode, PortRange, RevokeMode, RuleAction, RuleChain, RuleConfig, SshMode,
        SynProtectionConfig, ZoneConfig, ZoneRole, empty_test_config,
    };
    use ipnet::IpNet;
    use policy_ir::{CompileContext, compile_policy};

    use super::*;
    use crate::nft_expr::NftExpr;
    use crate::uapi::{NF_DROP, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_ARP};

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    #[test]
    fn compiles_canonical_chains_subchains_arp_and_builds_valid_netlink_batch() {
        let mut cfg = empty_test_config("gw-1", "cl-1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("wan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("198.51.100.2/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("lan".to_owned()),
                untagged_trunk: false,
                mtu: 1400,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.0.0.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: true,
                master_vrf: None,
            },
        ];
        cfg.cluster_shared.management_auth.ssh.mode = SshMode::Disabled;
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "lan-web".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Cidr(net("10.0.0.0/24")),
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "lan-reject-telnet".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Cidr(net("10.0.0.0/24")),
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(23)],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Reject,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("compile failed: {e:?}"),
        };
        let compiled = match compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall") {
            Ok(c) => c,
            Err(e) => panic!("nft compile failed: {e}"),
        };

        // 8 цепочек (raw_prerouting, raw_output, check_wan_bogons, nat_prerouting, filter_input, filter_forward, filter_output, nat_postrouting)
        assert_eq!(compiled.chains.len(), 8);
        // filter_output обязан иметь policy DROP
        let out_chain = compiled
            .chains
            .iter()
            .find(|c| c.name == "filter_output")
            .and_then(|c| c.hook.as_ref());
        assert_eq!(out_chain.map(|h| h.policy), Some(NF_DROP));

        // @revoked_rule_gens строго до established,related
        let fwd_comments: Vec<&str> = compiled
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward")
            .map(|r| r.comment.as_str())
            .collect();
        let rev_pos = fwd_comments
            .iter()
            .position(|c| *c == "fwd-revoked-ct-label-drop");
        let est_pos = fwd_comments
            .iter()
            .position(|c| *c == "fwd-ct-estab-accept");
        assert!(rev_pos < est_pos);

        // Динамический MSS clamp: нативный Linux `RtLoadTcpMss -> ByteorderHton16 -> ExthdrWriteTcpOptMss` на oif
        // и ingress `iif` clamp `ImmediateData -> ExthdrWriteTcpOptMss` (ядро никогда не увеличивает меньший MSS).
        let mss_rule = compiled
            .rules
            .iter()
            .find(|r| r.comment == "fwd-dynamic-mss-clamp-v4-lan0");
        assert!(mss_rule.is_some());
        if let Some(r) = mss_rule {
            assert!(
                r.exprs
                    .iter()
                    .any(|e| matches!(e, NftExpr::RtLoadTcpMss { .. }))
            );
            assert!(
                r.exprs
                    .iter()
                    .any(|e| matches!(e, NftExpr::ExthdrWriteTcpOptMss { .. }))
            );
        }
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.comment == "fwd-iif-mss-clamp-v4-lan0")
        );
        // raw_output содержит EDL-блокировки сразу после lo
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.chain == "raw_output" && r.comment == "raw-out-edl-v4-dst")
        );

        // RuleAction::Reject генерирует NftExpr::Reject (TCP RST)
        let rej_rule = compiled
            .rules
            .iter()
            .find(|r| r.comment == "rule:lan-reject-telnet");
        assert!(
            rej_rule.is_some_and(|r| r.exprs.iter().any(|e| matches!(e, NftExpr::Reject { .. })))
        );

        // ARP таблица (включая запрет ARP Reply с 0.0.0.0/8) и Boot Lockdown
        let arp = compile_arp_table(&ir, "firewall");
        assert_eq!(arp.table_family, NFPROTO_ARP);
        assert!(
            arp.rules
                .iter()
                .any(|r| r.comment == "arp-drop-reply-spa-zero")
        );

        let lockdown = build_bootstrap_lockdown_table("firewall");
        assert_eq!(lockdown.chains.len(), 3);

        let Ok(mut client) = NftNetlinkClient::open() else {
            return;
        };
        let (bytes, acks) = client.build_apply_batch(&compiled, false, true);
        let parsed = match iter_nlmsgs(&bytes) {
            Ok(p) => p,
            Err(e) => panic!("bad wire: {e}"),
        };
        assert!(!acks.is_empty());
        assert_eq!(
            parsed.first().map(|m| m.nlmsg_type),
            Some(NFNL_MSG_BATCH_BEGIN)
        );
        assert_eq!(
            parsed.last().map(|m| m.nlmsg_type),
            Some(NFNL_MSG_BATCH_END)
        );
    }

    #[test]
    fn compiles_prefix_from_interface_synproxy_ratelimit_and_vip_snat() {
        let mut cfg = empty_test_config("gw-2", "cl-2");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("wan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("198.51.100.2/24")],
                floating_vips: vec![firewall_config::FloatingVipConfig {
                    address: net("198.51.100.10/32"),
                    input_policy: firewall_config::VipInputPolicy::Drop,
                }],
                dhcp4_client: false,
                wan_slaac: true,
                ipv6_ra_server: false,
                master_vrf: None,
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("lan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.0.0.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: true,
                master_vrf: None,
            },
        ];
        cfg.cluster_shared
            .nat
            .snat
            .push(firewall_config::SnatRuleConfig {
                id: "snat-vip".to_owned(),
                ingress_zones: vec!["lan".to_owned()],
                egress_zone: "wan".to_owned(),
                egress_interface: Some("wan0".to_owned()),
                family: AddressFamily::Ipv4,
                mode: firewall_config::SnatMode::InterfaceIp,
                static_source: None,
            });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "v6-dyn-prefix".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv6,
            ingress_zone: "wan".to_owned(),
            ingress_interface: None,
            egress_zone: "lan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Any,
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: Some(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x42)),
            prefix_from_interface: Some("lan0".to_owned()),
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: SynProtectionConfig {
                mode: firewall_config::SynProtectionMode::Synproxy,
                per_src_syn_rate: Some("50/second".to_owned()),
                max_concurrent_conns: None,
            },
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("compile failed: {e:?}"),
        };

        // Fail-closed: без динамического IPv6 префикса на lan0 правило v6-dyn-prefix НЕ эмитится!
        let empty_compiled = match compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall")
        {
            Ok(c) => c,
            Err(e) => panic!("nft compile failed: {e}"),
        };
        assert!(
            !empty_compiled
                .rules
                .iter()
                .any(|r| r.comment == "rule:v6-dyn-prefix")
        );

        // При наличии IPv6 префикса в dynamic_iface_ips правило эмитится с offset 24 len 8 + synproxy + ratelimit-drop!
        let mut env = NftCompileEnv::default();
        env.dynamic_iface_ips.insert(
            "lan0".to_owned(),
            vec![std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001, 0x0db8, 0x0020, 0x0001, 0, 0, 0, 1,
            ))],
        );
        let compiled = match compile_policy_to_nft(&ir, &env, "firewall") {
            Ok(c) => c,
            Err(e) => panic!("nft compile with prefix failed: {e}"),
        };
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.comment == "rule:v6-dyn-prefix")
        );
        assert!(compiled.rules.iter().any(|r| {
            r.comment == "rule:v6-dyn-prefix:ratelimit-drop"
                && r.exprs
                    .iter()
                    .any(|e| matches!(e, NftExpr::Limit { invert: true, .. }))
        }));
        assert!(
            compiled.rules.iter().any(|r| r.chain == "raw_prerouting"
                && r.comment == "raw-synproxy-notrack-v6-dyn-prefix")
        );
        // Synproxy в filter_forward стоит строго ДО fwd-ct-invalid-drop!
        let fwd_comments: Vec<&str> = compiled
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward")
            .map(|r| r.comment.as_str())
            .collect();
        let sp_pos = fwd_comments
            .iter()
            .position(|c| *c == "synproxy-v6-dyn-prefix");
        let inv_pos = fwd_comments
            .iter()
            .position(|c| *c == "fwd-ct-invalid-drop");
        assert!(sp_pos.is_some() && sp_pos < inv_pos);

        // SnatMode::InterfaceIp с floating_vip эмитит явный SnatV4 вместо Masquerade!
        let snat_rule = compiled
            .rules
            .iter()
            .find(|r| r.chain == "nat_postrouting" && r.comment == "snat-snat-vip-wan0");
        assert!(
            snat_rule.is_some_and(|r| r.exprs.iter().any(|e| matches!(e, NftExpr::SnatV4 { .. })))
        );
    }
}
