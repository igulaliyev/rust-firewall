//! 100% Pure-Rust Netlink Data Plane (`NFNL_SUBSYS_NFTABLES`, `ctnetlink`, `rtnetlink`, `nflog/nftrace`).
//! Запрещены любые вызовы `nft`/`ip`/`conntrack` CLI и любые GPL C-библиотеки (`libnftables`/`libnftnl`).

pub mod ct_client;
pub mod error;
pub mod genl_wireguard_ethtool;
pub mod nflog_trace;
pub mod nfqueue;
pub mod nft_batch;
pub mod nft_bridge;
pub mod nft_compiler;
pub mod nft_compiler_p1;
pub mod nft_expr;
pub mod nl_wire;
pub mod rt_reconciler;
pub mod tc_netlink;
pub mod uapi;
pub mod xfrm_netlink;

pub use ct_client::{
    ConntrackEntrySummary, CtNetlinkClient, build_ha_promote_ct_new_msg, extract_tuple_ips,
    parse_conntrack_entry,
};
pub use error::NetlinkError;
pub use genl_wireguard_ethtool::{
    GenlClient, SYMMETRIC_TOEPLITZ_RSS_KEY, WgDeviceNetlinkSpec, WgPeerNetlinkSpec,
    encode_ethtool_disable_gro_lro_msg, encode_wg_set_device_msg,
};
pub use nflog_trace::{
    NflogEvent, NftraceEvent, decode_nflog_packet, decode_nftrace_event, truncate_ip_l3_l4,
};
pub use nfqueue::{
    DEFAULT_NFQ_COPY_RANGE, NF_REPEAT, NfqPacket, NfqSocket, NfqVerdict, decode_nfq_packet_msg,
    encode_nfq_config_bind_msg, encode_nfq_config_params_msg, encode_nfq_verdict_msg,
};
pub use nft_batch::NftNetlinkClient;
pub use nft_bridge::{
    BRIDGE_DHCP_SNOOP_NFLOG_GROUP, compile_bridge_table, encode_dai_v4_key, encode_ndp_v6_key,
};
pub use nft_compiler::{
    CompiledNftTable, MapElemSpec, NftChainHook, NftChainSpec, NftCompileEnv, NftFlowtableSpec,
    NftMapSpec, NftRuleSpec, NftSetSpec, NftraceFilter, SetElemSpec,
    build_bootstrap_lockdown_table, compile_arp_table, compile_policy_to_nft,
};
pub use nl_wire::{NetlinkProto, NetlinkSocket, NlBuf, iter_nlas, iter_nlmsgs};
pub use rt_reconciler::{
    MacFlapAlert, MacFlapTracker, ReconcilePlan, RpdbRuleSpec, RtNetlinkClient,
    TABLE_MULTI_WAN_BLACKHOLE, build_p2_vrf_rpdb, build_reconcile_plan, build_seven_tier_rpdb,
    encode_link_xdp_attach_msg, encode_rpdb_rule_msg,
};
pub use tc_netlink::{
    TC_PREF_EBPF_TELEMETRY_BASE, TC_PREF_LOOP_SKIP_BASE, TC_PREF_PORT_MIRROR_BASE,
    TC_PREF_QOS_CTINFO_BASE, TC_PREF_STORM_CONTROL_BASE, TcFilterPlanItem, TcNetlinkClient,
    TcReconcilePlan, build_tc_plan, encode_cake_qdisc_msg, encode_clsact_qdisc_msg,
    encode_fq_codel_leaf_msg, encode_fq_root_qdisc_msg, encode_htb_class_msg,
    encode_htb_root_qdisc_msg, encode_matchall_ctinfo_filter_msg, encode_matchall_gact_drop_msg,
    encode_matchall_mirred_filter_msg, encode_tc_bpf_filter_msg,
};
pub use xfrm_netlink::{XfrmNetlinkClient, XfrmPolicySpec, encode_xfrm_newpolicy_msg};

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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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

    #[test]
    fn compiles_p1_mangle_ips_flowtable_rpdb_tc_wg_and_ha_ct_promote() {
        let mut cfg = empty_test_config("fw-p1", "cl-p1");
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
                name: "vrf-mgmt".to_owned(),
                kind: InterfaceKind::VrfMgmt,
                vrf_table_id: Some(250),
                ..Default::default()
            },
            InterfaceConfig {
                name: "vrf-telemetry".to_owned(),
                kind: InterfaceKind::VrfTelemetry,
                vrf_table_id: Some(251),
                ..Default::default()
            },
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec![net("10.10.0.1/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared
            .routing
            .gateways
            .push(firewall_config::WanGatewayConfig {
                id: "gw-isp1".to_owned(),
                interface: "wan0".to_owned(),
                family: AddressFamily::Ipv4,
                nexthop: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198, 51, 100, 1,
                ))),
                table_id: 101,
                mark_id: 1,
                health_check: Default::default(),
            });
        cfg.cluster_shared
            .routing
            .gateway_groups
            .push(firewall_config::GatewayGroupConfig {
                id: "grp-inet".to_owned(),
                mode: firewall_config::GatewayGroupMode::Failover,
                failback: Default::default(),
                sticky: Default::default(),
                members: vec![firewall_config::GatewayGroupMemberConfig {
                    gateway: "gw-isp1".to_owned(),
                    tier: 1,
                    weight: 100,
                }],
                on_all_down: Default::default(),
                allow_cross_zone_failover: false,
            });
        cfg.cluster_shared
            .routing
            .pbr_rules
            .push(firewall_config::PbrRuleConfig {
                id: "pbr-lan".to_owned(),
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                source_cidr: None,
                destination_cidr: None,
                protocol: None,
                destination_ports: vec![],
                bypass_local_routes: true,
                target_group: "grp-inet".to_owned(),
                qos_class_id: Some(2),
            });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "lan-to-wan".to_owned(),
            uid: Some(10),
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Any,
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Allow,
            ips_profile: Some("l7-strict".to_owned()),
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });
        cfg.cluster_shared.ips.enabled = true;
        cfg.cluster_shared
            .ips
            .profiles
            .push(firewall_config::IpsProfileConfig {
                id: "l7-strict".to_owned(),
                engine: firewall_config::IpsEngine::L7Guard,
                fail_mode: firewall_config::IpsFailMode::Closed,
                enforce_protocol_on_port: true,
                block_tls_ech: false,
                force_no_fastpath: false,
            });
        cfg.cluster_shared.flowtable.enabled = true;
        cfg.cluster_shared.flowtable.devices = vec!["wan0".to_owned(), "lan0".to_owned()];
        cfg.cluster_shared.telemetry.enabled = true;

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("compile_policy P1 failed: {e:?}"),
        };
        let env = NftCompileEnv::default();
        let compiled = match compile_policy_to_nft(&ir, &env, "firewall") {
            Ok(c) => c,
            Err(e) => panic!("nft compile P1 failed: {e}"),
        };

        // Проверяем наличие всех P1 цепочек и flowtable @fastpath
        assert!(
            compiled
                .chains
                .iter()
                .any(|c| c.name == "mangle_prerouting")
        );
        assert!(compiled.chains.iter().any(|c| c.name == "mangle_output"));
        assert!(compiled.chains.iter().any(|c| c.name == "ips_forward"));
        assert!(compiled.chains.iter().any(|c| c.name == "ips_mark_commit"));
        assert_eq!(compiled.flowtables.len(), 1);
        assert_eq!(compiled.flowtables[0].name, "fastpath");
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.comment == "p1-ips-commit-skip-without-sentinel")
        );
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.comment == "p1-flowtable-offload-fastpath")
        );
        assert!(
            compiled
                .rules
                .iter()
                .any(|r| r.comment == "p1-mangle-out-skip-vrf-telemetry")
        );

        // Проверяем 7-уровневую RPDB (приоритеты 0, 100, 105, 200, 300, 400, 500)
        let rpdb = build_seven_tier_rpdb(&ir.network, &ir.routing);
        for prio in [0u32, 100, 105, 200, 300, 400, 500] {
            assert!(
                rpdb.iter().any(|r| r.priority == prio),
                "в 7-уровневой RPDB отсутствует уровень pref {prio}"
            );
        }
        let encoded_rule = encode_rpdb_rule_msg(&rpdb[1], 42);
        assert!(iter_nlmsgs(&encoded_rule).is_ok());

        // Проверяем бинарные кодеки TC, WireGuard GENL, ETHTOOL и XFRM
        assert!(iter_nlmsgs(&encode_clsact_qdisc_msg(2, 1)).is_ok());
        assert!(iter_nlmsgs(&encode_matchall_ctinfo_filter_msg(2, 0, 300, 2)).is_ok());
        let wg_msg = encode_wg_set_device_msg(
            29,
            &WgDeviceNetlinkSpec {
                ifname: "wg0".to_owned(),
                private_key: Some(zeroize::Zeroizing::new([0x11u8; 32])),
                listen_port: 51820,
                fwmark: 0x201,
                peers: vec![],
            },
            3,
        );
        assert!(iter_nlmsgs(&wg_msg).is_ok());
        assert!(iter_nlmsgs(&encode_ethtool_disable_gro_lro_msg(30, "wan0", 4)).is_ok());
        assert!(
            iter_nlmsgs(&encode_xfrm_newpolicy_msg(
                &XfrmPolicySpec {
                    if_id: 42,
                    src: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 10, 0, 0)),
                    dst: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 0, 0)),
                    prefixlen_src: 24,
                    prefixlen_dst: 24,
                    direction: 1,
                    priority: 100,
                },
                5,
            ))
            .is_ok()
        );
    }

    #[test]
    fn compiles_p2_bridge_table_vrf_lite_ct_zone_rpdb_pref160_and_tc_bpf_xdp() {
        let mut cfg = empty_test_config("gw-p2", "cl-p2");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "ta".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "tb".to_owned(),
                role: ZoneRole::Dmz,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "br0".to_owned(),
                kind: InterfaceKind::Bridge,
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth1".to_owned(),
                kind: InterfaceKind::Physical,
                master_bridge: Some("br0".to_owned()),
                ..Default::default()
            },
            InterfaceConfig {
                name: "vrf-a".to_owned(),
                kind: InterfaceKind::VrfTenant,
                vrf_table_id: Some(1001),
                ..Default::default()
            },
            InterfaceConfig {
                name: "vrf-b".to_owned(),
                kind: InterfaceKind::VrfTenant,
                vrf_table_id: Some(1002),
                ..Default::default()
            },
            InterfaceConfig {
                name: "br0.100".to_owned(),
                kind: InterfaceKind::BridgeSvi,
                parent: Some("br0".to_owned()),
                vlan_id: Some(100),
                zone: Some("ta".to_owned()),
                master_vrf: Some("vrf-a".to_owned()),
                node_addresses: vec![net("10.0.0.1/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth2".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("tb".to_owned()),
                master_vrf: Some("vrf-b".to_owned()),
                node_addresses: vec![net("10.0.0.1/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared
            .bridge_profiles
            .push(firewall_config::BridgeProfileConfig {
                bridge: "br0".to_owned(),
                ports: vec![firewall_config::BridgePortSecurityConfig {
                    name: "eth1".to_owned(),
                    dai: true,
                    dhcp_snooping: true,
                    ra_guard: true,
                    ndp_inspection: true,
                    port_isolation: true,
                    ..Default::default()
                }],
                static_bindings: vec![firewall_config::StaticBridgeBindingConfig {
                    port: "eth1".to_owned(),
                    mac: "52:54:00:11:22:33".to_owned(),
                    ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 50)),
                }],
                ..Default::default()
            });
        cfg.cluster_shared.tenant_vrfs = vec![
            firewall_config::TenantVrfConfig {
                name: "vrf-a".to_owned(),
                vrf_id: 1,
                table_id: 1001,
                interfaces: vec!["br0.100".to_owned()],
                fail_closed_unreachable: true,
            },
            firewall_config::TenantVrfConfig {
                name: "vrf-b".to_owned(),
                vrf_id: 2,
                table_id: 1002,
                interfaces: vec!["eth2".to_owned()],
                fail_closed_unreachable: true,
            },
        ];
        cfg.cluster_shared
            .flowspec_rx_rules
            .push(firewall_config::FlowSpecRuleConfig {
                id: "fs-ddos".to_owned(),
                family: AddressFamily::Ipv4,
                src_prefix: None,
                dst_prefix: net("198.51.100.88/32"),
                protocol: Some(L4Proto::Udp),
                dst_port: Some(123),
                action: firewall_config::FlowSpecAction::Drop,
            });
        cfg.cluster_shared.qos.interfaces = vec![firewall_config::QosInterfaceConfig {
            interface: "eth2".to_owned(),
            profile: firewall_config::QosProfileKind::HighSpeedEdt,
            egress_kbps: 10_000_000,
            ingress_kbps: None,
            overhead_bytes: 0,
            vrf_ct_zone: 2,
            sla_classes: vec![],
        }];

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(i) => i,
            Err(e) => panic!("compile_policy P2 failed: {e:?}"),
        };

        // 1. table bridge firewall (`IFACE-05`): первым правилом ip6 nexthdr 44 drop
        let br_tbl = compile_bridge_table(&ir, "firewall");
        assert_eq!(br_tbl.table_family, crate::uapi::NFPROTO_BRIDGE);
        assert_eq!(
            br_tbl.rules.first().map(|r| r.comment.as_str()),
            Some("p2-bridge-drop-ipv6-frag-rfc6980")
        );
        assert!(
            br_tbl
                .sets
                .iter()
                .any(|s| s.name == "dai_bindings_v4" && s.key_len == 28)
        );
        assert!(
            br_tbl
                .sets
                .iter()
                .any(|s| s.name == "ndp_bindings_v6" && s.key_len == 40)
        );

        // 2. table inet firewall: карта @vrf_iface_to_zone + flowspec_ingress
        let inet_tbl = match compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall") {
            Ok(t) => t,
            Err(e) => panic!("compile inet P2 failed: {e}"),
        };
        assert!(
            inet_tbl
                .maps
                .iter()
                .any(|m| m.name == "vrf_iface_to_zone" && m.elements.len() == 4)
        );
        assert!(
            inet_tbl
                .rules
                .iter()
                .any(|r| r.comment == "p2-vrf-ct-zone-iif")
        );
        assert!(inet_tbl.chains.iter().any(|c| c.name == "flowspec_ingress"));

        // 3. P2 VRF-Lite RPDB: pref 160 lookup local (без pref 0!), pref 150 l3mdev
        let rpdb = build_p2_vrf_rpdb(&ir.network, &ir.routing, &ir.tenant_vrfs);
        assert!(!rpdb.iter().any(|r| r.priority == 0));
        assert!(rpdb.iter().any(|r| r.priority == 150 && r.l3mdev));
        assert!(
            rpdb.iter()
                .any(|r| r.priority == 160 && r.table_id == crate::uapi::RT_TABLE_LOCAL)
        );
        for rule in &rpdb {
            assert!(iter_nlmsgs(&encode_rpdb_rule_msg(rule, 77)).is_ok());
        }

        // 4. MacFlapTracker, TC HighSpeedEdt, TC BPF filter, XDP attach
        let mut flap = MacFlapTracker::new(2);
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert!(flap.observe(mac, "eth1", 100).is_none());
        assert!(flap.observe(mac, "eth2", 100).is_none());
        let alert = flap.observe(mac, "eth1", 100);
        assert!(alert.is_some());

        let tc_plan = build_tc_plan(&ir.qos, &ir.mirroring, &ir.l2_storm_control);
        assert!(tc_plan.qdiscs.iter().any(|(_, k)| k == "fq"));
        assert!(iter_nlmsgs(&encode_fq_root_qdisc_msg(2, 10)).is_ok());
        assert!(
            iter_nlmsgs(&encode_tc_bpf_filter_msg(
                2,
                false,
                TC_PREF_EBPF_TELEMETRY_BASE,
                5,
                "rtt_mon",
                11
            ))
            .is_ok()
        );
        assert!(iter_nlmsgs(&encode_link_xdp_attach_msg(2, 6, false, 12)).is_ok());
    }
}
