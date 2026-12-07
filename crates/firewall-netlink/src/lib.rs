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
    ConntrackEntrySummary, ConntrackFilterSpec, CtNetlinkClient, ValidatedCtTuple,
    build_ha_promote_ct_new_msg, encode_canonical_ct_tuple, extract_tuple_ips,
    parse_conntrack_entry, parse_tuple_strict,
};
pub use error::NetlinkError;
pub use genl_wireguard_ethtool::{
    GenlClient, SYMMETRIC_TOEPLITZ_RSS_KEY, WgDeviceNetlinkSpec, WgDeviceRuntimeStatus,
    WgPeerNetlinkSpec, WgPeerRuntimeStatus, encode_ethtool_disable_gro_lro_msg,
    encode_wg_set_device_msg, parse_wg_get_device_replies,
};
pub use nflog_trace::{
    NflogEvent, NflogRawEvent, NflogSocket, NftraceEvent, decode_nflog_packet,
    decode_nflog_raw_packet, decode_nftrace_event, truncate_ip_l3_l4,
};
pub use nfqueue::{
    DEFAULT_NFQ_COPY_RANGE, NF_REPEAT, NfqPacket, NfqSocket, NfqVerdict, decode_nfq_packet_msg,
    encode_nfq_config_bind_msg, encode_nfq_config_params_msg, encode_nfq_config_unbind_msg,
    encode_nfq_verdict_msg, encode_nfq_verdict_stack,
};
pub use nft_batch::{NftNetlinkClient, RuleHitCounterDto, parse_nft_rule_counter_msg};
pub use nft_bridge::{
    BRIDGE_DHCP_SNOOP_NFLOG_GROUP, compile_bridge_table, encode_dai_v4_key, encode_ndp_v6_key,
};
pub use nft_compiler::{
    CompiledNftTable, MapElemSpec, NftChainHook, NftChainSpec, NftCompileEnv, NftFlowtableSpec,
    NftMapSpec, NftRuleSpec, NftSetSpec, NftraceFilter, SetElemSpec,
    build_bootstrap_lockdown_table, compile_arp_table, compile_policy_to_nft,
};
pub use nl_wire::{
    NetlinkProto, NetlinkSocket, NlBuf, NlMsgIter, NlaIter, iter_nlas, iter_nlas_lazy, iter_nlmsgs,
    iter_nlmsgs_lazy,
};
pub use rt_reconciler::{
    KernelIfAddr, KernelLinkInfo, KernelRouteEntryDto, KernelRpdbRuleDto, MacFlapAlert,
    MacFlapTracker, NeighborEntryDto, ReconcilePlan, RpdbRuleSpec, RtNetlinkClient,
    TABLE_MULTI_WAN_BLACKHOLE, build_p2_vrf_rpdb, build_reconcile_plan, build_seven_tier_rpdb,
    collect_live_dynamic_iface_ips, encode_bridge_vlan_setlink_msg, encode_dellink_msg,
    encode_dhcp_ipv4_route_msg, encode_dynamic_ipv4_addr_msg, encode_link_rename_msg,
    encode_link_xdp_attach_msg, encode_rpdb_rule_msg, format_mac_bytes, parse_rtm_addr_payload,
    parse_rtm_link_payload, parse_rtm_neigh_payload, parse_rtm_route_payload,
    parse_rtm_rule_payload, read_sysfs_pci_slot,
};
pub use tc_netlink::{
    TC_PREF_EBPF_TELEMETRY_BASE, TC_PREF_LOOP_SKIP_BASE, TC_PREF_PORT_MIRROR_BASE,
    TC_PREF_QOS_CTINFO_BASE, TC_PREF_STORM_CONTROL_BASE, TcFilterPlanItem, TcNetlinkClient,
    TcReconcilePlan, build_tc_plan, encode_cake_qdisc_msg, encode_clsact_qdisc_msg,
    encode_del_clsact_qdisc_msg, encode_flower_gre_skip_msg, encode_flower_police_mac_msg,
    encode_flower_vlan_skip_msg, encode_fq_codel_leaf_msg, encode_fq_root_qdisc_msg,
    encode_htb_class_msg, encode_htb_root_qdisc_msg, encode_matchall_ctinfo_filter_msg,
    encode_matchall_gact_drop_msg, encode_matchall_mirred_filter_msg, encode_tc_bpf_filter_msg,
};
pub use uapi::RTPROT_DHCP;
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
            enabled: true,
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
            enabled: true,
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
                enabled: true,
                ingress_zones: vec!["lan".to_owned()],
                egress_zone: "wan".to_owned(),
                egress_interface: Some("wan0".to_owned()),
                family: AddressFamily::Ipv4,
                mode: firewall_config::SnatMode::InterfaceIp,
                static_source: None,
            });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "v6-dyn-prefix".to_owned(),
            enabled: true,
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
                enabled: true,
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
            enabled: true,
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
                ..Default::default()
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
                replace_peers: true,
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

        // 5. P1 Audit fixes: bridge VLAN filtering IFLA_BRIDGE_VLAN_INFO, ExthdrIpv6Present,
        // Transport-based RA/DHCP/NDP guards (Target Address at offset 8), tenant VRF MSS clamp & single-ACK batch
        let vlan_msg = encode_bridge_vlan_setlink_msg(
            10,
            crate::uapi::BRIDGE_FLAGS_SELF,
            Some(1),
            &[(2, 4094)],
            99,
        );
        let parsed_vlan = iter_nlmsgs(&vlan_msg).unwrap_or_else(|e| panic!("vlan nlmsg: {e}"));
        assert_eq!(parsed_vlan.len(), 1);
        assert_eq!(parsed_vlan[0].nlmsg_type, crate::uapi::RTM_SETLINK);
        assert_eq!(parsed_vlan[0].payload[0], crate::uapi::AF_BRIDGE);

        // Bridge rule #1 использует ExthdrIpv6Present(44), а не жёсткий offset 6
        assert!(br_tbl.rules[0].exprs.iter().any(|e| matches!(
            e,
            crate::nft_expr::NftExpr::ExthdrIpv6Present { hdr_type: 44, .. }
        )));
        // NDP Inspection читает ICMPv6 NA Target Address по Transport offset 8 len 16
        let ndp_rule = br_tbl
            .rules
            .iter()
            .find(|r| r.comment.starts_with("p2-bridge-ndp-inspect-"))
            .unwrap_or_else(|| panic!("missing ndp inspect rule"));
        assert!(ndp_rule.exprs.iter().any(|e| matches!(
            e,
            crate::nft_expr::NftExpr::PayloadLoad {
                base: crate::nft_expr::PayloadBase::Transport,
                offset: 8,
                len: 16,
                ..
            }
        )));
        // DHCP Guard блокирует dport 68/546 и sport 67/547 через PayloadBase::Transport
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment.starts_with("p2-bridge-rogue-dhcp4-dport-drop-"))
        );
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment.starts_with("p2-bridge-rogue-dhcp6-dport-drop-"))
        );

        // Tenant VRF MSS clamp присутствует для VRF-интерфейсов и использует порог min_mss (536), а не 1460
        let vrf_dyn_mss = inet_tbl
            .rules
            .iter()
            .find(|r| r.comment == "fwd-dynamic-mss-clamp-v4-br0.100")
            .unwrap_or_else(|| panic!("missing tenant VRF dynamic MSS clamp for br0.100"));
        assert!(vrf_dyn_mss.exprs.iter().any(|e| matches!(
            e,
            crate::nft_expr::NftExpr::Cmp {
                op: crate::nft_expr::CmpOp::Gt,
                data,
                ..
            } if data == &536u16.to_be_bytes().to_vec()
        )));

        // @posture_quarantine не генерирует безусловный Accept до зональных ACL
        let mut q_env = NftCompileEnv::default();
        q_env.posture_quarantine.push(net("10.10.0.55/32"));
        let mut q_ir = ir.clone();
        q_ir.xdr_posture.remediation_allowlist = vec![net("198.51.100.10/32")];
        let q_tbl = compile_policy_to_nft(&q_ir, &q_env, "firewall")
            .unwrap_or_else(|e| panic!("compile quarantine: {e}"));
        assert!(
            !q_tbl
                .rules
                .iter()
                .any(|r| r.comment.contains("posture-remediation-allow"))
        );
        let q_drop = q_tbl
            .rules
            .iter()
            .find(|r| r.comment == "p1-posture-quarantine-drop-v4")
            .unwrap_or_else(|| panic!("missing posture quarantine drop rule"));
        assert!(q_drop.exprs.iter().any(|e| matches!(
            e,
            crate::nft_expr::NftExpr::Lookup {
                set_name,
                invert: true,
                ..
            } if set_name == "posture_remediation_v4"
        )));

        // Крупный батч на 1000+ правил требует ровно 1 финальный ACK (защита от ENOBUFS)
        let mut big_tbl = inet_tbl.clone();
        while big_tbl.rules.len() < 1050 {
            big_tbl.rules.push(NftRuleSpec {
                chain: "filter_forward".to_owned(),
                comment: format!("synthetic-rule-{}", big_tbl.rules.len()),
                exprs: vec![crate::nft_expr::NftExpr::Counter],
            });
        }
        let mut client = NftNetlinkClient::open().unwrap_or_else(|e| panic!("open nft: {e}"));
        let (_batch_bytes, ack_seqs, labels) =
            client.build_apply_batch_labeled(&big_tbl, false, true);
        assert_eq!(ack_seqs.len(), 1);
        assert!(labels.len() > 1050);
    }

    #[test]
    fn p1_audit_batch_end_ack_chunking_vlan_dellink_vrf_sdif_qinq_ndp_and_raw_quarantine() {
        use crate::nft_expr::{CmpOp, MetaKey};
        use crate::rt_reconciler::{compute_bridge_port_vlan_plan, encode_bridge_vlan_dellink_msg};
        use crate::uapi::{
            AF_BRIDGE, BRIDGE_FLAGS_MASTER, NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE, NLM_F_ACK,
            RTM_DELLINK, nfnl_msg_type,
        };

        // 1. Строим конфигурацию с мостом, VRF-Lite, inter_vrf_leaks и Forward-правилом
        let mut cfg = empty_test_config("fw-p1-audit", "cl-p1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "tenant-a".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "tenant-b".to_owned(),
                role: ZoneRole::Dmz,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "br0".to_owned(),
                kind: InterfaceKind::Bridge,
                mtu: 1500,
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth1".to_owned(),
                kind: InterfaceKind::Physical,
                master_bridge: Some("br0".to_owned()),
                mtu: 1500,
                ..Default::default()
            },
            InterfaceConfig {
                name: "br0.100".to_owned(),
                kind: InterfaceKind::BridgeSvi,
                parent: Some("br0".to_owned()),
                vlan_id: Some(100),
                zone: Some("tenant-a".to_owned()),
                master_vrf: Some("vrf-a".to_owned()),
                mtu: 1400,
                node_addresses: vec![net("10.10.0.1/24")],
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
                name: "eth2".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("tenant-b".to_owned()),
                master_vrf: Some("vrf-b".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("10.20.0.1/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared
            .bridge_profiles
            .push(firewall_config::BridgeProfileConfig {
                bridge: "br0".to_owned(),
                ports: vec![firewall_config::BridgePortSecurityConfig {
                    name: "eth1".to_owned(),
                    pvid: Some(10),
                    allowed_vlans: vec![10],
                    dai: true,
                    ndp_inspection: true,
                    dhcp_snooping: true,
                    ra_guard: true,
                    ..Default::default()
                }],
                static_bindings: vec![firewall_config::StaticBridgeBindingConfig {
                    port: "eth1".to_owned(),
                    mac: "52:54:00:aa:bb:cc".to_owned(),
                    ip: std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                        0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x50,
                    )),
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
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "allow-a-to-b".to_owned(),
            enabled: true,
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "tenant-a".to_owned(),
            ingress_interface: None,
            egress_zone: "tenant-b".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Any,
            destination: EndpointMatch::Cidr(net("10.20.0.0/24")),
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
        cfg.cluster_shared
            .inter_vrf_leaks
            .push(firewall_config::InterVrfLeakRouteConfig {
                from_vrf: "vrf-a".to_owned(),
                to_vrf: "vrf-b".to_owned(),
                destination_cidr: net("10.20.0.0/24"),
                required_forward_rule_id: "allow-a-to-b".to_owned(),
            });

        let ir = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("compile_policy failed: {e:?}"));

        // 2. NLM_F_ACK выставляется на NFNL_MSG_BATCH_END (не на внутреннем NEWRULE!)
        let mut env = NftCompileEnv::default();
        env.posture_quarantine.push(net("10.10.0.55/32"));
        env.posture_quarantine.push(net("2001:db8:dead::55/128"));
        env.posture_remediation_allowlist
            .push(net("198.51.100.77/32"));
        let inet_tbl = compile_policy_to_nft(&ir, &env, "firewall")
            .unwrap_or_else(|e| panic!("compile inet failed: {e}"));
        let mut client = NftNetlinkClient::open().unwrap_or_else(|e| panic!("open nft: {e}"));
        let (batch_bytes, ack_seqs, _) = client.build_apply_batch_labeled(&inet_tbl, false, true);
        let msgs = iter_nlmsgs(&batch_bytes).unwrap_or_else(|e| panic!("iter_nlmsgs: {e}"));
        assert_eq!(ack_seqs.len(), 1);
        let last = msgs
            .last()
            .unwrap_or_else(|| panic!("empty batch messages"));
        assert_eq!(last.nlmsg_type, NFNL_MSG_BATCH_END);
        assert_eq!(last.nlmsg_seq, ack_seqs[0]);
        assert_ne!(last.nlmsg_flags & NLM_F_ACK, 0);
        let newrule_type = nfnl_msg_type(NFNL_SUBSYS_NFTABLES, NFT_MSG_NEWRULE);
        assert!(
            msgs.iter()
                .filter(|m| m.nlmsg_type == newrule_type)
                .all(|m| (m.nlmsg_flags & NLM_F_ACK) == 0),
            "внутренние NEWRULE не должны нести NLM_F_ACK"
        );

        // 3. Чанкинг интервальных элементов >4096 никогда не разрывает пару [start, end)
        let mut big_elems = Vec::with_capacity(5200);
        for i in 0u32..2600 {
            let start = (0x0A00_0000u32 + i * 2).to_be_bytes().to_vec();
            let end = (0x0A00_0000u32 + i * 2 + 1).to_be_bytes().to_vec();
            big_elems.push(SetElemSpec {
                key: start,
                is_interval_end: false,
            });
            big_elems.push(SetElemSpec {
                key: end,
                is_interval_end: true,
            });
        }
        let chunks = crate::nft_batch::split_set_elem_chunks(&big_elems, 4096);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].len() <= 4096);
        assert!(chunks[1].len() <= 4096);
        assert!(
            chunks[0].last().is_some_and(|e| e.is_interval_end),
            "граница чанка разорвала интервальную пару [start, end)!"
        );
        assert!(
            chunks[1].first().is_some_and(|e| !e.is_interval_end),
            "второй чанк обязан начинаться со start-элемента!"
        );

        // 4. Bridge VLAN isolation: удаление complement-диапазонов + default VLAN 1 через RTM_DELLINK
        let port_cfg = &cfg.cluster_shared.bridge_profiles[0].ports[0];
        let (del_ranges, pvid, tagged_ranges) = compute_bridge_port_vlan_plan(port_cfg);
        assert_eq!(pvid, Some(10));
        assert!(tagged_ranges.is_empty());
        assert_eq!(del_ranges, vec![(1, 9), (11, 4094)]);
        let dellink_msg = encode_bridge_vlan_dellink_msg(10, BRIDGE_FLAGS_MASTER, &del_ranges, 55);
        let parsed_del = iter_nlmsgs(&dellink_msg).unwrap_or_else(|e| panic!("dellink: {e}"));
        assert_eq!(parsed_del.len(), 1);
        assert_eq!(parsed_del[0].nlmsg_type, RTM_DELLINK);
        assert_eq!(parsed_del[0].payload[0], AF_BRIDGE);

        // 5. Tenant VRF Forward: SdifName на входе, мастер `vrf-b` на выходе (inter_vrf_leaks) и static MSS 1360
        let vrf_fwd_rules: Vec<_> = inet_tbl
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward" && r.comment.contains("allow-a-to-b"))
            .collect();
        assert!(!vrf_fwd_rules.is_empty());
        assert!(
            vrf_fwd_rules
                .iter()
                .all(|r| r.exprs.iter().any(|e| matches!(
                    e,
                    NftExpr::MetaLoad {
                        key: MetaKey::SdifName,
                        ..
                    }
                ))),
            "VRF slave ingress rule in Forward must use MetaKey::SdifName"
        );
        let mut expected_vrf_b = [0u8; 16];
        expected_vrf_b[..5].copy_from_slice(b"vrf-b");
        assert!(
            vrf_fwd_rules
                .iter()
                .any(|r| r.exprs.iter().any(|e| matches!(
                    e,
                    NftExpr::Cmp {
                        op: CmpOp::Eq,
                        data,
                        ..
                    } if data.as_slice() == expected_vrf_b.as_slice()
                ))),
            "inter_vrf_leaks Forward rule must accept oifname == master vrf-b"
        );
        let vrf_static_mss = inet_tbl
            .rules
            .iter()
            .find(|r| r.comment == "fwd-vrf-mss-clamp-v4-vrf-a")
            .unwrap_or_else(|| panic!("missing static egress MSS clamp for vrf-a"));
        assert!(
            vrf_static_mss.exprs.iter().any(|e| matches!(
                e,
                NftExpr::Cmp {
                    op: CmpOp::Gt,
                    data,
                    ..
                } if data == &1360u16.to_be_bytes().to_vec()
            )),
            "vrf-a static MSS ceiling must match min slave MTU 1400 - 40 = 1360"
        );

        // 6. Bridge QinQ drop rules (после IPv6/IPv4 frag), NDP NA Option 2 TLLA и non-DAD NDP NS
        let br_tbl = compile_bridge_table(&ir, "firewall");
        assert_eq!(
            br_tbl.rules.first().map(|r| r.comment.as_str()),
            Some("p2-bridge-drop-ipv6-frag-rfc6980")
        );
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment == "p2-bridge-drop-qinq-double-tag-8021q")
        );
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment == "p2-bridge-drop-qinq-double-tag-8021ad")
        );
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment.starts_with("p2-bridge-ndp-inspect-na-tlla-"))
        );
        assert!(
            br_tbl
                .rules
                .iter()
                .any(|r| r.comment.starts_with("p2-bridge-ndp-inspect-ns-"))
        );

        // 7. @posture_quarantine drop работает в raw_prerouting (ловит и established-потоки!) и включает env remediation allowlist
        let q_drop_v4 = inet_tbl
            .rules
            .iter()
            .find(|r| r.comment == "p1-posture-quarantine-drop-v4")
            .unwrap_or_else(|| panic!("missing p1-posture-quarantine-drop-v4"));
        assert_eq!(q_drop_v4.chain, "raw_prerouting");
        let q_drop_v6 = inet_tbl
            .rules
            .iter()
            .find(|r| r.comment == "p1-posture-quarantine-drop-v6")
            .unwrap_or_else(|| panic!("missing p1-posture-quarantine-drop-v6"));
        assert_eq!(q_drop_v6.chain, "raw_prerouting");
        let rem_set_v4 = inet_tbl
            .sets
            .iter()
            .find(|s| s.name == "posture_remediation_v4")
            .unwrap_or_else(|| panic!("missing posture_remediation_v4 set"));
        assert!(
            rem_set_v4
                .elements
                .iter()
                .any(|e| !e.is_interval_end && e.key == [198, 51, 100, 77]),
            "env.posture_remediation_allowlist must be merged into posture_remediation_v4"
        );
    }

    #[test]
    fn p2_zone_named_sets_avoid_cartesian_rule_explosion() {
        let mut cfg = empty_test_config("fw-scale", "cl-scale");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "dmz".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        for idx in 1..=20u16 {
            cfg.node_local.interfaces.push(InterfaceConfig {
                name: format!("lan{idx}"),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net(&format!("10.10.{idx}.1/24"))],
                ..Default::default()
            });
            cfg.node_local.interfaces.push(InterfaceConfig {
                name: format!("dmz{idx}"),
                kind: InterfaceKind::Physical,
                zone: Some("dmz".to_owned()),
                mtu: 1500,
                node_addresses: vec![net(&format!("10.20.{idx}.1/24"))],
                ..Default::default()
            });
        }
        for r in 0..100u16 {
            cfg.cluster_shared.rules.push(RuleConfig {
                id: format!("r-{r}"),
                enabled: true,
                uid: Some(u32::from(r) + 1),
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                ingress_interface: None,
                egress_zone: "dmz".to_owned(),
                egress_interface: None,
                nat_mode: NatMode::Routed,
                dnat_ref: None,
                source: EndpointMatch::Any,
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange::single(1000 + r)],
                syn_protection: Default::default(),
                action: RuleAction::Allow,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: false,
            });
        }
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(v) => v,
            Err(e) => panic!("compile_policy failed: {e:?}"),
        };
        let tbl = match compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall") {
            Ok(t) => t,
            Err(e) => panic!("compile_policy_to_nft failed: {e}"),
        };
        let fwd_rules = tbl
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward")
            .count();
        assert!(
            fwd_rules < 400,
            "100 rules x 20x20 VLANs must not explode into 40,000 rules, got {fwd_rules}"
        );
        let user_rule_count = tbl
            .rules
            .iter()
            .filter(|r| r.chain == "filter_forward" && r.comment.contains("r-"))
            .count();
        assert_eq!(user_rule_count, 100);
        let zone_ifname_sets: Vec<_> = tbl
            .sets
            .iter()
            .filter(|s| s.key_type == uapi::NFT_TYPE_IFNAME && s.name.starts_with("zone_"))
            .collect();
        assert_eq!(zone_ifname_sets.len(), 2);
        assert!(zone_ifname_sets.iter().all(|s| s.elements.len() == 20));
    }

    #[test]
    fn conntrack_counters_filter_and_wg_get_device_multipart_decode_work() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        // 1. Разбор Conntrack с CTA_COUNTERS_ORIG/REPLY и проверка ConntrackFilterSpec
        let mut ct_buf = NlBuf::new();
        ct_buf.push_nfgenmsg(uapi::AF_INET, uapi::NFNETLINK_V0, 0);
        ct_buf.nested(uapi::CTA_TUPLE_ORIG, |t| {
            t.nested(uapi::CTA_TUPLE_IP, |ip| {
                ip.attr(uapi::CTA_IP_V4_SRC, &[10, 0, 10, 5]);
                ip.attr(uapi::CTA_IP_V4_DST, &[93, 184, 216, 34]);
            });
            t.nested(uapi::CTA_TUPLE_PROTO, |pr| {
                pr.attr_u8(uapi::CTA_PROTO_NUM, 6);
                pr.attr_be16(uapi::CTA_PROTO_SRC_PORT, 54321);
                pr.attr_be16(uapi::CTA_PROTO_DST_PORT, 443);
            });
        });
        ct_buf.attr_be32(uapi::CTA_ID, 999);
        ct_buf.attr_be32(uapi::CTA_MARK, 7);
        ct_buf.attr_be16(uapi::CTA_ZONE, 12);
        ct_buf.nested(uapi::CTA_COUNTERS_ORIG, |c| {
            c.attr(uapi::CTA_COUNTERS_PACKETS, &42u64.to_be_bytes());
            c.attr(uapi::CTA_COUNTERS_BYTES, &12_345u64.to_be_bytes());
        });
        ct_buf.nested(uapi::CTA_COUNTERS_REPLY, |c| {
            c.attr(uapi::CTA_COUNTERS_PACKETS, &30u64.to_be_bytes());
            c.attr(uapi::CTA_COUNTERS_BYTES, &99_000u64.to_be_bytes());
        });
        let parsed = parse_conntrack_entry(ct_buf.as_slice())
            .unwrap_or_else(|| panic!("expected parsed conntrack entry"));
        assert_eq!(parsed.orig_packets, 42);
        assert_eq!(parsed.orig_bytes, 12_345);
        assert_eq!(parsed.reply_packets, 30);
        assert_eq!(parsed.reply_bytes, 99_000);
        assert_eq!(parsed.zone_id(), Some(12));

        let empty_flt = ConntrackFilterSpec::default();
        assert!(!empty_flt.has_any_selector());
        let hit_flt = ConntrackFilterSpec {
            src_cidr: "10.0.10.0/24".parse::<IpNet>().ok(),
            dst_port: Some(443),
            l4_proto: Some(6),
            ..Default::default()
        };
        assert!(hit_flt.has_any_selector());
        assert!(hit_flt.matches_entry(&parsed));
        let miss_flt = ConntrackFilterSpec {
            dst_port: Some(80),
            ..Default::default()
        };
        assert!(!miss_flt.matches_entry(&parsed));

        // 2. Разбор multipart WG_CMD_GET_DEVICE (без возврата private_key и с объединением allowed_ips)
        let srv_pub = [0x11u8; 32];
        let srv_priv = [0xEEu8; 32];
        let peer_pub = [0x22u8; 32];
        let peer_psk = [0x33u8; 32];

        let mut p1 = NlBuf::new();
        p1.push_genlmsghdr(uapi::WG_CMD_GET_DEVICE, uapi::WG_GENL_VERSION);
        p1.attr_ne32(uapi::WGDEVICE_A_IFINDEX, 5);
        p1.attr_str(uapi::WGDEVICE_A_IFNAME, "wg0");
        p1.attr(uapi::WGDEVICE_A_PRIVATE_KEY, &srv_priv);
        p1.attr(uapi::WGDEVICE_A_PUBLIC_KEY, &srv_pub);
        p1.attr_ne16(uapi::WGDEVICE_A_LISTEN_PORT, 51820);
        p1.attr_ne32(uapi::WGDEVICE_A_FWMARK, 42);
        p1.nested(uapi::WGDEVICE_A_PEERS, |peers| {
            peers.nested(1, |p| {
                p.attr(uapi::WGPEER_A_PUBLIC_KEY, &peer_pub);
                p.attr(uapi::WGPEER_A_PRESHARED_KEY, &peer_psk);
                let mut sa = [0u8; 16];
                sa[0..2].copy_from_slice(&u16::from(uapi::AF_INET).to_ne_bytes());
                sa[2..4].copy_from_slice(&51820u16.to_be_bytes());
                sa[4..8].copy_from_slice(&[203, 0, 113, 9]);
                p.attr(uapi::WGPEER_A_ENDPOINT, &sa);
                p.attr_ne16(uapi::WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, 25);
                let mut ts = [0u8; 16];
                ts[0..8].copy_from_slice(&1_750_000_123i64.to_ne_bytes());
                p.attr(uapi::WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
                p.attr(uapi::WGPEER_A_RX_BYTES, &2048u64.to_ne_bytes());
                p.attr(uapi::WGPEER_A_TX_BYTES, &4096u64.to_ne_bytes());
                p.nested(uapi::WGPEER_A_ALLOWEDIPS, |aips| {
                    aips.nested(1, |a| {
                        a.attr_ne16(uapi::WGALLOWEDIP_A_FAMILY, u16::from(uapi::AF_INET));
                        a.attr(uapi::WGALLOWEDIP_A_IPADDR, &[10, 77, 0, 2]);
                        a.attr_u8(uapi::WGALLOWEDIP_A_CIDR_MASK, 32);
                    });
                });
            });
        });

        let mut p2 = NlBuf::new();
        p2.push_genlmsghdr(uapi::WG_CMD_GET_DEVICE, uapi::WG_GENL_VERSION);
        p2.attr_str(uapi::WGDEVICE_A_IFNAME, "wg0");
        p2.nested(uapi::WGDEVICE_A_PEERS, |peers| {
            peers.nested(1, |p| {
                p.attr(uapi::WGPEER_A_PUBLIC_KEY, &peer_pub);
                p.nested(uapi::WGPEER_A_ALLOWEDIPS, |aips| {
                    aips.nested(1, |a| {
                        a.attr_ne16(uapi::WGALLOWEDIP_A_FAMILY, u16::from(uapi::AF_INET));
                        a.attr(uapi::WGALLOWEDIP_A_IPADDR, &[10, 78, 0, 0]);
                        a.attr_u8(uapi::WGALLOWEDIP_A_CIDR_MASK, 24);
                    });
                });
            });
        });

        let wg = parse_wg_get_device_replies("wg0", &[p1.as_slice(), p2.as_slice()])
            .unwrap_or_else(|e| panic!("wg parse: {e}"));
        assert_eq!(wg.ifname, "wg0");
        assert_eq!(wg.listen_port, 51820);
        assert_eq!(wg.fwmark, 42);
        assert!(wg.public_key_b64.is_some());
        assert_eq!(wg.peers.len(), 1);
        assert!(wg.peers[0].has_preshared_key);
        assert_eq!(
            wg.peers[0].endpoint,
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                51820
            ))
        );
        assert_eq!(wg.peers[0].last_handshake_unix, Some(1_750_000_123));
        assert_eq!(wg.peers[0].rx_bytes, 2048);
        assert_eq!(wg.peers[0].tx_bytes, 4096);
        assert_eq!(wg.peers[0].allowed_ips.len(), 2);
        // Приватный ключ и сырой PSK отсутствуют в сериализованном DTO
        let serialized = serde_json::to_string(&wg).unwrap_or_default();
        assert!(!serialized.contains("private_key"));
    }

    #[test]
    fn dhcp4_wan_emits_postrouting_bypass_and_lifts_fail_closed_guard_with_dynamic_ip() {
        let mut cfg = empty_test_config("gw-dhcp", "cl-dhcp");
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
                zone: Some("wan".to_owned()),
                mtu: 1500,
                dhcp4_client: true,
                ..Default::default()
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("10.0.10.1/24")],
                ..Default::default()
            },
        ];
        let ir = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("compile_policy dhcp4 wan failed: {e:?}"));

        let before = compile_policy_to_nft(&ir, &NftCompileEnv::default(), "firewall")
            .unwrap_or_else(|e| panic!("compile nft before lease failed: {e}"));
        assert!(
            before
                .rules
                .iter()
                .any(|r| r.chain == "nat_postrouting"
                    && r.comment == "post-dhcp4-client-bypass-wan0"),
            "nat_postrouting must exempt DHCPv4 client UDP 68->67 before masquerade"
        );
        assert!(
            before
                .rules
                .iter()
                .any(|r| r.chain == "filter_forward" && r.comment == "fwd-fail-closed-dynamic-wan0"),
            "filter_forward must drop egress before dynamic IP is learned"
        );

        let mut env_leased = NftCompileEnv::default();
        env_leased.dynamic_iface_ips.insert(
            "wan0".to_owned(),
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                192, 168, 1, 70,
            ))],
        );
        let after = compile_policy_to_nft(&ir, &env_leased, "firewall")
            .unwrap_or_else(|e| panic!("compile nft after lease failed: {e}"));
        assert!(
            !after
                .rules
                .iter()
                .any(|r| r.chain == "filter_forward" && r.comment == "fwd-fail-closed-dynamic-wan0"),
            "fail-closed dynamic guard must lift once dynamic_iface_ips has a lease"
        );
    }
}
