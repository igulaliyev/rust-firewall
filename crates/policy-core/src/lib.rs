//! Независимый эталонный интерпретатор политики (`policy-core`), Canary и оракул `RULE-01..08`.

pub mod canary;
pub mod evaluator;

pub use canary::{
    BeforeAfterComparison, CanaryFlow, CanaryResult, compare_before_after, run_canary_suite,
};
pub use evaluator::{
    BridgeDecision, CompiledPolicyIndex, DecisionStage, EvaluationTrace, RuntimeEvaluationEnv,
    SimulatedBridgeFrame, Verdict, evaluate_bridge_frame, evaluate_output_packet,
    evaluate_output_packet_with_env, evaluate_packet, evaluate_packet_indexed,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use firewall_config::{
        AddressFamily, BogonsFilterMode, CrossVlanHairpinSnat, DnatRuleConfig, EndpointMatch,
        ExternalDestSelector, FirewallConfig, FloatingVipConfig, HairpinConfig, InterfaceConfig,
        InterfaceKind, L4Proto, NatMode, PortRange, RevokeMode, RoutedNatPoolConfig, RuleAction,
        RuleChain, RuleConfig, StaticRouteConfig, VipInputPolicy, ZoneConfig, ZoneRole,
        empty_test_config,
    };
    use ipnet::IpNet;
    use packet_core::{
        PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, SimulatedConnState, SimulatedPacket, TcpFlags,
    };
    use policy_ir::{CompileContext, CtRuleLabel, compile_policy};
    use proptest::prelude::*;

    use super::*;

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("invalid ipnet {s}: {e}"),
        }
    }

    fn base_lab_config() -> FirewallConfig {
        let mut cfg = empty_test_config("lab-fw", "cluster-1");
        cfg.cluster_shared.management_auth.listen_vrf = "vrf-mgmt".to_owned();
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
            ZoneConfig {
                name: "dmz".to_owned(),
                role: ZoneRole::Dmz,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "mgmt".to_owned(),
                role: ZoneRole::Mgmt,
                default_intra_zone_deny: true,
                bogons_filter: BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "vrf-mgmt".to_owned(),
                kind: InterfaceKind::VrfMgmt,
                parent: None,
                vlan_id: None,
                vrf_table_id: Some(250),
                zone: None,
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
                ..Default::default()
            },
            InterfaceConfig {
                name: "mgmt0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("mgmt".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.250.10.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: Some("vrf-mgmt".to_owned()),
                ..Default::default()
            },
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
                node_addresses: vec![net("198.51.100.2/24"), net("2001:db8:100::2/64")],
                floating_vips: vec![FloatingVipConfig {
                    address: net("2001:db8:100::10/128"),
                    input_policy: VipInputPolicy::Drop,
                }],
                dhcp4_client: true,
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
                node_addresses: vec![net("10.0.0.1/8"), net("2001:db8:200::1/64")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: true,
                master_vrf: None,
                ..Default::default()
            },
            InterfaceConfig {
                name: "dmz0".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("dmz".to_owned()),
                untagged_trunk: false,
                mtu: 1400,
                pci_or_mac_match: None,
                node_addresses: vec![net("192.0.2.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
                ..Default::default()
            },
        ];
        cfg.node_local.static_routes = vec![StaticRouteConfig {
            destination: net("0.0.0.0/0"),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            interface: "wan0".to_owned(),
            table_id: Some(254),
            metric: 100,
        }];
        cfg.cluster_shared.routed_nat_pools = vec![RoutedNatPoolConfig {
            id: "pool-dmz".to_owned(),
            interface: "wan0".to_owned(),
            cidr: net("203.0.113.0/29"),
        }];
        cfg.cluster_shared.nat.dnat = vec![DnatRuleConfig {
            id: "dnat-web".to_owned(),
            enabled: true,
            ingress_zone: "wan".to_owned(),
            ingress_interface: Some("wan0".to_owned()),
            family: AddressFamily::Ipv4,
            original_destination: ExternalDestSelector::Cidr(net("203.0.113.3/32")),
            protocol: L4Proto::Tcp,
            original_port: 443,
            translate_to: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            translate_port: 8443,
            hairpin: HairpinConfig {
                zones: vec!["dmz".to_owned()],
                cross_vlan_snat: CrossVlanHairpinSnat::PreserveClientIp,
            },
        }];
        // Канонический пример first-match из раздела 15 (RULE-01 / RULE-02):
        // 1. allow 10.0.0.0/8 -> 192.0.2.10 TCP/443
        // 2. deny  10.1.0.0/16 -> any
        cfg.cluster_shared.rules = vec![
            RuleConfig {
                id: "allow-10-to-web".to_owned(),
                enabled: true,
                uid: Some(101),
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                ingress_interface: None,
                egress_zone: "dmz".to_owned(),
                egress_interface: None,
                nat_mode: NatMode::Routed,
                dnat_ref: None,
                source: EndpointMatch::Cidr(net("10.0.0.0/8")),
                destination: EndpointMatch::Cidr(net("192.0.2.10/32")),
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange::single(443)],
                syn_protection: Default::default(),
                action: RuleAction::Allow,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: false,
            },
            RuleConfig {
                id: "deny-10-1-all".to_owned(),
                enabled: true,
                uid: Some(102),
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                ingress_interface: None,
                egress_zone: "dmz".to_owned(),
                egress_interface: None,
                nat_mode: NatMode::Routed,
                dnat_ref: None,
                source: EndpointMatch::Cidr(net("10.1.0.0/16")),
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: None,
                destination_ports: vec![],
                syn_protection: Default::default(),
                action: RuleAction::Deny,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: false,
            },
            RuleConfig {
                id: "allow-wan-dnat-web".to_owned(),
                enabled: true,
                uid: Some(103),
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "wan".to_owned(),
                ingress_interface: Some("wan0".to_owned()),
                egress_zone: "dmz".to_owned(),
                egress_interface: Some("dmz0".to_owned()),
                nat_mode: NatMode::Dnat,
                dnat_ref: Some("dnat-web".to_owned()),
                source: EndpointMatch::Any,
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange::single(8443)],
                syn_protection: Default::default(),
                action: RuleAction::Allow,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: false,
            },
            RuleConfig {
                id: "allow-dmz-hairpin-web".to_owned(),
                enabled: true,
                uid: Some(104),
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "dmz".to_owned(),
                ingress_interface: None,
                egress_zone: "dmz".to_owned(),
                egress_interface: None,
                nat_mode: NatMode::Dnat,
                dnat_ref: Some("dnat-web".to_owned()),
                source: EndpointMatch::Cidr(net("192.0.2.0/24")),
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange::single(8443)],
                syn_protection: Default::default(),
                action: RuleAction::Allow,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: false,
            },
        ];
        cfg.cluster_shared.management_auth.web_portal.allowed_cidrs = vec![net("10.250.10.0/24")];
        cfg
    }

    fn pkt_tcp(
        iface: &str,
        src: IpAddr,
        dst: IpAddr,
        sport: u16,
        dport: u16,
        state: SimulatedConnState,
    ) -> SimulatedPacket {
        SimulatedPacket {
            ingress_iface: iface.to_owned(),
            vrf_name: None,
            src_ip: src,
            dst_ip: dst,
            proto: PROTO_TCP,
            src_port: Some(sport),
            dst_port: Some(dport),
            tcp_flags: Some(TcpFlags(TcpFlags::SYN)),
            tcp_mss: Some(1460),
            icmp_type: None,
            icmp_code: None,
            icmp_payload_len: 0,
            pmtud_mtu: None,
            hoplimit_or_ttl: 64,
            is_fragment: false,
            conn_state: state,
            direction: packet_core::FlowDirection::Original,
            is_dnat_marked: false,
            ct_rule_uid: None,
            ct_rule_gen: None,
        }
    }

    #[test]
    fn canonical_first_match_and_dnat_spoof_and_hairpin_and_revocation() {
        let cfg = base_lab_config();
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(i) => i,
            Err(e) => panic!("ожидалась валидная политика: {e:?}"),
        };
        let mut env = RuntimeEvaluationEnv::default();

        // 1. Канонический first-match (раздел 15): 10.1.2.3 -> 192.0.2.10:443 ALLOW (правило 1), :22 DENY (правило 2)
        let p443 = pkt_tcp(
            "lan0",
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            50000,
            443,
            SimulatedConnState::New,
        );
        let t443 = evaluate_packet(&ir, &env, &p443);
        assert_eq!(t443.verdict, Verdict::Allow);
        assert_eq!(t443.matched_rule_id.as_deref(), Some("allow-10-to-web"));
        assert_eq!(t443.clamped_tcp_mss, Some(1360)); // dmz0 MTU=1400 -> 1400-40=1360!

        let p22 = pkt_tcp(
            "lan0",
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            50001,
            22,
            SimulatedConnState::New,
        );
        let t22 = evaluate_packet(&ir, &env, &p22);
        assert_eq!(t22.verdict, Verdict::Drop);
        assert_eq!(t22.matched_rule_id.as_deref(), Some("deny-10-1-all"));

        // 2. RULE-07: Прямой spoofed пакет с WAN на внутренний IP 192.0.2.10:8443 БЕЗ DNAT не может совпасть с allow-wan-dnat-web!
        let spoof_direct = pkt_tcp(
            "wan0",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            44444,
            8443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &spoof_direct).verdict,
            Verdict::Drop
        );

        // Валидный DNAT с WAN на 203.0.113.3:443 проходит! Неиспользуемый 203.0.113.4 уходит в blackhole!
        let valid_dnat = pkt_tcp(
            "wan0",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)),
            44445,
            443,
            SimulatedConnState::New,
        );
        let t_dnat = evaluate_packet(&ir, &env, &valid_dnat);
        assert_eq!(t_dnat.verdict, Verdict::Allow);
        assert_eq!(
            t_dnat.translated_dst,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
        );
        assert_eq!(t_dnat.translated_dst_port, Some(8443));

        let unused_pool = pkt_tcp(
            "wan0",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)),
            44446,
            443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &unused_pool).stage,
            DecisionStage::RoutingUnreachableOrBlackhole
        );

        // 3. Односегментный Hairpin NAT из dmz0 -> 203.0.113.3:443 получает SNAT на IP dmz0!
        let hairpin = pkt_tcp(
            "dmz0",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)),
            40000,
            443,
            SimulatedConnState::New,
        );
        let t_hp = evaluate_packet(&ir, &env, &hairpin);
        assert_eq!(t_hp.verdict, Verdict::Allow);
        assert!(t_hp.hairpin_snat_applied);
        assert_eq!(t_hp.translated_src, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));

        // 4. L2-04: EDL deny раньше DHCPv4 bootstrap, транзитный спуфинг sport 67 dport 68 на чужой IP блокируется check_wan_bogons!
        let mut spoof_dhcp = pkt_tcp(
            "wan0",
            IpAddr::V4(Ipv4Addr::new(10, 50, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            67,
            68,
            SimulatedConnState::New,
        );
        spoof_dhcp.proto = PROTO_UDP;
        assert_eq!(
            evaluate_packet(&ir, &env, &spoof_dhcp).stage,
            DecisionStage::RawPreroutingWanBogons
        );

        // 5. IFACE-07: VIP с input_policy: drop блокирует TCP INPUT, но пропускает ICMPv6 NS (135, hoplimit=255)
        let vip_tcp = pkt_tcp(
            "wan0",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            1234,
            443,
            SimulatedConnState::New,
        );
        let _ = vip_tcp;
        let vip_v6_tcp = pkt_tcp(
            "wan0",
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x0099)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x0010)),
            1234,
            443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &vip_v6_tcp).verdict,
            Verdict::Drop
        );

        let mut vip_v6_ns = vip_v6_tcp;
        vip_v6_ns.proto = PROTO_ICMPV6;
        vip_v6_ns.icmp_type = Some(135);
        vip_v6_ns.icmp_code = Some(0);
        vip_v6_ns.hoplimit_or_ttl = 255;
        vip_v6_ns.conn_state = SimulatedConnState::Untracked;
        assert_eq!(
            evaluate_packet(&ir, &env, &vip_v6_ns).verdict,
            Verdict::Allow
        );

        // 6. RULE-08: отзыв активной ESTABLISHED-сессии по CtRuleLabel (uid=101, gen=1)
        let mut est = p443.clone();
        est.conn_state = SimulatedConnState::Established;
        est.ct_rule_uid = Some(101);
        est.ct_rule_gen = Some(1);
        assert_eq!(evaluate_packet(&ir, &env, &est).verdict, Verdict::Allow);

        env.revoked_ct_labels.insert(CtRuleLabel::new(101, 1));
        let est_revoked = evaluate_packet(&ir, &env, &est);
        assert_eq!(est_revoked.verdict, Verdict::Drop);
        assert_eq!(
            est_revoked.stage,
            DecisionStage::FilterForwardRevocationOrLabel
        );

        // 7. ROUTE-04: трафик из vrf-mgmt (mgmt0) не маршрутизируется в main (192.0.2.10), а доступ на Web Portal разрешён!
        let mgmt_to_dmz = pkt_tcp(
            "mgmt0",
            IpAddr::V4(Ipv4Addr::new(10, 250, 10, 5)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            55555,
            443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &mgmt_to_dmz).stage,
            DecisionStage::RoutingUnreachableOrBlackhole
        );

        let mgmt_to_portal = pkt_tcp(
            "mgmt0",
            IpAddr::V4(Ipv4Addr::new(10, 250, 10, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 250, 10, 1)),
            55556,
            8443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &mgmt_to_portal).verdict,
            Verdict::Allow
        );

        // 8. SSH fail-closed когда ssh.allowed_cidrs пуст (даже если web_portal.allowed_cidrs заполнен!)
        let mgmt_to_ssh = pkt_tcp(
            "mgmt0",
            IpAddr::V4(Ipv4Addr::new(10, 250, 10, 5)),
            IpAddr::V4(Ipv4Addr::new(10, 250, 10, 1)),
            55557,
            22,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &mgmt_to_ssh).verdict,
            Verdict::Drop
        );

        // 9. Локально исходящий трафик ("self") маршрутизируется через evaluate_output, не через forward!
        let mut self_ra_wan = pkt_tcp(
            "self",
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x0099)),
            0,
            0,
            SimulatedConnState::Untracked,
        );
        self_ra_wan.proto = PROTO_ICMPV6;
        self_ra_wan.icmp_type = Some(134);
        self_ra_wan.icmp_code = Some(0);
        self_ra_wan.hoplimit_or_ttl = 255;
        let t_ra = evaluate_packet(&ir, &env, &self_ra_wan);
        assert_eq!(t_ra.verdict, Verdict::Drop);
        assert_eq!(t_ra.stage, DecisionStage::FilterOutputPrologue);

        // 10. Проверка истечения срока expires_at_unix в RevocationOverlay и блокировки dst_ip в EDL
        let mut env_edl = RuntimeEvaluationEnv {
            now_unix: Some(2000),
            ..Default::default()
        };
        env_edl
            .revocation_overlay
            .revoked_cidrs
            .push(firewall_config::RevokedCidrEntry {
                cidr: net("192.0.2.10/32"),
                reason: "expired-temp-block".to_owned(),
                expires_at_unix: Some(1500),
            });
        // Просроченная запись НЕ блокирует
        assert_eq!(
            evaluate_packet(&ir, &env_edl, &p443).verdict,
            Verdict::Allow
        );
        // Активная запись на dst_ip БЛОКИРУЕТ на raw_prerouting
        env_edl.revocation_overlay.revoked_cidrs[0].expires_at_unix = Some(3000);
        let t_edl = evaluate_packet(&ir, &env_edl, &p443);
        assert_eq!(t_edl.verdict, Verdict::Drop);
        assert_eq!(t_edl.stage, DecisionStage::RawPreroutingEdlOrRevoke);

        // 11. EDL в raw_output блокирует исходящий трафик ДО NDP/MLD (и ::ffff:1.2.3.4 блокируется как v4-mapped)
        let mut ndp_out = pkt_tcp(
            "self",
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x0077)),
            0,
            0,
            SimulatedConnState::Untracked,
        );
        ndp_out.proto = PROTO_ICMPV6;
        ndp_out.icmp_type = Some(135);
        ndp_out.icmp_code = Some(0);
        ndp_out.hoplimit_or_ttl = 255;
        let mut env_out_edl = RuntimeEvaluationEnv::default();
        env_out_edl
            .emergency_edl_deny
            .push(net("2001:db8:100::77/128"));
        assert_eq!(
            evaluate_output_packet_with_env(&ir, &env_out_edl, &ndp_out, "wan0").verdict,
            Verdict::Drop
        );

        let v4_mapped_pkt = pkt_tcp(
            "wan0",
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 2)),
            50000,
            443,
            SimulatedConnState::New,
        );
        assert_eq!(
            evaluate_packet(&ir, &env, &v4_mapped_pkt).stage,
            DecisionStage::RawPreroutingAntiSpoof
        );

        // 12. Динамический IPv6 `prefix_from_interface`: fail-closed без префикса и Allow при совпадении!
        let mut cfg_v6 = base_lab_config();
        cfg_v6.cluster_shared.rules.push(RuleConfig {
            id: "v6-prefix-rule".to_owned(),
            enabled: true,
            uid: Some(201),
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv6,
            ingress_zone: "wan".to_owned(),
            ingress_interface: None,
            egress_zone: "dmz".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::Any,
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: Some(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x99)),
            prefix_from_interface: Some("dmz0".to_owned()),
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: Default::default(),
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });
        cfg_v6
            .node_local
            .static_routes
            .push(firewall_config::StaticRouteConfig {
                destination: net("2001:db8:300::/64"),
                gateway: None,
                interface: "dmz0".to_owned(),
                metric: 10,
                table_id: Some(254),
            });
        let ir_v6 = match compile_policy(&cfg_v6, &CompileContext::default()) {
            Ok(i) => i,
            Err(e) => panic!("invalid v6 cfg: {e:?}"),
        };
        let pkt_v6_host = pkt_tcp(
            "wan0",
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x55)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0300, 0, 0, 0, 0, 0x99)),
            44444,
            443,
            SimulatedConnState::New,
        );
        // Без динамического префикса dmz0 — fail-closed Drop!
        assert_eq!(
            evaluate_packet(&ir_v6, &RuntimeEvaluationEnv::default(), &pkt_v6_host).verdict,
            Verdict::Drop
        );
        // С динамическим префиксом 2001:db8:300::/64 — Allow!
        let mut env_v6 = RuntimeEvaluationEnv::default();
        env_v6.dynamic_iface_ips.insert(
            "dmz0".to_owned(),
            vec![IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0x0300, 0, 0, 0, 0, 1,
            ))],
        );
        assert_eq!(
            evaluate_packet(&ir_v6, &env_v6, &pkt_v6_host).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn p2_bridge_evaluator_and_tenant_vrf_ct_zone_isolation() {
        let mut cfg = empty_test_config("fw-p2", "cl-p2");
        cfg.cluster_shared.zones = vec![ZoneConfig {
            name: "tenant-a".to_owned(),
            role: ZoneRole::Internal,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::None,
        }];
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
                name: "eth2".to_owned(),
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
                name: "br0.100".to_owned(),
                kind: InterfaceKind::BridgeSvi,
                parent: Some("br0".to_owned()),
                vlan_id: Some(100),
                zone: Some("tenant-a".to_owned()),
                master_vrf: Some("vrf-a".to_owned()),
                node_addresses: vec![net("10.0.0.1/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared
            .bridge_profiles
            .push(firewall_config::BridgeProfileConfig {
                bridge: "br0".to_owned(),
                ports: vec![
                    firewall_config::BridgePortSecurityConfig {
                        name: "eth1".to_owned(),
                        port_isolation: true,
                        dai: true,
                        dhcp_snooping: true,
                        ra_guard: true,
                        ..Default::default()
                    },
                    firewall_config::BridgePortSecurityConfig {
                        name: "eth2".to_owned(),
                        port_isolation: true,
                        trusted_dhcp: true,
                        trusted_ra: true,
                        ..Default::default()
                    },
                ],
                static_bindings: vec![firewall_config::StaticBridgeBindingConfig {
                    port: "eth1".to_owned(),
                    mac: "52:54:00:11:22:33".to_owned(),
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50)),
                }],
                ..Default::default()
            });
        cfg.cluster_shared
            .tenant_vrfs
            .push(firewall_config::TenantVrfConfig {
                name: "vrf-a".to_owned(),
                vrf_id: 7,
                table_id: 1001,
                interfaces: vec!["br0.100".to_owned()],
                fail_closed_unreachable: true,
            });
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(i) => i,
            Err(e) => panic!("compile_policy P2 failed: {e:?}"),
        };

        let dyn_bindings = std::collections::BTreeSet::new();
        // 1. IPv6-фрагмент на L2 безусловно отбрасывается (RFC 6980/7113)
        let frag_frame = SimulatedBridgeFrame {
            bridge: "br0".to_owned(),
            ingress_port: "eth1".to_owned(),
            egress_port: None,
            src_mac: [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
            ethertype: 0x86DD,
            vlan_id: Some(100),
            is_ipv6_fragment: true,
            icmpv6_type: Some(134),
            udp_ports: None,
            arp_sender_mac: None,
            arp_sender_ip: None,
            src_ipv6: None,
        };
        assert_eq!(
            evaluate_bridge_frame(&ir, &frag_frame, &dyn_bindings).verdict,
            Verdict::Drop
        );

        // 2. Trusted DHCP ответ на eth2 отправляется в nflog и пропускается
        let dhcp_trusted = SimulatedBridgeFrame {
            bridge: "br0".to_owned(),
            ingress_port: "eth2".to_owned(),
            egress_port: None,
            src_mac: [0x52, 0x54, 0x00, 0x00, 0x00, 0x01],
            ethertype: 0x0800,
            vlan_id: Some(100),
            is_ipv6_fragment: false,
            icmpv6_type: None,
            udp_ports: Some((67, 68)),
            arp_sender_mac: None,
            arp_sender_ip: None,
            src_ipv6: None,
        };
        let dec = evaluate_bridge_frame(&ir, &dhcp_trusted, &dyn_bindings);
        assert_eq!(dec.verdict, Verdict::Allow);
        assert!(dec.snoop_to_nflog);

        // 3. ct_zone назначается из @vrf_iface_to_zone (`br0.100 -> 7`)
        let pkt = pkt_tcp(
            "br0.100",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            44444,
            443,
            SimulatedConnState::New,
        );
        let trace = evaluate_packet(&ir, &RuntimeEvaluationEnv::default(), &pkt);
        assert_eq!(trace.assigned_ct_zone, 7);
    }

    proptest! {
        #[test]
        fn proptest_first_match_in_10_0_0_8_subnet(
            second_octet in 0u8..=255,
            third_octet in 0u8..=255,
            fourth_octet in 1u8..=254,
            dport in prop_oneof![Just(443u16), Just(22u16), Just(80u16)]
        ) {
            let cfg = base_lab_config();
            let ir = match compile_policy(&cfg, &CompileContext::default()) {
                Ok(i) => i,
                Err(e) => panic!("invalid base cfg: {e:?}"),
            };
            let env = RuntimeEvaluationEnv::default();
            let src = IpAddr::V4(Ipv4Addr::new(10, second_octet, third_octet, fourth_octet));
            let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
            let pkt = pkt_tcp("lan0", src, dst, 40000, dport, SimulatedConnState::New);
            let trace = evaluate_packet(&ir, &env, &pkt);

            if dport == 443 {
                prop_assert_eq!(trace.verdict, Verdict::Allow);
            } else {
                prop_assert_eq!(trace.verdict, Verdict::Drop);
            }
        }
    }
}
