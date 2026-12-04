//! Крейт `policy-ir`: нормализация, кросс-валидация и анализ политики межсетевого экрана.

pub mod ct_label;
pub mod error;
pub mod iface_dag;
pub mod ips_ti_ha_validation;
pub mod nat_and_rules;
pub mod object_dag;
pub mod p2_validation;
pub mod routing_and_qos;
pub mod shadowing_diff;

use std::collections::BTreeMap;

use firewall_config::{
    BridgeProfileConfig, DnatRuleConfig, DynamicRoutingConfig, EbpfAccelerationConfig,
    FirewallConfig, FlowSpecRuleConfig, FlowtableConfig, HaClusterConfig, HardwareProfile,
    InterVrfLeakRouteConfig, IpsConfig, ManagementAuthConfig, MirroringConfig,
    MultiWanRoutingConfig, QosConfig, SnatRuleConfig, StormControlConfig, SysctlClassCTuning,
    TelemetryAnalyticsConfig, TenantVrfConfig, TiDnsConfig, XdrPostureConfig, ZoneConfig,
};
use serde::{Deserialize, Serialize};

pub use ct_label::{
    CtRuleLabel, RevocationPlan, RuleGenSnapshot, compute_revocation_plan, deterministic_rule_uid,
};
pub use error::{ValidationCode, ValidationError};
pub use iface_dag::{
    CompiledInterface, CompiledNetwork, CompiledRoute, Ipv6AddrGenMode, compile_interface_dag,
};
pub use nat_and_rules::{CompileContext, CompiledRule, validate_and_compile_policy_rules};
pub use object_dag::{
    CompiledAddressSet, CompiledObjects, CompiledService, MAX_OBJECT_GROUP_DEPTH, TagSelectorExpr,
    compile_object_dag, eval_tag_selector, parse_tag_selector, short_stable_id8,
    validate_spiffe_id,
};
pub use p2_validation::{CompiledP2Validation, parse_mac_str, validate_p2_extensions};
pub use shadowing_diff::{
    SemanticDiff, ShadowingWarning, compute_semantic_diff, detect_shadowed_rules,
};

/// Версионированное промежуточное представление проверенной политики (`PolicyIr`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyIr {
    pub schema_version: u32,
    pub node_id: String,
    pub cluster_id: String,
    pub ha_enabled: bool,
    pub profile: HardwareProfile,
    pub network: CompiledNetwork,
    pub zones: Vec<ZoneConfig>,
    pub objects: CompiledObjects,
    pub dnat_rules: BTreeMap<String, DnatRuleConfig>,
    pub one_to_one_nat: Vec<firewall_config::OneToOneNatConfig>,
    pub snat_rules: Vec<SnatRuleConfig>,
    pub rules: Vec<CompiledRule>,
    pub management_auth: ManagementAuthConfig,
    pub sysctl_tuning: SysctlClassCTuning,
    pub shadowed_warnings: Vec<ShadowingWarning>,
    // ---- Скомпилированные секции P1 Enterprise ----
    #[serde(default)]
    pub routing: MultiWanRoutingConfig,
    #[serde(default)]
    pub dynamic_routing: Option<DynamicRoutingConfig>,
    #[serde(default)]
    pub qos: QosConfig,
    #[serde(default)]
    pub mirroring: MirroringConfig,
    #[serde(default)]
    pub l2_storm_control: StormControlConfig,
    #[serde(default)]
    pub flowtable: FlowtableConfig,
    #[serde(default)]
    pub ips: IpsConfig,
    #[serde(default)]
    pub ti_and_dns: TiDnsConfig,
    #[serde(default)]
    pub telemetry: TelemetryAnalyticsConfig,
    #[serde(default)]
    pub xdr_posture: XdrPostureConfig,
    #[serde(default)]
    pub ha: HaClusterConfig,
    // ---- Скомпилированные секции P2 ----
    #[serde(default)]
    pub bridge_profiles: Vec<BridgeProfileConfig>,
    #[serde(default)]
    pub tenant_vrfs: Vec<TenantVrfConfig>,
    /// Карта `@vrf_iface_to_zone` (`ifname -> ct zone u16`), покрывающая и slave-порты (Pass 1), и VRF master (Pass 2).
    #[serde(default)]
    pub vrf_iface_to_zone: BTreeMap<String, u16>,
    #[serde(default)]
    pub inter_vrf_leaks: Vec<InterVrfLeakRouteConfig>,
    #[serde(default)]
    pub flowspec_rx_rules: Vec<FlowSpecRuleConfig>,
    #[serde(default)]
    pub ebpf: EbpfAccelerationConfig,
}

/// Валидирует и компилирует декларативную конфигурацию в согласованный `PolicyIr`.
pub fn compile_policy(
    cfg: &FirewallConfig,
    ctx: &CompileContext,
) -> Result<PolicyIr, Vec<ValidationError>> {
    let mut errors = Vec::new();
    let mut network = compile_interface_dag(cfg, &mut errors);
    let mut objects = compile_object_dag(&cfg.cluster_shared, &mut errors);
    let (zones, dnat_rules, snat_rules, rules) =
        validate_and_compile_policy_rules(cfg, &network, &mut objects, ctx, &mut errors);

    routing_and_qos::validate_p1_routing_qos_and_mirroring(
        cfg,
        &network,
        &zones,
        &rules,
        &mut errors,
    );
    ips_ti_ha_validation::validate_p1_ips_ti_telemetry_and_ha(cfg, &network, &mut errors);
    let p2_compiled =
        p2_validation::validate_p2_extensions(cfg, &network, &zones, &rules, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }

    network.routes.extend(p2_compiled.inter_vrf_routes);

    let shadowed_warnings = detect_shadowed_rules(&rules, &objects);

    Ok(PolicyIr {
        schema_version: cfg.version,
        node_id: cfg.node_local.node_id.clone(),
        cluster_id: cfg.cluster_shared.cluster_id.clone(),
        ha_enabled: cfg.node_local.ha_enabled,
        profile: cfg.profile,
        network,
        zones,
        objects,
        dnat_rules,
        one_to_one_nat: cfg.cluster_shared.nat.one_to_one.clone(),
        snat_rules,
        rules,
        management_auth: cfg.cluster_shared.management_auth.clone(),
        sysctl_tuning: cfg.cluster_shared.sysctl_tuning.clone(),
        shadowed_warnings,
        routing: cfg.cluster_shared.routing.clone(),
        dynamic_routing: cfg.cluster_shared.dynamic_routing.clone(),
        qos: cfg.cluster_shared.qos.clone(),
        mirroring: cfg.cluster_shared.mirroring.clone(),
        l2_storm_control: cfg.cluster_shared.l2_storm_control.clone(),
        flowtable: cfg.cluster_shared.flowtable.clone(),
        ips: cfg.cluster_shared.ips.clone(),
        ti_and_dns: cfg.cluster_shared.ti_and_dns.clone(),
        telemetry: cfg.cluster_shared.telemetry.clone(),
        xdr_posture: cfg.cluster_shared.xdr_posture.clone(),
        ha: cfg.cluster_shared.ha.clone(),
        bridge_profiles: cfg.cluster_shared.bridge_profiles.clone(),
        tenant_vrfs: cfg.cluster_shared.tenant_vrfs.clone(),
        vrf_iface_to_zone: p2_compiled.vrf_iface_to_zone,
        inter_vrf_leaks: cfg.cluster_shared.inter_vrf_leaks.clone(),
        flowspec_rx_rules: cfg.cluster_shared.flowspec_rx_rules.clone(),
        ebpf: cfg.cluster_shared.ebpf.clone(),
    })
}

#[cfg(test)]
mod tests {
    use firewall_config::{
        AddressFamily, AddressObjectConfig, EndpointMatch, ExternalDestSelector, InterfaceConfig,
        InterfaceKind, L4Proto, NatMode, ObjectGroupConfig, ObjectKind, PortRange, RevokeMode,
        RuleAction, RuleChain, RuleConfig, SynProtectionConfig, SynProtectionMode, UrlObjectConfig,
        ZoneConfig, ZoneRole, empty_test_config,
    };
    use ipnet::IpNet;

    use super::*;

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    #[test]
    fn validates_object_dag_and_synproxy_dnat_and_untagged_trunk() {
        let mut cfg = empty_test_config("fw-1", "cl-1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "dmz".to_owned(),
                role: ZoneRole::Dmz,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![InterfaceConfig {
            name: "eth0".to_owned(),
            kind: InterfaceKind::Physical,
            parent: None,
            vlan_id: None,
            vrf_table_id: None,
            zone: Some("wan".to_owned()),
            untagged_trunk: true, // НАРУШЕНИЕ: untagged_trunk с зоной и IP!
            mtu: 1500,
            pci_or_mac_match: None,
            node_addresses: vec![net("198.51.100.2/24")],
            floating_vips: vec![],
            dhcp4_client: false,
            wan_slaac: false,
            ipv6_ra_server: false,
            master_vrf: None,
            ..Default::default()
        }];
        cfg.cluster_shared
            .objects
            .addresses
            .push(AddressObjectConfig {
                id: "addr-1".to_owned(),
                cidrs: vec![net("10.0.0.0/8")],
                ranges: vec![],
                dynamic_empty_ok: false,
                tags: vec![],
            });
        cfg.cluster_shared.objects.urls.push(UrlObjectConfig {
            id: "url-1".to_owned(),
            patterns: vec!["https://bad.example/*".to_owned()],
        });
        cfg.cluster_shared.groups.push(ObjectGroupConfig {
            id: "grp-mixed".to_owned(),
            kind: ObjectKind::Address,
            members: vec!["addr-1".to_owned(), "url-1".to_owned()], // НАРУШЕНИЕ смешения
            tag_selector: None,
            max_entries: 4096,
        });
        cfg.cluster_shared.nat.dnat.push(DnatRuleConfig {
            id: "dnat-1".to_owned(),
            ingress_zone: "wan".to_owned(),
            ingress_interface: None,
            family: AddressFamily::Ipv4,
            original_destination: ExternalDestSelector::Cidr(net("198.51.100.2/32")),
            protocol: L4Proto::Tcp,
            original_port: 443,
            translate_to: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 0, 10)),
            translate_port: 8443,
            hairpin: Default::default(),
        });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "r1".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "wan".to_owned(),
            ingress_interface: None,
            egress_zone: "dmz".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Dnat,
            dnat_ref: Some("dnat-1".to_owned()),
            source: EndpointMatch::ObjectRef("url-1".to_owned()), // НАРУШЕНИЕ OSI URL в L3
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange::single(443)],
            syn_protection: SynProtectionConfig {
                mode: SynProtectionMode::Synproxy, // НАРУШЕНИЕ synproxy при DNAT!
                ..Default::default()
            },
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });

        let errs = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(_) => panic!("ожидались ошибки валидации"),
            Err(e) => e,
        };
        let codes: Vec<_> = errs.iter().map(|e| e.code).collect();
        assert!(codes.contains(&ValidationCode::ErrUntaggedTrunkHasL3OrZone));
        assert!(codes.contains(&ValidationCode::ErrObjectKindMismatch));
        assert!(codes.contains(&ValidationCode::ErrObjectOsiBoundary));
        assert!(codes.contains(&ValidationCode::ErrSynproxyForbidden));
    }

    #[test]
    fn validates_service_groups_ha_snat_sysctl_backup_ssh_and_object_digest_tracking() {
        let mut cfg = empty_test_config("fw-1", "cl-1");
        cfg.node_local.ha_enabled = true;
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "eth0".to_owned(),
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
                name: "eth1".to_owned(),
                kind: InterfaceKind::Physical,
                parent: None,
                vlan_id: None,
                vrf_table_id: None,
                zone: Some("lan".to_owned()),
                untagged_trunk: false,
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.10.0.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
                ..Default::default()
            },
        ];
        // SNAT на node_address в HA обязан отклоняться (ErrHaNodeAddressForbidden)
        cfg.cluster_shared.nat.snat.push(SnatRuleConfig {
            id: "snat-ha-bad".to_owned(),
            ingress_zones: vec!["lan".to_owned()],
            egress_zone: "wan".to_owned(),
            egress_interface: Some("eth0".to_owned()),
            family: AddressFamily::Ipv4,
            mode: firewall_config::SnatMode::StaticIp,
            static_source: Some(net("198.51.100.2/32")),
        });
        // Плохой sysctl, выключенный PQC backup и невалидный SSH ключ
        cfg.cluster_shared.sysctl_tuning.udp_timeout_sec = 5;
        cfg.cluster_shared.backup.pqc_recipients_only = false;
        cfg.cluster_shared
            .management_auth
            .users
            .push(firewall_config::AdminUserConfig {
                id: "op1".to_owned(),
                role: firewall_config::AdminRole::NetOps,
                enabled: true,
                allowed_channels: vec![firewall_config::AuthChannel::Ssh],
                allowed_source_cidrs: vec![],
                ssh_public_keys: vec!["command=\"/bin/sh\" ssh-ed25519 AAAA".to_owned()],
            });

        let errs = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(_) => panic!("ожидались ошибки HA SNAT / sysctl / backup / ssh"),
            Err(e) => e,
        };
        let codes: Vec<_> = errs.iter().map(|e| e.code).collect();
        assert!(codes.contains(&ValidationCode::ErrHaNodeAddressForbidden));
        assert!(codes.contains(&ValidationCode::ErrInvalidSysctlTuning));
        assert!(codes.contains(&ValidationCode::ErrInvalidBackupConfig));
        assert!(codes.contains(&ValidationCode::ErrInvalidSshKey));

        // Теперь чистый конфиг с Service group и AddressObject -> смена содержимого объекта меняет rule_gen!
        cfg.node_local.ha_enabled = false;
        cfg.cluster_shared.nat.snat.clear();
        cfg.cluster_shared.sysctl_tuning = SysctlClassCTuning::default();
        cfg.cluster_shared.backup.pqc_recipients_only = true;
        cfg.cluster_shared.management_auth.users.clear();

        cfg.cluster_shared
            .objects
            .addresses
            .push(AddressObjectConfig {
                id: "lan-hosts".to_owned(),
                cidrs: vec![net("10.10.0.10/32")],
                ranges: vec![],
                dynamic_empty_ok: false,
                tags: vec![],
            });
        cfg.cluster_shared
            .objects
            .services
            .push(firewall_config::ServiceObjectConfig {
                id: "svc-http".to_owned(),
                protocol: L4Proto::Tcp,
                dst_ports: vec![PortRange::single(80)],
                src_ports: vec![PortRange {
                    start: 1024,
                    end: 65535,
                }],
                icmp_types: vec![],
            });
        cfg.cluster_shared
            .objects
            .services
            .push(firewall_config::ServiceObjectConfig {
                id: "svc-https".to_owned(),
                protocol: L4Proto::Tcp,
                dst_ports: vec![PortRange::single(443)],
                src_ports: vec![PortRange {
                    start: 1024,
                    end: 65535,
                }],
                icmp_types: vec![],
            });
        cfg.cluster_shared.groups.push(ObjectGroupConfig {
            id: "grp-web".to_owned(),
            kind: ObjectKind::Service,
            members: vec!["svc-http".to_owned(), "svc-https".to_owned()],
            tag_selector: None,
            max_entries: 4096,
        });
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "allow-web".to_owned(),
            uid: None,
            chain: RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: NatMode::Routed,
            dnat_ref: None,
            source: EndpointMatch::ObjectRef("lan-hosts".to_owned()),
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: Some("grp-web".to_owned()),
            protocol: None,
            destination_ports: vec![],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });

        let ir1 = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась успешная компиляция: {e:?}"),
        };
        assert_eq!(ir1.rules[0].destination_ports.len(), 2);
        assert_eq!(ir1.rules[0].src_ports.len(), 1);
        assert_eq!(ir1.rules[0].ct_label.rule_gen, 1);

        // Сужаем AddressObject lan-hosts -> semantics_digest обязан измениться и rule_gen стать 2!
        cfg.cluster_shared.objects.addresses[0].cidrs = vec![net("10.10.0.11/32")];
        let mut ctx2 = CompileContext::default();
        ctx2.previous_rule_gens.insert(
            ir1.rules[0].id.clone(),
            (
                ir1.rules[0].semantics_digest.clone(),
                ir1.rules[0].ct_label.rule_gen,
            ),
        );
        let ir2 = match compile_policy(&cfg, &ctx2) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась успешная компиляция 2: {e:?}"),
        };
        assert_ne!(ir1.rules[0].semantics_digest, ir2.rules[0].semantics_digest);
        assert_eq!(ir2.rules[0].ct_label.rule_gen, 2);
        assert!(ir2.rules[0].semantics_digest.starts_with("sha256:"));

        // Смешение разных src_ports внутри одной сервисной группы должно отклоняться!
        let mut bad_svc_cfg = cfg.clone();
        bad_svc_cfg.cluster_shared.objects.services[1]
            .src_ports
            .clear();
        assert!(compile_policy(&bad_svc_cfg, &CompileContext::default()).is_err());

        // Изменение расписания (true -> false -> true) и правка Identity subjects обязаны увеличивать rule_gen!
        cfg.cluster_shared
            .objects
            .schedules
            .push(firewall_config::ScheduleObjectConfig {
                id: "sch-work".to_owned(),
                active: true,
                on_expire: RevokeMode::Immediate,
            });
        cfg.cluster_shared
            .objects
            .identities
            .push(firewall_config::IdentityObjectConfig {
                id: "id-ops".to_owned(),
                subjects: vec!["alice".to_owned()],
                spiffe_ids: vec![],
            });
        cfg.cluster_shared.rules[0].schedule_ref = Some("sch-work".to_owned());
        cfg.cluster_shared.rules[0].source = EndpointMatch::ObjectRef("id-ops".to_owned());

        let ir_t1 = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась компиляция t1: {e:?}"),
        };
        assert_eq!(ir_t1.rules[0].ct_label.rule_gen, 1);

        // Расписание выключилось: true -> false => gen 2
        cfg.cluster_shared.objects.schedules[0].active = false;
        let mut ctx_t2 = CompileContext::default();
        ctx_t2.previous_rule_gens.insert(
            ir_t1.rules[0].id.clone(),
            (
                ir_t1.rules[0].semantics_digest.clone(),
                ir_t1.rules[0].ct_label.rule_gen,
            ),
        );
        let ir_t2 = match compile_policy(&cfg, &ctx_t2) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась компиляция t2: {e:?}"),
        };
        assert_eq!(ir_t2.rules[0].ct_label.rule_gen, 2);

        // Расписание снова включилось: false -> true => gen 3 (а при отозванной метке 3 перескакивает на 4!)
        cfg.cluster_shared.objects.schedules[0].active = true;
        let mut ctx_t3 = CompileContext::default();
        ctx_t3.previous_rule_gens.insert(
            ir_t2.rules[0].id.clone(),
            (
                ir_t2.rules[0].semantics_digest.clone(),
                ir_t2.rules[0].ct_label.rule_gen,
            ),
        );
        ctx_t3
            .revoked_ct_labels
            .insert(CtRuleLabel::new(ir_t2.rules[0].ct_label.rule_uid, 3));
        let ir_t3 = match compile_policy(&cfg, &ctx_t3) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась компиляция t3: {e:?}"),
        };
        assert_eq!(ir_t3.rules[0].ct_label.rule_gen, 4);

        // Изменение списка субъектов Identity объекта обязано изменить digest и увеличить gen -> 5
        cfg.cluster_shared.objects.identities[0]
            .subjects
            .push("bob".to_owned());
        let mut ctx_t4 = CompileContext::default();
        ctx_t4.previous_rule_gens.insert(
            ir_t3.rules[0].id.clone(),
            (
                ir_t3.rules[0].semantics_digest.clone(),
                ir_t3.rules[0].ct_label.rule_gen,
            ),
        );
        let ir_t4 = match compile_policy(&cfg, &ctx_t4) {
            Ok(ir) => ir,
            Err(e) => panic!("ожидалась компиляция t4: {e:?}"),
        };
        assert_ne!(
            ir_t3.rules[0].semantics_digest,
            ir_t4.rules[0].semantics_digest
        );
        assert_eq!(ir_t4.rules[0].ct_label.rule_gen, 5);
    }

    #[test]
    fn validates_p1_qinq_bond_mirror_loop_multiwan_bird2_qos_and_ips_rules() {
        let mut cfg = empty_test_config("fw-p1", "cl-p1");
        cfg.node_local.ha_enabled = true;
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "wan-inet".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
            ZoneConfig {
                name: "wan-voice".to_owned(),
                role: ZoneRole::ExternalDedicated,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "eth0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()), // НАРУШЕНИЕ: slave bond имеет зону!
                mtu: 1500,
                ..Default::default()
            },
            InterfaceConfig {
                name: "bond0".to_owned(),
                kind: InterfaceKind::Bond,
                mtu: 1500,
                bond: Some(firewall_config::BondConfig {
                    slaves: vec!["eth0".to_owned()],
                    min_links: 1,
                    ..Default::default()
                }),
                ..Default::default()
            },
            InterfaceConfig {
                name: "bond0.500".to_owned(),
                kind: InterfaceKind::Vlan8021ad,
                parent: Some("bond0".to_owned()),
                vlan_id: Some(500),
                mtu: 1500, // НАРУШЕНИЕ для дочернего C-VLAN MTU 1500 (нужно 1504)!
                ..Default::default()
            },
            InterfaceConfig {
                name: "bond0.500.20".to_owned(),
                kind: InterfaceKind::Vlan8021q,
                parent: Some("bond0.500".to_owned()),
                vlan_id: Some(20),
                mtu: 1500,
                zone: Some("lan".to_owned()),
                ..Default::default()
            },
            InterfaceConfig {
                name: "vrf-telemetry".to_owned(),
                kind: InterfaceKind::VrfTelemetry,
                vrf_table_id: Some(250), // НАРУШЕНИЕ: для vrf-telemetry обязателен table 251!
                ..Default::default()
            },
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan-inet".to_owned()),
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "wan1".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan-voice".to_owned()),
                node_addresses: vec![net("100.64.10.2/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "wg-soc".to_owned(),
                kind: InterfaceKind::Wireguard,
                zone: Some("wan-inet".to_owned()),
                wireguard: Some(firewall_config::WireguardConfig {
                    listen_port: 51820,
                    external_snat_vip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        198, 51, 100, 2,
                    ))), // НАРУШЕНИЕ: node_address в HA!
                    egress_wan_interface: Some("wan0".to_owned()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        // Смешение external + external_dedicated в одной группе без allow_cross_zone_failover
        cfg.cluster_shared.routing.gateways = vec![
            firewall_config::WanGatewayConfig {
                id: "gw1".to_owned(),
                interface: "wan0".to_owned(),
                family: AddressFamily::Ipv4,
                nexthop: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198, 51, 100, 1,
                ))),
                table_id: 101,
                mark_id: 1,
                health_check: Default::default(),
            },
            firewall_config::WanGatewayConfig {
                id: "gw2".to_owned(),
                interface: "wan1".to_owned(),
                family: AddressFamily::Ipv4,
                nexthop: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    100, 64, 10, 1,
                ))),
                table_id: 102,
                mark_id: 2,
                health_check: Default::default(),
            },
        ];
        cfg.cluster_shared.routing.gateway_groups = vec![firewall_config::GatewayGroupConfig {
            id: "grp-mixed".to_owned(),
            mode: firewall_config::GatewayGroupMode::Failover,
            failback: Default::default(),
            sticky: Default::default(),
            members: vec![
                firewall_config::GatewayGroupMemberConfig {
                    gateway: "gw1".to_owned(),
                    tier: 1,
                    weight: 50,
                },
                firewall_config::GatewayGroupMemberConfig {
                    gateway: "gw2".to_owned(),
                    tier: 2,
                    weight: 50,
                },
            ],
            on_all_down: Default::default(),
            allow_cross_zone_failover: false,
        }];
        // Петля ERSPAN через underlay wg-soc (`wan0`)!
        cfg.cluster_shared.mirroring.destinations =
            vec![firewall_config::MirrorDestinationConfig {
                id: "dst-soc".to_owned(),
                kind: firewall_config::MirrorDestinationKind::Erspan,
                interface: None,
                parent: None,
                vlan_id: None,
                preserve_inner_vlan: false,
                erspan: Some(firewall_config::ErspanConfig {
                    version: 2,
                    remote_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 251, 0, 50)),
                    egress_interface: "wg-soc".to_owned(),
                    session_id: 42,
                }),
            }];
        cfg.cluster_shared.mirroring.sessions = vec![firewall_config::MirrorSessionConfig {
            id: "s1".to_owned(),
            sources: vec![firewall_config::MirrorSourceConfig {
                interface: "wan0".to_owned(),
                direction: firewall_config::MirrorDirection::Both,
            }],
            destination: "dst-soc".to_owned(),
            rate_limit_mbps: 100,
            sampling_ratio: 1,
            ttl_secs: None,
        }];
        // QoS sum(CIR) > egress_kbps
        cfg.cluster_shared.qos.interfaces = vec![firewall_config::QosInterfaceConfig {
            interface: "wan0".to_owned(),
            profile: firewall_config::QosProfileKind::SlaHierarchical,
            egress_kbps: 100_000,
            ingress_kbps: None,
            overhead_bytes: 0,
            vrf_ct_zone: 0,
            sla_classes: vec![
                firewall_config::QosSlaClassConfig {
                    class_id: 1,
                    name: "voice".to_owned(),
                    cir_kbps: 60_000,
                    pir_kbps: 100_000,
                },
                firewall_config::QosSlaClassConfig {
                    class_id: 2,
                    name: "corp".to_owned(),
                    cir_kbps: 50_000,
                    pir_kbps: 100_000,
                },
            ],
        }];
        // Suricata fileinfo_sha256 inline запрещён
        cfg.cluster_shared.ips.suricata_fileinfo_sha256_inline = true;

        let errs = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(_) => panic!("ожидались ошибки валидации P1"),
            Err(e) => e,
        };
        let codes: Vec<_> = errs.iter().map(|e| e.code).collect();
        assert!(codes.contains(&ValidationCode::ErrBondSlaveHasL3OrZone));
        assert!(codes.contains(&ValidationCode::ErrMtuCascadeViolation));
        assert!(codes.contains(&ValidationCode::ErrVrfTelemetryInvalid));
        assert!(codes.contains(&ValidationCode::ErrInvalidMultiWanSpec));
        assert!(codes.contains(&ValidationCode::ErrMirrorLoopOrForbidden));
        assert!(codes.contains(&ValidationCode::ErrQosBandwidthExceeded));
        assert!(codes.contains(&ValidationCode::ErrIpsConfigInvalid));
        assert!(codes.contains(&ValidationCode::ErrHaNodeAddressForbidden));
    }

    #[test]
    fn validates_p2_bridge_vrf_lite_inter_vrf_leaks_tag_selector_and_spiffe() {
        let mut cfg = empty_test_config("fw-p2-1", "cl-p2");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "tenant-a".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "tenant-b".to_owned(),
                role: ZoneRole::Dmz,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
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
                    port_isolation: true,
                    dai: true,
                    dhcp_snooping: true,
                    ra_guard: true,
                    ..Default::default()
                }],
                static_bindings: vec![firewall_config::StaticBridgeBindingConfig {
                    port: "eth1".to_owned(),
                    mac: "52:54:00:aa:bb:cc".to_owned(),
                    ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 10, 0, 50)),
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
        cfg.cluster_shared
            .objects
            .addresses
            .push(AddressObjectConfig {
                id: "web-prod".to_owned(),
                cidrs: vec![net("10.20.0.10/32")],
                ranges: vec![],
                dynamic_empty_ok: false,
                tags: vec!["env:prod".to_owned(), "role:web".to_owned()],
            });
        cfg.cluster_shared
            .objects
            .addresses
            .push(AddressObjectConfig {
                id: "web-dev".to_owned(),
                cidrs: vec![net("10.20.0.99/32")],
                ranges: vec![],
                dynamic_empty_ok: false,
                tags: vec![
                    "env:prod".to_owned(),
                    "role:web".to_owned(),
                    "tier:dev".to_owned(),
                ],
            });
        cfg.cluster_shared.groups.push(ObjectGroupConfig {
            id: "grp-prod-web".to_owned(),
            kind: ObjectKind::Address,
            members: vec![],
            tag_selector: Some("env:prod AND role:web AND NOT tier:dev".to_owned()),
            max_entries: 64,
        });
        cfg.cluster_shared
            .objects
            .identities
            .push(firewall_config::IdentityObjectConfig {
                id: "id-svc".to_owned(),
                subjects: vec![],
                spiffe_ids: vec!["spiffe://corp.internal/ns/prod/sa/api".to_owned()],
            });

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("валидная P2 конфигурация отклонена: {e:?}"),
        };
        assert_eq!(ir.vrf_iface_to_zone.get("vrf-a"), Some(&1));
        assert_eq!(ir.vrf_iface_to_zone.get("br0.100"), Some(&1));
        assert_eq!(ir.vrf_iface_to_zone.get("vrf-b"), Some(&2));
        assert_eq!(ir.vrf_iface_to_zone.get("eth2"), Some(&2));
        let grp = ir.objects.address_sets.get("grp-prod-web");
        assert_eq!(grp.map(|g| g.v4_cidrs.len()), Some(1));
        assert!(
            ir.objects
                .identity_sets
                .get("id-svc")
                .is_some_and(|s| s.contains("spiffe://corp.internal/ns/prod/sa/api"))
        );

        // Отрицательная проверка P2: запрещён drop_ipv6_fragments_in_bridge=false, L3 на slave моста,
        // невалидный SPIFFE ID и inter_vrf_leak без правила ACL!
        let mut bad = cfg.clone();
        bad.cluster_shared.bridge_profiles[0].drop_ipv6_fragments_in_bridge = false;
        bad.node_local.interfaces[1]
            .node_addresses
            .push(net("192.0.2.1/24"));
        bad.cluster_shared.objects.identities[0]
            .spiffe_ids
            .push("https://not-spiffe.example/bad".to_owned());
        bad.cluster_shared.inter_vrf_leaks[0].required_forward_rule_id = "missing-rule".to_owned();
        let errs = match compile_policy(&bad, &CompileContext::default()) {
            Ok(_) => panic!("ожидались ошибки валидации P2"),
            Err(e) => e,
        };
        let codes: Vec<_> = errs.iter().map(|e| e.code).collect();
        assert!(codes.contains(&ValidationCode::ErrBridgeConfigInvalid));
        assert!(codes.contains(&ValidationCode::ErrBridgeSlaveHasL3OrZone));
        assert!(codes.contains(&ValidationCode::ErrInvalidSpiffeId));
        assert!(codes.contains(&ValidationCode::ErrInterVrfLeakInvalid));
    }
}
