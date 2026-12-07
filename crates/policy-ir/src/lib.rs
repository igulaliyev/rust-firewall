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
    BridgeProfileConfig, DhcpRelayConfig, DhcpServerConfig, DnatRuleConfig, DynamicRoutingConfig,
    EbpfAccelerationConfig, FirewallConfig, FlowSpecRuleConfig, FlowtableConfig, HaClusterConfig,
    HardwareProfile, InterVrfLeakRouteConfig, IpsConfig, IpsecConfig, ManagementAuthConfig,
    MirroringConfig, MultiWanRoutingConfig, NtpConfig, QosConfig, SnatRuleConfig,
    StormControlConfig, SysctlClassCTuning, TelemetryAnalyticsConfig, TenantVrfConfig, TiDnsConfig,
    XdrPostureConfig, ZoneConfig,
};
use serde::{Deserialize, Serialize};

pub use ct_label::{
    CtRuleLabel, RevocationPlan, RuleGenSnapshot, compute_revocation_plan, deterministic_rule_uid,
};
pub use error::{ValidationCode, ValidationError};
pub use iface_dag::{
    CompiledInterface, CompiledNetwork, CompiledRoute, Ipv6AddrGenMode, compile_interface_dag,
    normalize_mac_match, normalize_pci_match, normalize_pci_or_mac_match,
};
pub use nat_and_rules::{CompileContext, CompiledRule, validate_and_compile_policy_rules};
pub use object_dag::{
    CompiledAddressSet, CompiledObjects, CompiledService, IpIntervalSet, MAX_OBJECT_GROUP_DEPTH,
    TagSelectorExpr, compile_object_dag, eval_tag_selector, parse_tag_selector, short_stable_id8,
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
    #[serde(default)]
    pub ipsec: IpsecConfig,
    #[serde(default)]
    pub ntp: NtpConfig,
    #[serde(default)]
    pub dhcp_relay: DhcpRelayConfig,
    #[serde(default)]
    pub dhcp_server: DhcpServerConfig,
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
    ips_ti_ha_validation::validate_p1_ips_ti_telemetry_and_ha(
        cfg,
        &network,
        &mut objects,
        &mut errors,
    );
    let p2_compiled =
        p2_validation::validate_p2_extensions(cfg, &network, &zones, &rules, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }

    network.routes.extend(p2_compiled.inter_vrf_routes);

    let shadowed_warnings = detect_shadowed_rules(&rules, &objects);

    let mut compiled_routing = cfg.cluster_shared.routing.clone();
    compiled_routing.pbr_rules.retain(|r| r.enabled);
    let mut compiled_dynamic_routing = cfg.cluster_shared.dynamic_routing.clone();
    if let Some(dr) = &mut compiled_dynamic_routing {
        dr.bgp.neighbors.retain(|n| n.enabled);
    }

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
        one_to_one_nat: cfg
            .cluster_shared
            .nat
            .one_to_one
            .iter()
            .filter(|b| b.enabled)
            .cloned()
            .collect(),
        snat_rules,
        rules,
        management_auth: cfg.cluster_shared.management_auth.clone(),
        sysctl_tuning: cfg.cluster_shared.sysctl_tuning.clone(),
        shadowed_warnings,
        routing: compiled_routing,
        dynamic_routing: compiled_dynamic_routing,
        qos: cfg.cluster_shared.qos.clone(),
        mirroring: cfg.cluster_shared.mirroring.clone(),
        l2_storm_control: cfg.cluster_shared.l2_storm_control.clone(),
        flowtable: cfg.cluster_shared.flowtable.clone(),
        ips: cfg.cluster_shared.ips.clone(),
        ti_and_dns: cfg.cluster_shared.ti_and_dns.clone(),
        telemetry: cfg.cluster_shared.telemetry.clone(),
        xdr_posture: cfg.cluster_shared.xdr_posture.clone(),
        ha: cfg.cluster_shared.ha.clone(),
        ipsec: cfg.cluster_shared.ipsec.clone(),
        ntp: cfg.cluster_shared.ntp.clone(),
        dhcp_relay: cfg.cluster_shared.dhcp_relay.clone(),
        dhcp_server: cfg.cluster_shared.dhcp_server.clone(),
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
            enabled: true,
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
            enabled: true,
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
            enabled: true,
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
                ..Default::default()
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

    #[test]
    fn p1_deny_above_allow_invalidates_ct_label_and_nested_group_keeps_tag_selector() {
        let mut cfg = empty_test_config("fw-p1", "cl-p1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "eth0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("10.10.0.1/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth1".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "allow-lan-to-wan".to_owned(),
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
            source: EndpointMatch::Cidr(net("10.10.0.0/24")),
            destination: EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(L4Proto::Tcp),
            destination_ports: vec![PortRange {
                start: 443,
                end: 443,
            }],
            syn_protection: SynProtectionConfig::default(),
            action: RuleAction::Allow,
            ips_profile: None,
            schedule_ref: None,
            revoke_mode: RevokeMode::Immediate,
            log_enabled: false,
        });
        // 1. Вложенная группа наследует `tag_selector` дочерней группы
        cfg.cluster_shared
            .objects
            .addresses
            .push(firewall_config::AddressObjectConfig {
                id: "addr-tagged-web".to_owned(),
                cidrs: vec![net("10.77.0.0/24")],
                ranges: vec![],
                dynamic_empty_ok: false,
                tags: vec!["env:prod".to_owned(), "role:web".to_owned()],
            });
        cfg.cluster_shared.groups.push(ObjectGroupConfig {
            id: "grp-child-tagged".to_owned(),
            kind: ObjectKind::Address,
            members: vec![],
            tag_selector: Some("env:prod AND role:web".to_owned()),
            max_entries: 64,
        });
        cfg.cluster_shared.groups.push(ObjectGroupConfig {
            id: "grp-parent-nested".to_owned(),
            kind: ObjectKind::Address,
            members: vec!["grp-child-tagged".to_owned()],
            tag_selector: None,
            max_entries: 64,
        });

        let ir1 = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("ir1 compile failed: {e:?}"));
        let parent_set = ir1
            .objects
            .address_sets
            .get("grp-parent-nested")
            .unwrap_or_else(|| panic!("missing grp-parent-nested"));
        assert!(
            parent_set
                .v4_cidrs
                .iter()
                .any(|c| c.to_string() == "10.77.0.0/24"),
            "вложенная группа потеряла tag_selector дочерней группы: {:?}",
            parent_set.v4_cidrs
        );

        let allow_before = ir1
            .rules
            .iter()
            .find(|r| r.id == "allow-lan-to-wan")
            .unwrap_or_else(|| panic!("missing allow-lan-to-wan"))
            .clone();

        // 2. Вставляем новое правило `Drop` ПОВЕРХ неизменившегося `allow-lan-to-wan`
        let mut cfg2 = cfg.clone();
        cfg2.cluster_shared.rules.insert(
            0,
            RuleConfig {
                id: "deny-bad-host".to_owned(),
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
                source: EndpointMatch::Cidr(net("10.10.0.99/32")),
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange {
                    start: 443,
                    end: 443,
                }],
                syn_protection: SynProtectionConfig::default(),
                action: RuleAction::Drop,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: true,
            },
        );
        let mut prev_gens = BTreeMap::new();
        for r in &ir1.rules {
            prev_gens.insert(
                r.id.clone(),
                (r.semantics_digest.clone(), r.ct_label.rule_gen),
            );
        }
        let ctx2 = CompileContext {
            previous_rule_gens: prev_gens,
            ..CompileContext::default()
        };
        let ir2 =
            compile_policy(&cfg2, &ctx2).unwrap_or_else(|e| panic!("ir2 compile failed: {e:?}"));
        let allow_after = ir2
            .rules
            .iter()
            .find(|r| r.id == "allow-lan-to-wan")
            .unwrap_or_else(|| panic!("missing allow-lan-to-wan in ir2"));
        assert_ne!(allow_before.semantics_digest, allow_after.semantics_digest);
        assert_eq!(
            allow_after.ct_label.rule_gen,
            allow_before.ct_label.rule_gen + 1
        );

        let prev_snaps: Vec<_> = ir1
            .rules
            .iter()
            .map(CompiledRule::to_gen_snapshot)
            .collect();
        let curr_snaps: Vec<_> = ir2
            .rules
            .iter()
            .map(CompiledRule::to_gen_snapshot)
            .collect();
        let plan = compute_revocation_plan(&prev_snaps, &curr_snaps);
        assert!(
            plan.revoked_labels.contains(&allow_before.ct_label),
            "старая метка Allow должна быть отозвана при вставке Deny выше: {:?}",
            plan.revoked_labels
        );
    }

    #[test]
    fn p1_audit_graceful_allow_immediate_deny_group_cap_and_bgp_prefix_validation() {
        // 1. Вставка `Drop (Immediate)` поверх `Allow (Graceful)` ОБЯЗАНА отозвать старую метку Allow!
        let mut cfg = empty_test_config("fw-p1-ir", "cl-p1");
        cfg.cluster_shared.zones = vec![
            ZoneConfig {
                name: "lan".to_owned(),
                role: ZoneRole::Internal,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::None,
            },
            ZoneConfig {
                name: "wan".to_owned(),
                role: ZoneRole::External,
                default_intra_zone_deny: true,
                bogons_filter: firewall_config::BogonsFilterMode::Strict,
            },
        ];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "eth0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("10.10.0.1/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth1".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                mtu: 1500,
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "allow-graceful".to_owned(),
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
            source: EndpointMatch::Cidr(net("10.10.0.0/24")),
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
            revoke_mode: RevokeMode::Graceful,
            log_enabled: false,
        });
        let ir1 = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("ir1 failed: {e:?}"));
        let allow_before = ir1
            .rules
            .iter()
            .find(|r| r.id == "allow-graceful")
            .unwrap_or_else(|| panic!("missing allow-graceful"))
            .clone();

        let mut cfg2 = cfg.clone();
        cfg2.cluster_shared.rules.insert(
            0,
            RuleConfig {
                id: "deny-immediate".to_owned(),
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
                source: EndpointMatch::Cidr(net("10.10.0.42/32")),
                destination: EndpointMatch::Any,
                destination_ipv6_suffix: None,
                prefix_from_interface: None,
                service_ref: None,
                protocol: Some(L4Proto::Tcp),
                destination_ports: vec![PortRange::single(443)],
                syn_protection: SynProtectionConfig::default(),
                action: RuleAction::Drop,
                ips_profile: None,
                schedule_ref: None,
                revoke_mode: RevokeMode::Immediate,
                log_enabled: true,
            },
        );
        let mut prev_gens = BTreeMap::new();
        for r in &ir1.rules {
            prev_gens.insert(
                r.id.clone(),
                (r.semantics_digest.clone(), r.ct_label.rule_gen),
            );
        }
        let ir2 = compile_policy(
            &cfg2,
            &CompileContext {
                previous_rule_gens: prev_gens,
                ..CompileContext::default()
            },
        )
        .unwrap_or_else(|e| panic!("ir2 failed: {e:?}"));
        let prev_snaps: Vec<_> = ir1
            .rules
            .iter()
            .map(CompiledRule::to_gen_snapshot)
            .collect();
        let curr_snaps: Vec<_> = ir2
            .rules
            .iter()
            .map(CompiledRule::to_gen_snapshot)
            .collect();
        let rev = compute_revocation_plan(&prev_snaps, &curr_snaps);
        assert!(
            rev.revoked_labels.contains(&allow_before.ct_label),
            "Immediate Drop поверх Graceful Allow обязан отзывать старую метку Allow: {:?}",
            rev.revoked_labels
        );

        // 2. Родительская группа (tag_selector: None, max_entries: 4) не может обойти лимит через дочернюю tag_selector группу
        let mut cfg_cap = cfg.clone();
        for i in 1u8..=5 {
            cfg_cap
                .cluster_shared
                .objects
                .addresses
                .push(AddressObjectConfig {
                    id: format!("srv-{i}"),
                    cidrs: vec![net(&format!("10.88.0.{i}/32"))],
                    ranges: vec![],
                    dynamic_empty_ok: false,
                    tags: vec!["tier:edge".to_owned()],
                });
        }
        cfg_cap.cluster_shared.groups.push(ObjectGroupConfig {
            id: "child-edge".to_owned(),
            kind: ObjectKind::Address,
            members: vec![],
            tag_selector: Some("tier:edge".to_owned()),
            max_entries: 16,
        });
        cfg_cap.cluster_shared.groups.push(ObjectGroupConfig {
            id: "parent-capped".to_owned(),
            kind: ObjectKind::Address,
            members: vec!["child-edge".to_owned()],
            tag_selector: None,
            max_entries: 4,
        });
        let cap_errs = match compile_policy(&cfg_cap, &CompileContext::default()) {
            Ok(_) => panic!("ожидалась ошибка превышения max_entries в родительской группе"),
            Err(e) => e,
        };
        assert!(
            cap_errs
                .iter()
                .any(|e| e.code == ValidationCode::ErrInvalidTagSelector
                    && e.path == "groups.parent-capped.max_entries"),
            "unexpected cap errors: {cap_errs:?}"
        );

        // 3. validate_dynamic_routing_bird2 отклоняет ge > le, несовпадение семейства и неканонические host bits
        let mut cfg_bgp = cfg;
        cfg_bgp.cluster_shared.dynamic_routing = Some(firewall_config::DynamicRoutingConfig {
            router_id: "198.51.100.2".to_owned(),
            prefix_lists: vec![firewall_config::PrefixListConfig {
                name: "pl-bad".to_owned(),
                family: AddressFamily::Ipv4,
                entries: vec![
                    firewall_config::PrefixListEntryConfig {
                        seq: 10,
                        permit: true,
                        cidr: net("203.0.113.0/24"),
                        ge: Some(28),
                        le: Some(25), // ge > le
                    },
                    firewall_config::PrefixListEntryConfig {
                        seq: 20,
                        permit: true,
                        cidr: net("2001:db8::/32"), // family mismatch (IPv6 в IPv4 prefix_list)
                        ge: None,
                        le: None,
                    },
                    firewall_config::PrefixListEntryConfig {
                        seq: 30,
                        permit: true,
                        cidr: net("203.0.113.5/24"), // non-canonical host bits
                        ge: None,
                        le: None,
                    },
                ],
            }],
            bgp: firewall_config::BgpConfig {
                enabled: true,
                local_as: 65001,
                rtbh_prefixes: vec![net("192.0.2.9/24")],
                ..Default::default()
            },
            ..Default::default()
        });
        let bgp_errs = match compile_policy(&cfg_bgp, &CompileContext::default()) {
            Ok(_) => panic!("ожидались ошибки валидации prefix_lists и rtbh_prefixes"),
            Err(e) => e,
        };
        assert!(
            bgp_errs
                .iter()
                .any(|e| e.path == "dynamic_routing.prefix_lists.pl-bad.seq_10")
        );
        assert!(
            bgp_errs
                .iter()
                .any(|e| e.path == "dynamic_routing.prefix_lists.pl-bad.seq_20")
        );
        assert!(
            bgp_errs
                .iter()
                .any(|e| e.path == "dynamic_routing.prefix_lists.pl-bad.seq_30")
        );
        assert!(
            bgp_errs
                .iter()
                .any(|e| e.path == "dynamic_routing.bgp.rtbh_prefixes")
        );
    }

    #[test]
    fn validates_and_normalizes_pci_or_mac_match_bindings() {
        assert_eq!(
            normalize_mac_match(" 00-15-5D-01-46-08 "),
            Some("00:15:5d:01:46:08".to_owned())
        );
        assert_eq!(normalize_mac_match("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac_match("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalize_mac_match("01:00:5e:00:00:01"), None);
        assert_eq!(
            normalize_pci_match("01:00.0"),
            Some("0000:01:00.0".to_owned())
        );
        assert_eq!(
            normalize_pci_match("0000:0A:1F.7"),
            Some("0000:0a:1f.7".to_owned())
        );
        assert_eq!(normalize_pci_match("0000:0a:20.0"), None);
        assert_eq!(normalize_pci_match("0000:0a:00.8"), None);

        let mut cfg = empty_test_config("fw-hw", "cl-hw");
        cfg.cluster_shared.zones = vec![ZoneConfig {
            name: "wan".to_owned(),
            role: ZoneRole::External,
            default_intra_zone_deny: true,
            bogons_filter: firewall_config::BogonsFilterMode::Strict,
        }];
        cfg.node_local.interfaces = vec![
            InterfaceConfig {
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                pci_or_mac_match: Some("00-15-5D-01-46-08".to_owned()),
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "lan0".to_owned(),
                kind: InterfaceKind::Physical,
                pci_or_mac_match: Some("01:00.0".to_owned()),
                ..Default::default()
            },
        ];
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("expected valid hardware bindings, got {e:?}"),
        };
        assert_eq!(
            ir.network.by_name["wan0"].pci_or_mac_match.as_deref(),
            Some("00:15:5d:01:46:08")
        );
        assert_eq!(
            ir.network.by_name["lan0"].pci_or_mac_match.as_deref(),
            Some("0000:01:00.0")
        );

        // Duplicate MAC + non-physical pci_or_mac_match + invalid format must fail
        cfg.node_local.interfaces[1].pci_or_mac_match = Some("00:15:5d:01:46:08".to_owned());
        cfg.node_local.interfaces.push(InterfaceConfig {
            name: "br0".to_owned(),
            kind: InterfaceKind::Bridge,
            pci_or_mac_match: Some("00:15:5d:01:46:09".to_owned()),
            ..Default::default()
        });
        cfg.node_local.interfaces.push(InterfaceConfig {
            name: "bad0".to_owned(),
            kind: InterfaceKind::Physical,
            pci_or_mac_match: Some("ff:ff:ff:ff:ff:ff".to_owned()),
            ..Default::default()
        });
        let errs = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(_) => panic!("expected pci_or_mac_match validation failures"),
            Err(e) => e,
        };
        assert!(
            errs.iter()
                .any(|e| e.code == ValidationCode::ErrDuplicateObjectId
                    && e.path == "interfaces.lan0")
        );
        assert!(
            errs.iter()
                .any(|e| e.code == ValidationCode::ErrInvalidRuleSpec && e.path == "interfaces.br0")
        );
        assert!(
            errs.iter().any(
                |e| e.code == ValidationCode::ErrInvalidRuleSpec && e.path == "interfaces.bad0"
            )
        );
    }

    #[test]
    fn stage4_disabled_rules_nat_pbr_and_bgp_excluded_from_ir_but_checked_for_duplicates() {
        let mut cfg = empty_test_config("fw-s4", "cl-s4");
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
                node_addresses: vec![net("10.0.10.1/24")],
                ..Default::default()
            },
        ];
        // Disabled DNAT + disabled paired ACL rule + disabled 1:1 NAT + disabled SNAT
        cfg.cluster_shared.nat.dnat.push(DnatRuleConfig {
            id: "dnat-off".to_owned(),
            enabled: false,
            ingress_zone: "wan".to_owned(),
            ingress_interface: Some("wan0".to_owned()),
            family: AddressFamily::Ipv4,
            original_destination: ExternalDestSelector::InterfaceIp("wan0".to_owned()),
            protocol: L4Proto::Tcp,
            original_port: 443,
            translate_to: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 10, 50)),
            translate_port: 443,
            hairpin: Default::default(),
        });
        cfg.cluster_shared
            .nat
            .one_to_one
            .push(firewall_config::OneToOneNatConfig {
                id: "nat11-off".to_owned(),
                enabled: false,
                external_interface: "wan0".to_owned(),
                external_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 99)),
                internal_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 10, 99)),
                hairpin: Default::default(),
            });
        cfg.cluster_shared.nat.snat.push(SnatRuleConfig {
            id: "snat-off".to_owned(),
            enabled: false,
            ingress_zones: vec!["lan".to_owned()],
            egress_zone: "wan".to_owned(),
            egress_interface: Some("wan0".to_owned()),
            family: AddressFamily::Ipv4,
            mode: firewall_config::SnatMode::InterfaceIp,
            static_source: None,
        });
        cfg.cluster_shared.rules = vec![
            RuleConfig {
                id: "allow-dnat-off".to_owned(),
                enabled: false,
                uid: None,
                chain: RuleChain::Forward,
                family: AddressFamily::Ipv4,
                ingress_zone: "wan".to_owned(),
                ingress_interface: None,
                egress_zone: "lan".to_owned(),
                egress_interface: None,
                nat_mode: NatMode::Dnat,
                dnat_ref: Some("dnat-off".to_owned()),
                source: EndpointMatch::Any,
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
            },
            RuleConfig {
                id: "allow-lan-on".to_owned(),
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
                source: EndpointMatch::Cidr(net("10.0.10.0/24")),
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
            },
        ];
        // Disabled catch-all PBR rule above a narrower active PBR rule must NOT shadow it!
        cfg.cluster_shared
            .routing
            .gateways
            .push(firewall_config::WanGatewayConfig {
                id: "gw1".to_owned(),
                interface: "wan0".to_owned(),
                family: AddressFamily::Ipv4,
                nexthop: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198, 51, 100, 1,
                ))),
                table_id: 100,
                mark_id: 1,
                health_check: Default::default(),
            });
        cfg.cluster_shared
            .routing
            .gateway_groups
            .push(firewall_config::GatewayGroupConfig {
                id: "grp1".to_owned(),
                mode: firewall_config::GatewayGroupMode::Failover,
                failback: Default::default(),
                sticky: Default::default(),
                members: vec![firewall_config::GatewayGroupMemberConfig {
                    gateway: "gw1".to_owned(),
                    tier: 1,
                    weight: 100,
                }],
                on_all_down: Default::default(),
                allow_cross_zone_failover: false,
            });
        cfg.cluster_shared.routing.pbr_rules = vec![
            firewall_config::PbrRuleConfig {
                id: "pbr-broad-off".to_owned(),
                enabled: false,
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                source_cidr: None,
                destination_cidr: None,
                protocol: None,
                destination_ports: vec![],
                bypass_local_routes: true,
                target_group: "grp1".to_owned(),
                qos_class_id: None,
            },
            firewall_config::PbrRuleConfig {
                id: "pbr-narrow-on".to_owned(),
                enabled: true,
                family: AddressFamily::Ipv4,
                ingress_zone: "lan".to_owned(),
                source_cidr: Some(net("10.0.10.0/24")),
                destination_cidr: None,
                protocol: None,
                destination_ports: vec![],
                bypass_local_routes: true,
                target_group: "grp1".to_owned(),
                qos_class_id: None,
            },
        ];
        // Disabled BGP neighbor without RFC 8212 policies must be excluded cleanly
        cfg.cluster_shared.dynamic_routing = Some(firewall_config::DynamicRoutingConfig {
            router_id: "10.0.10.1".to_owned(),
            ecmp_l4_hash: true,
            bfd_profiles: vec![],
            rpki: Default::default(),
            prefix_lists: vec![],
            bgp: firewall_config::BgpConfig {
                enabled: true,
                local_as: 65000,
                ebgp_requires_policy: true,
                graceful_restart: true,
                graceful_shutdown_drain_sec: 15,
                ha_standby_mode: Default::default(),
                neighbors: vec![firewall_config::BgpNeighborConfig {
                    id: "bgp-off".to_owned(),
                    enabled: false,
                    peer_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)),
                    remote_as: 65001,
                    interface: "wan0".to_owned(),
                    bgp_role: None,
                    gtsm_hops: 1,
                    auth: None,
                    bfd_profile: None,
                    max_prefix: None,
                    import_policy: None,
                    export_policy: None,
                    rtbh_community: None,
                    flowspec_tx: false,
                    flowspec_rx: false,
                    description: None,
                }],
                rtbh_prefixes: vec![],
            },
            ospf: Default::default(),
            allowed_tenant_vrfs: vec![],
        });

        let ir = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("expected disabled entries to compile cleanly: {e:?}"));
        assert!(ir.dnat_rules.is_empty());
        assert!(ir.one_to_one_nat.is_empty());
        assert!(ir.snat_rules.is_empty());
        assert_eq!(ir.rules.len(), 1);
        assert_eq!(ir.rules[0].id, "allow-lan-on");
        assert_eq!(ir.routing.pbr_rules.len(), 1);
        assert_eq!(ir.routing.pbr_rules[0].id, "pbr-narrow-on");
        assert!(
            ir.dynamic_routing
                .as_ref()
                .is_some_and(|dr| dr.bgp.neighbors.is_empty())
        );

        // Duplicate rule ID must still be rejected even when one copy is disabled
        let mut dup_cfg = cfg.clone();
        let mut dup_rule = dup_cfg.cluster_shared.rules[0].clone();
        dup_rule.id = "allow-lan-on".to_owned();
        dup_cfg.cluster_shared.rules.push(dup_rule);
        let errs = match compile_policy(&dup_cfg, &CompileContext::default()) {
            Ok(_) => panic!("expected duplicate rule ID error"),
            Err(e) => e,
        };
        assert!(
            errs.iter()
                .any(|e| e.code == ValidationCode::ErrDuplicateRuleId)
        );
    }

    #[test]
    fn stage7_ips_dns_object_refs_dhcp_server_validation_and_schedule_eval() {
        let mut cfg = empty_test_config("fw-s7", "cl-s7");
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
                name: "wan0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("wan".to_owned()),
                node_addresses: vec![net("198.51.100.2/24")],
                ..Default::default()
            },
            InterfaceConfig {
                name: "eth0".to_owned(),
                kind: InterfaceKind::Physical,
                zone: Some("lan".to_owned()),
                node_addresses: vec![net("10.0.10.1/24")],
                ..Default::default()
            },
        ];
        cfg.cluster_shared.rules.push(RuleConfig {
            id: "allow-lan-https".to_owned(),
            enabled: true,
            uid: None,
            chain: firewall_config::RuleChain::Forward,
            family: AddressFamily::Ipv4,
            ingress_zone: "lan".to_owned(),
            ingress_interface: None,
            egress_zone: "wan".to_owned(),
            egress_interface: None,
            nat_mode: firewall_config::NatMode::Routed,
            dnat_ref: None,
            source: firewall_config::EndpointMatch::Any,
            destination: firewall_config::EndpointMatch::Any,
            destination_ipv6_suffix: None,
            prefix_from_interface: None,
            service_ref: None,
            protocol: Some(firewall_config::L4Proto::Tcp),
            destination_ports: vec![firewall_config::PortRange {
                start: 443,
                end: 443,
            }],
            syn_protection: Default::default(),
            action: firewall_config::RuleAction::Allow,
            ips_profile: None,
            schedule_ref: Some("work-hours".to_owned()),
            revoke_mode: firewall_config::RevokeMode::Immediate,
            log_enabled: false,
        });
        cfg.cluster_shared
            .objects
            .domains
            .push(firewall_config::DomainObjectConfig {
                id: "blocked-social".to_owned(),
                domains: vec!["*.social.example".to_owned()],
            });
        cfg.cluster_shared
            .objects
            .urls
            .push(firewall_config::UrlObjectConfig {
                id: "blocked-dl".to_owned(),
                patterns: vec!["https://dl.bad.example/bin".to_owned()],
            });
        cfg.cluster_shared
            .objects
            .schedules
            .push(firewall_config::ScheduleObjectConfig {
                id: "work-hours".to_owned(),
                active: true,
                days_of_week: vec![firewall_config::Weekday::Mon],
                start_time: Some("09:00".to_owned()),
                end_time: Some("17:00".to_owned()),
                utc_offset_minutes: 0,
                timezone_label: Some("UTC".to_owned()),
                ..Default::default()
            });
        cfg.cluster_shared
            .ips
            .profiles
            .push(firewall_config::IpsProfileConfig {
                id: "ips-edge".to_owned(),
                blocked_domain_objects: vec!["blocked-social".to_owned()],
                blocked_url_objects: vec!["blocked-dl".to_owned()],
                ..Default::default()
            });
        cfg.cluster_shared
            .ti_and_dns
            .dns_proxy
            .profiles
            .push(firewall_config::DnsProfileConfig {
                id: "dns-lan".to_owned(),
                blocked_domain_objects: vec!["blocked-social".to_owned()],
                ..Default::default()
            });
        cfg.cluster_shared.dhcp_server = firewall_config::DhcpServerConfig {
            enabled: true,
            subnets4: vec![firewall_config::Dhcpv4SubnetConfig {
                id: 1,
                interface: "eth0".to_owned(),
                subnet: "10.0.10.0/24".parse().unwrap_or_else(|e| panic!("{e}")),
                pool_start: std::net::Ipv4Addr::new(10, 0, 10, 100),
                pool_end: std::net::Ipv4Addr::new(10, 0, 10, 200),
                gateway: Some(std::net::Ipv4Addr::new(10, 0, 10, 1)),
                dns_servers: vec![std::net::Ipv4Addr::new(10, 0, 10, 1)],
                domain_name: None,
                valid_lifetime_sec: 3600,
                reservations: vec![],
            }],
            subnets6: vec![],
            ..Default::default()
        };

        // Monday 2026-01-05 10:00:00 UTC => unix 1767607200 (inside window)
        let ir_in = compile_policy(
            &cfg,
            &CompileContext {
                eval_unix_sec: Some(1_767_607_200),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("stage7 compile failed: {e:?}"));
        assert!(ir_in.objects.in_use_refs.contains_key("blocked-social"));
        assert!(ir_in.objects.in_use_refs.contains_key("blocked-dl"));
        assert!(ir_in.rules[0].schedule_active);

        // Monday 2026-01-05 19:00:00 UTC => unix 1767639600 (outside window)
        let ir_out = compile_policy(
            &cfg,
            &CompileContext {
                eval_unix_sec: Some(1_767_639_600),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("stage7 compile outside window failed: {e:?}"));
        assert!(!ir_out.rules[0].schedule_active);

        // Conflict with dhcp_relay on the same interface must be rejected
        let mut conflict_cfg = cfg.clone();
        conflict_cfg.cluster_shared.dhcp_relay.enabled = true;
        conflict_cfg.cluster_shared.dhcp_relay.downstream_interfaces = vec!["eth0".to_owned()];
        conflict_cfg.cluster_shared.dhcp_relay.upstream_servers =
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 20, 5))];
        assert!(compile_policy(&conflict_cfg, &CompileContext::default()).is_err());
    }
}
