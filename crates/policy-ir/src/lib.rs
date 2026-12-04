//! Крейт `policy-ir`: нормализация, кросс-валидация и анализ политики межсетевого экрана.

pub mod ct_label;
pub mod error;
pub mod iface_dag;
pub mod nat_and_rules;
pub mod object_dag;
pub mod shadowing_diff;

use std::collections::BTreeMap;

use firewall_config::{
    DnatRuleConfig, FirewallConfig, HardwareProfile, ManagementAuthConfig, SnatRuleConfig,
    SysctlClassCTuning, ZoneConfig,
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
    CompiledAddressSet, CompiledObjects, CompiledService, MAX_OBJECT_GROUP_DEPTH,
    compile_object_dag, short_stable_id8,
};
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
}

/// Валидирует и компилирует декларативную конфигурацию в согласованный `PolicyIr`.
pub fn compile_policy(
    cfg: &FirewallConfig,
    ctx: &CompileContext,
) -> Result<PolicyIr, Vec<ValidationError>> {
    let mut errors = Vec::new();
    let network = compile_interface_dag(cfg, &mut errors);
    let mut objects = compile_object_dag(&cfg.cluster_shared, &mut errors);
    let (zones, dnat_rules, snat_rules, rules) =
        validate_and_compile_policy_rules(cfg, &network, &mut objects, ctx, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }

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
}
