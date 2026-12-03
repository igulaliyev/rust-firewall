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
}
