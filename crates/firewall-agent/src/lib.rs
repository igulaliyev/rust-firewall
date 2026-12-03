//! Оркестратор политики и конфигурации `firewall-agent`.

pub mod error;
pub mod saga;
pub mod sshd_gen;
pub mod time_floor;

pub use error::AgentError;
pub use saga::{
    CommitOutcome, DataplaneExecutor, DirectNetlinkExecutor, PendingCommitState,
    PolicyOrchestrator, send_broker_rpc,
};
pub use sshd_gen::render_hardened_sshd_config;
pub use time_floor::{
    BUILD_EPOCH_UNIX, TimeFloorEvaluation, TimeSyncState, current_unix_sec, evaluate_time_floor,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firewall_config::{
        AddressFamily, BogonsFilterMode, EndpointMatch, InterfaceConfig, InterfaceKind, L4Proto,
        NatMode, PortRange, RevocationOverlayV1, RevokeMode, RevokedCidrEntry, RuleAction,
        RuleChain, RuleConfig, SshMode, SynProtectionConfig, SystemSlot, ZoneConfig, ZoneRole,
        empty_test_config, save_overlay_atomic,
    };
    use firewall_crypto::{HybridKeyPair, InMemoryHsm};
    use firewall_netlink::NftCompileEnv;
    use ipnet::IpNet;
    use policy_ir::{CtRuleLabel, PolicyIr};

    use super::*;

    struct MockExecutor {
        applied_count: usize,
        last_env: Option<NftCompileEnv>,
        revoked: Vec<CtRuleLabel>,
    }

    impl MockExecutor {
        fn new() -> Self {
            Self {
                applied_count: 0,
                last_env: None,
                revoked: Vec::new(),
            }
        }
    }

    impl DataplaneExecutor for MockExecutor {
        fn apply_policy(&mut self, _ir: &PolicyIr, env: &NftCompileEnv) -> Result<(), AgentError> {
            self.applied_count += 1;
            self.last_env = Some(env.clone());
            Ok(())
        }

        fn revoke_immediate(&mut self, labels: &[CtRuleLabel]) -> Result<usize, AgentError> {
            self.revoked.extend_from_slice(labels);
            Ok(labels.len())
        }
    }

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    fn base_cfg(web_port: u16, allow_lan: bool) -> firewall_config::FirewallConfig {
        let mut cfg = empty_test_config("fw-1", "cl-1");
        cfg.cluster_shared.management_auth.web_portal.port = web_port;
        cfg.cluster_shared.management_auth.web_portal.allowed_cidrs = vec![net("10.99.0.0/24")];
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
                mtu: 1500,
                pci_or_mac_match: None,
                node_addresses: vec![net("10.0.0.1/24")],
                floating_vips: vec![],
                dhcp4_client: false,
                wan_slaac: false,
                ipv6_ra_server: false,
                master_vrf: None,
            },
        ];
        if allow_lan {
            cfg.cluster_shared.rules.push(RuleConfig {
                id: "lan-web".to_owned(),
                uid: Some(10),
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
        }
        cfg
    }

    #[test]
    fn commit_confirm_dual_bind_and_rollback_preserves_revocation_overlay() -> Result<(), AgentError>
    {
        let dir = tempfile::tempdir()?;
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut exec = MockExecutor::new();
        let mut orch = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);

        let cfg1 = base_cfg(8443, true);
        orch.stage_commit_confirm(&cfg1, None, 120, &[], &signer, &mut exec)?;
        let rev1 = orch.confirm_pending(&signer, &mut hsm, 0x0180_0001, &mut exec, true)?;
        assert_eq!(rev1, 1);

        // Экстренная блокировка в RevocationOverlayV1
        let blocked_cidr: IpNet = net("203.0.113.55/32");
        orch.emergency_revoke_cidr_and_label(
            Some(RevokedCidrEntry {
                cidr: blocked_cidr,
                reason: "c2".to_owned(),
                expires_at_unix: None,
            }),
            Some(CtRuleLabel::new(10, 1)),
            &signer,
            &mut exec,
        )?;

        // Попытка сменить порт и отключить правило (pending) -> затем откат
        let cfg2 = base_cfg(9443, false);
        let outcome = orch.stage_commit_confirm(&cfg2, None, 120, &[], &signer, &mut exec)?;
        assert_eq!(outcome.dual_bind_web_ports, vec![8443]);

        orch.rollback_pending(&mut exec)?;
        // Проверяем, что RevocationOverlayV1 пережил rollback!
        assert_eq!(orch.revocation_overlay.revoked_cidrs.len(), 1);
        assert_eq!(orch.revocation_overlay.revoked_cidrs[0].cidr, blocked_cidr);
        assert!(
            exec.last_env
                .as_ref()
                .is_some_and(|e| e.revocation_overlay.revoked_cidrs.len() == 1)
        );

        // Холодный старт из диска также сохраняет RevocationOverlayV1
        let _ = save_overlay_atomic(
            &orch.store.revocations_dir(),
            &signer,
            &orch.revocation_overlay,
            "unix:1800000000",
        )?;
        let mut orch2 = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        orch2.bootstrap_from_disk(&signer.public_key(), 0, &mut exec)?;
        assert_eq!(orch2.revocation_overlay.revoked_cidrs.len(), 1);
        assert_eq!(
            orch2
                .active_config
                .as_ref()
                .map(|c| c.cluster_shared.management_auth.web_portal.port),
            Some(8443)
        );
        Ok(())
    }

    #[test]
    fn secure_time_floor_and_sshd_config_enforced() {
        let bad = evaluate_time_floor(BUILD_EPOCH_UNIX - 10, 0);
        assert_eq!(bad.state, TimeSyncState::UnsyncedFloorViolation);
        assert!(!bad.allow_scheduled_windows);

        let good = evaluate_time_floor(BUILD_EPOCH_UNIX + 1000, BUILD_EPOCH_UNIX);
        assert_eq!(good.state, TimeSyncState::Trusted);
        assert!(good.allow_scheduled_windows);

        let mut cfg = empty_test_config("fw-1", "cl-1");
        cfg.cluster_shared.management_auth.ssh.mode = SshMode::CliEnabled;
        let rendered = render_hardened_sshd_config(&cfg.cluster_shared.management_auth, Some(2222));
        assert!(rendered.contains("KexAlgorithms mlkem768x25519-sha256"));
        assert!(rendered.contains("ForceCommand /usr/bin/firewall-cli --ssh-dispatch"));
        assert!(rendered.contains("PasswordAuthentication no"));
        assert!(rendered.contains("Port 2222"));

        let _unused = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            RevocationOverlayV1::default(),
        );
    }
}
