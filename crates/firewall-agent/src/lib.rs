//! Оркестратор политики и конфигурации `firewall-agent`.

pub mod error;
pub mod ipc_server;
pub mod saga;
pub mod sshd_gen;
pub mod time_floor;

pub use error::AgentError;
pub use ipc_server::{
    AgentDaemonState, AgentRequest, AgentResponse, AgentServerConfig, AgentSnapshot,
    BootAuditKeyDto, SimPacketSpec, VerifiedClientCertDto, run_agent_server, send_agent_rpc_async,
    send_agent_rpc_blocking,
};
pub use saga::{
    CommitOutcome, DataplaneExecutor, DirectNetlinkExecutor, PendingCommitState,
    PolicyOrchestrator, UdsBrokerExecutor, send_broker_rpc, send_broker_rpc_blocking,
};
pub use sshd_gen::{render_authorized_keys, render_hardened_sshd_config, sync_sshd_runtime_files};
pub use time_floor::{
    BUILD_EPOCH_UNIX, TIME_FLOOR_FILENAME, TimeFloorEvaluation, TimeSyncState, current_unix_sec,
    evaluate_time_floor, load_persisted_time_floor, save_persisted_time_floor,
};

#[cfg(test)]
mod tests {
    use firewall_config::{
        AddressFamily, AdminRole, AdminUserConfig, AuthChannel, BogonsFilterMode, EndpointMatch,
        InterfaceConfig, InterfaceKind, L4Proto, NatMode, PortRange, RevocationOverlayV1,
        RevokeMode, RevokedCidrEntry, RuleAction, RuleChain, RuleConfig, SshMode,
        SynProtectionConfig, SystemSlot, ZoneConfig, ZoneRole, empty_test_config,
    };
    use firewall_crypto::{
        HardwareSecurityModule as _, HybridKeyPair, InMemoryHsm, NV_INDEX_REVISION_EPOCH,
        NV_INDEX_REVOCATION_EPOCH,
    };
    use firewall_netlink::NftCompileEnv;
    use ipnet::IpNet;
    use policy_ir::{CtRuleLabel, PolicyIr};

    use super::*;

    struct MockExecutor {
        applied_count: usize,
        lockdown_count: usize,
        last_env: Option<NftCompileEnv>,
        revoked: Vec<CtRuleLabel>,
    }

    impl MockExecutor {
        fn new() -> Self {
            Self {
                applied_count: 0,
                lockdown_count: 0,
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

        fn enforce_boot_lockdown(&mut self) -> Result<(), AgentError> {
            self.lockdown_count += 1;
            Ok(())
        }
    }

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    fn base_cfg(
        web_port: u16,
        allow_lan: bool,
        add_extra_rule: bool,
    ) -> firewall_config::FirewallConfig {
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
                ipv6_ra_server: false,
                master_vrf: None,
                ..Default::default()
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
        if add_extra_rule {
            cfg.cluster_shared.rules.push(RuleConfig {
                id: "lan-dns".to_owned(),
                uid: Some(20),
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
                protocol: Some(L4Proto::Udp),
                destination_ports: vec![PortRange::single(53)],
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
    fn commit_confirm_dual_bind_rollback_does_not_poison_active_and_kills_candidate_sessions()
    -> Result<(), AgentError> {
        let dir = tempfile::tempdir()?;
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut exec = MockExecutor::new();
        let mut orch = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);

        let cfg1 = base_cfg(8443, true, false);
        orch.stage_commit_confirm(&cfg1, Some(0), None, 120, &[], &signer, &mut exec)?;
        let rev1 = orch.confirm_pending(&signer, &mut hsm, &mut exec, true)?;
        assert_eq!(rev1, 1);

        // Stale base_rev_id должен отклоняться (optimistic concurrency)
        assert!(
            orch.stage_commit_confirm(&cfg1, Some(999), None, 120, &[], &signer, &mut exec)
                .is_err()
        );

        // Экстренная блокировка CIDR в RevocationOverlayV1
        let blocked_cidr: IpNet = net("203.0.113.55/32");
        orch.emergency_revoke_cidr_and_label(
            Some(RevokedCidrEntry {
                cidr: blocked_cidr,
                reason: "c2".to_owned(),
                expires_at_unix: None,
            }),
            None,
            &signer,
            &mut hsm,
            &mut exec,
        )?;

        // Попытка сменить порт, удалить правило uid=10 и добавить временное правило uid=20 -> затем откат!
        let cfg2 = base_cfg(9443, false, true);
        let outcome =
            orch.stage_commit_confirm(&cfg2, Some(1), None, 120, &[], &signer, &mut exec)?;
        assert_eq!(outcome.dual_bind_web_ports, vec![8443]);
        assert!(outcome.revoked_labels.contains(&CtRuleLabel::new(10, 1)));

        orch.rollback_pending(&signer, &mut hsm, &mut exec)?;
        // 1. Правило uid=10 НЕ отравлено в active после отката!
        assert!(!orch.revoked_ct_labels.contains(&CtRuleLabel::new(10, 1)));
        // 2. Временное правило кандидата uid=20 немедленно отозвано и сохранено в RevocationOverlayV1!
        assert!(orch.revoked_ct_labels.contains(&CtRuleLabel::new(20, 1)));
        assert!(orch.revocation_overlay.is_ct_label_revoked(20, 1));
        // 3. RevocationOverlayV1 CIDR также пережил rollback!
        assert_eq!(orch.revocation_overlay.revoked_cidrs.len(), 1);
        assert_eq!(orch.revocation_overlay.revoked_cidrs[0].cidr, blocked_cidr);

        // Холодный старт из диска сохраняет RevocationOverlayV1 и revoked_ct_labels при проверке раздельных TPM NV эпох
        let rev_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        let ov_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        let mut orch2 = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        orch2.bootstrap_from_disk(&signer.public_key(), rev_epoch, ov_epoch, &mut exec)?;
        assert_eq!(orch2.revocation_overlay.revoked_cidrs.len(), 1);
        assert!(orch2.revoked_ct_labels.contains(&CtRuleLabel::new(20, 1)));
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
    fn secure_time_floor_persistence_and_sshd_config_authorized_keys_enforced()
    -> Result<(), AgentError> {
        let dir = tempfile::tempdir()?;
        let floor_path = dir.path().join(TIME_FLOOR_FILENAME);
        let saved = save_persisted_time_floor(&floor_path, BUILD_EPOCH_UNIX + 5000)?;
        assert_eq!(saved, BUILD_EPOCH_UNIX + 5000);
        // Монотонность: попытка откатить порог назад не уменьшает значение
        let saved2 = save_persisted_time_floor(&floor_path, BUILD_EPOCH_UNIX + 100)?;
        assert_eq!(saved2, BUILD_EPOCH_UNIX + 5000);
        assert_eq!(
            load_persisted_time_floor(&floor_path)?,
            BUILD_EPOCH_UNIX + 5000
        );

        let bad = evaluate_time_floor(BUILD_EPOCH_UNIX - 10, 0);
        assert_eq!(bad.state, TimeSyncState::UnsyncedFloorViolation);
        assert!(!bad.allow_scheduled_windows);

        let good = evaluate_time_floor(BUILD_EPOCH_UNIX + 1000, BUILD_EPOCH_UNIX);
        assert_eq!(good.state, TimeSyncState::Trusted);
        assert!(good.allow_scheduled_windows);

        let mut cfg = empty_test_config("fw-1", "cl-1");
        cfg.cluster_shared.management_auth.ssh.mode = SshMode::CliEnabled;
        cfg.cluster_shared
            .management_auth
            .ssh
            .allow_classic_ed25519_pubkey = false;
        cfg.cluster_shared.management_auth.users = vec![
            AdminUserConfig {
                id: "alice".to_owned(),
                role: AdminRole::SecurityAdmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Ssh],
                allowed_source_cidrs: vec![],
                ssh_public_keys: vec![
                    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t alice@hw"
                        .to_owned(),
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST classic@host".to_owned(),
                ],
            },
            AdminUserConfig {
                id: "revoked-bob".to_owned(),
                role: AdminRole::SecurityAdmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Ssh],
                allowed_source_cidrs: vec![],
                ssh_public_keys: vec![
                    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t bob@hw"
                        .to_owned(),
                ],
            },
        ];

        let rendered = render_hardened_sshd_config(&cfg.cluster_shared.management_auth, Some(2222));
        assert!(!rendered.contains("Protocol 2"));
        assert!(rendered.contains("KexAlgorithms mlkem768x25519-sha256"));
        assert!(rendered.contains("PubkeyAcceptedAlgorithms sk-ssh-ed25519@openssh.com"));
        assert!(rendered.contains("PubkeyAuthOptions verify-required"));
        assert!(rendered.contains("PerSourcePenalties on"));
        assert!(rendered.contains("MaxAuthTries 2"));
        assert!(rendered.contains("LoginGraceTime 15"));
        assert!(rendered.contains("AuthorizedKeysFile /run/firewall/sshd/authorized_keys"));
        assert!(rendered.contains("ForceCommand /usr/bin/firewall-cli --ssh-dispatch"));
        assert!(rendered.contains("Port 2222"));

        let overlay = RevocationOverlayV1 {
            revoked_subjects: vec!["revoked-bob".to_owned()],
            ..Default::default()
        };
        let auth_keys = render_authorized_keys(&cfg.cluster_shared.management_auth, &overlay);
        assert!(auth_keys.contains("FW_ADMIN_ID=alice"));
        assert!(!auth_keys.contains("classic@host"));
        assert!(!auth_keys.contains("revoked-bob"));

        // Проверяем атомарную генерацию sshd runtime файлов на диск
        let sshd_dir = dir.path().join("sshd");
        sync_sshd_runtime_files(
            &sshd_dir,
            &cfg.cluster_shared.management_auth,
            &overlay,
            Some(2222),
        )?;
        assert!(sshd_dir.join("sshd_config").exists());
        assert!(sshd_dir.join("authorized_keys").exists());
        Ok(())
    }

    #[test]
    fn normal_confirm_keeps_lkg_recoverable_and_oobe_rollback_and_expiry_enforce_lockdown()
    -> Result<(), AgentError> {
        let dir = tempfile::tempdir()?;
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut exec = MockExecutor::new();
        let sshd_dir = dir.path().join("sshd");
        let mut orch =
            PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA).with_sshd_runtime_dir(&sshd_dir);

        // 1. OOBE rev 1 rollback обязан активировать Boot Lockdown!
        let cfg1 = base_cfg(8443, true, false);
        orch.stage_commit_confirm(&cfg1, Some(0), None, 60, &[], &signer, &mut exec)?;
        assert!(sshd_dir.join("sshd_config").exists());
        orch.rollback_pending(&signer, &mut hsm, &mut exec)?;
        assert_eq!(exec.lockdown_count, 1);

        // 2. Штатные confirm_pending НЕ сдвигают NV_INDEX_REVISION_EPOCH -> LKG-1/Golden восстанавливаются при порче rev 2!
        orch.stage_commit_confirm(&cfg1, Some(0), None, 60, &[], &signer, &mut exec)?;
        assert_eq!(orch.confirm_pending(&signer, &mut hsm, &mut exec, true)?, 1);

        let cfg2 = base_cfg(9443, true, true);
        orch.stage_commit_confirm(&cfg2, Some(1), None, 60, &[], &signer, &mut exec)?;
        assert_eq!(
            orch.confirm_pending(&signer, &mut hsm, &mut exec, false)?,
            2
        );

        // Портим активную rev-00000002.json -> холодный старт обязан восстановиться на Golden rev 1!
        let rev2_path = orch.store.slot_dir().join("rev-00000002.json");
        std::fs::write(&rev2_path, b"corrupted-active-rev2")?;
        let min_rev = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
        let min_ov = hsm.read_or_init_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;
        let mut orch_boot = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);
        orch_boot.bootstrap_from_disk(&signer.public_key(), min_rev, min_ov, &mut exec)?;
        assert_eq!(orch_boot.active_rev_id, Some(1));

        // 3. Просроченный pending обязан отклоняться в confirm_pending и автоматически откатываться!
        let cfg3 = base_cfg(7443, true, false);
        orch.stage_commit_confirm(&cfg3, Some(2), None, 60, &[], &signer, &mut exec)?;
        if let Some(p) = &mut orch.pending {
            p.barrier.expires_at_unix_sec = 1;
        }
        assert!(
            orch.confirm_pending(&signer, &mut hsm, &mut exec, false)
                .is_err()
        );
        assert!(orch.pending.is_none());
        Ok(())
    }
}
