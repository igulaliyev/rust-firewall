//! Оркестратор политики и конфигурации `firewall-agent`.

pub mod error;
pub mod ipc_server;
pub mod multi_draft;
pub mod posture_ssf;
pub mod saga;
pub mod sshd_gen;
pub mod time_floor;

pub use error::AgentError;
pub use ipc_server::{
    AgentDaemonState, AgentRequest, AgentResponse, AgentRuntimeStatusDto, AgentServerConfig,
    AgentSnapshot, BootAuditKeyDto, BootSlotsStatusDto, DrBackupIfacePreviewDto,
    DrBackupVerifyReportDto, IssuedClientCertDto, MAX_SECRET_VALUE_BYTES, MAX_UPLOAD_UKI_BYTES,
    NftraceStatusDto, RevisionEntryDto, RevisionRingSummaryDto, SecretMetadataDto, SimPacketSpec,
    UkiArtifactDto, VerifiedClientCertDto, WgGeneratedMaterialDto, authorize_agent_request_for_uid,
    build_agent_slot_manager, build_boot_slots_status, build_dr_backup_verify_report,
    build_revision_ring_summary, delete_secret_in_dir, enrich_vpn_runtime_status,
    enrich_vpn_runtime_status_in_dir, generate_wg_key_material_helper,
    install_signed_uki_with_policy, list_secrets_in_dir, put_secret_in_dir, run_agent_server,
    secrets_dir_path, send_agent_rpc_async, send_agent_rpc_blocking,
};
pub use multi_draft::{
    ASYNC_FOUR_EYES_TTL_SECS, AsyncFourEyesProposal, DraftError, DraftSummary, MAX_NAMED_DRAFTS,
    MultiDraftStore, NamedDraft, SemanticDiffReport, build_semantic_diff_for_candidate,
    compute_draft_action_hash,
};
pub use posture_ssf::{
    DEFAULT_BLAST_RADIUS_MAX_PERCENT, PerNodeSsfTracker, PostureApplyResult, PostureError,
    PostureFeedEngine, PostureFeedPayload, SignedPostureEnvelope, SsfRevocationEvent, SsfVerifyAlg,
    sign_posture_payload,
};
pub use saga::{
    CommitOutcome, DataplaneExecutor, DirectNetlinkExecutor, PendingCommitState,
    PolicyOrchestrator, UdsBrokerExecutor, derive_wg_public_key_b64_from_ref,
    derive_wg_public_key_b64_from_ref_in_dir, detect_local_ha_standby, generate_wg_preshared_key,
    generate_wg_x25519_keypair, is_safe_secret_name, send_broker_rpc, send_broker_rpc_blocking,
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
                enabled: true,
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
        assert!(rendered.contains("StrictModes no"));
        assert!(rendered.contains("Port 2222"));

        let overlay = RevocationOverlayV1 {
            revoked_subjects: vec!["revoked-bob".to_owned()],
            ..Default::default()
        };
        let auth_keys = render_authorized_keys(&cfg.cluster_shared.management_auth, &overlay);
        assert!(
            auth_keys.contains("command=\"/usr/bin/firewall-cli --ssh-dispatch --admin-id alice\"")
        );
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

    #[test]
    fn multi_draft_staging_etag_409_canary_and_async_24h_four_eyes() -> Result<(), AgentError> {
        let dir = tempfile::tempdir()?;
        let signer = HybridKeyPair::generate()?;
        let mut hsm = InMemoryHsm::new();
        let mut exec = MockExecutor::new();
        let mut orch = PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA);

        // 1. Активная ревизия 1
        let cfg1 = base_cfg(8443, true, false);
        orch.stage_commit_confirm(&cfg1, Some(0), None, 120, &[], &signer, &mut exec)?;
        assert_eq!(orch.confirm_pending(&signer, &mut hsm, &mut exec, true)?, 1);

        // 2. Создаём именованный черновик с неверным base_rev_id -> 409 Conflict!
        let cfg2 = base_cfg(8443, true, true);
        let stale = orch.drafts.upsert_draft(
            "d-wan",
            "Add DNS rule",
            "netops1",
            0,
            None,
            cfg2.clone(),
            1,
            10_000,
        );
        assert!(matches!(
            stale,
            Err(DraftError::ConflictBaseRevisionAdvanced {
                draft_base_rev: 0,
                current_active_rev: 1
            })
        ));

        // 3. Создаём валидный черновик на base_rev_id = 1, проверяем If-Match ETag
        let sum1 = orch
            .drafts
            .upsert_draft(
                "d-wan",
                "Add DNS rule",
                "netops1",
                1,
                None,
                cfg2.clone(),
                1,
                10_000,
            )
            .unwrap_or_else(|e| panic!("upsert draft failed: {e}"));
        assert!(matches!(
            orch.drafts.upsert_draft(
                "d-wan",
                "Add DNS rule v2",
                "netops1",
                1,
                Some("\"wrong-etag\""),
                cfg2.clone(),
                1,
                10_001,
            ),
            Err(DraftError::PreconditionFailedEtag { .. })
        ));
        let _sum2 = orch
            .drafts
            .upsert_draft(
                "d-wan",
                "Add DNS rule v2",
                "netops1",
                1,
                Some(&sum1.etag),
                cfg2,
                1,
                10_002,
            )
            .unwrap_or_else(|e| panic!("upsert with valid etag failed: {e}"));

        // 4. Semantic Diff + Canary
        let diff = orch
            .drafts
            .semantic_diff_and_canary("d-wan", orch.active_config.as_ref(), 1)
            .unwrap_or_else(|e| panic!("diff failed: {e}"));
        assert!(diff.canary_ok);
        assert_eq!(diff.added_rules, vec!["lan-dns".to_owned()]);

        // 5. Async Four-Eyes Propose (заморозка на 24ч БЕЗ запуска commit-confirm!)
        let prop = orch
            .drafts
            .propose_async_four_eyes("d-wan", "netops1", 120, 1, 10_010)
            .unwrap_or_else(|e| panic!("propose failed: {e}"));
        assert!(orch.pending.is_none());
        assert_eq!(prop.expires_at_unix, 10_010 + ASYNC_FOUR_EYES_TTL_SECS);

        // Самоутверждение sub_2 == sub_1 запрещено!
        assert!(matches!(
            orch.drafts.approve_async_four_eyes(
                &prop.proposal_id,
                "netops1",
                &prop.action_hash_hex,
                1,
                10_020
            ),
            Err(DraftError::SelfApprovalForbidden)
        ));

        // Утверждение независимым администратором sub_2 != sub_1 через 12 часов (внутри 24ч окна)
        let (approved, approved_cfg) = orch
            .drafts
            .approve_async_four_eyes(
                &prop.proposal_id,
                "secops2",
                &prop.action_hash_hex,
                1,
                10_010 + 12 * 3600,
            )
            .unwrap_or_else(|e| panic!("approve failed: {e}"));
        assert_eq!(approved.approved_by.as_deref(), Some("secops2"));

        // Применение -> подтверждение rev 2 автоматически аннулирует конкурирующие замороженные заявки на base_rev 1!
        let cfg3 = base_cfg(8443, false, true);
        let _ = orch
            .drafts
            .upsert_draft("d-other", "Other", "netops1", 1, None, cfg3, 1, 10_050)
            .unwrap_or_else(|e| panic!("{e}"));
        let other_prop = orch
            .drafts
            .propose_async_four_eyes("d-other", "netops1", 120, 1, 10_060)
            .unwrap_or_else(|e| panic!("{e}"));

        orch.stage_commit_confirm(&approved_cfg, Some(1), None, 120, &[], &signer, &mut exec)?;
        assert_eq!(
            orch.confirm_pending(&signer, &mut hsm, &mut exec, false)?,
            2
        );

        // Заявка other_prop на устаревшей base_rev_id=1 автоматически аннулирована!
        assert!(matches!(
            orch.drafts.approve_async_four_eyes(
                &other_prop.proposal_id,
                "secops2",
                &other_prop.action_hash_hex,
                2,
                10_100
            ),
            Err(DraftError::ProposalInvalidated(_))
        ));
        Ok(())
    }

    #[test]
    fn posture_feed_verifies_raw_hybrid_sig_before_json_blast_radius_and_per_node_ssf()
    -> Result<(), AgentError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let signer = HybridKeyPair::generate()?;
        let mut eng = PostureFeedEngine::new(
            signer.public_key(),
            vec![net("10.99.0.0/24")],
            300,
            DEFAULT_BLAST_RADIUS_MAX_PERCENT,
        );

        // 1. Повреждённый JSON с поддельной подписью ОБЯЗАН быть отклонён ошибкой SignatureInvalid ДО JSON-парсинга!
        let bad_payload = PostureFeedPayload {
            monotonic_sequence: 1,
            issued_at_unix: 1000,
            total_managed_endpoints: 100,
            compliant_cidrs: vec![],
            quarantine_cidrs: vec![net("10.10.0.50/32")],
        };
        let mut tampered = sign_posture_payload(&signer, &bad_payload)
            .unwrap_or_else(|e| panic!("sign failed: {e}"));
        tampered.payload_jcs_b64 =
            base64::engine::general_purpose::STANDARD.encode(b"{{{{NOT_JSON");
        assert!(matches!(
            eng.ingest_signed_envelope(&tampered, 1010),
            Err(PostureError::SignatureInvalid(_))
        ));

        // 2. Валидный конверт: never_block_allowlist (10.99.0.10) вычитается, новая жертва 10.10.0.50 идёт на flush!
        let ok_payload = PostureFeedPayload {
            monotonic_sequence: 1,
            issued_at_unix: 1000,
            total_managed_endpoints: 100,
            compliant_cidrs: vec![net("10.10.0.0/24")],
            quarantine_cidrs: vec![net("10.10.0.50/32"), net("10.99.0.10/32")],
        };
        let env1 = sign_posture_payload(&signer, &ok_payload).unwrap_or_else(|e| panic!("{e}"));
        let res1 = eng
            .ingest_signed_envelope(&env1, 1010)
            .unwrap_or_else(|e| panic!("ingest failed: {e}"));
        assert_eq!(res1.quarantine_cidrs, vec![net("10.10.0.50/32")]);
        assert_eq!(
            res1.newly_quarantined_for_ct_flush,
            vec![net("10.10.0.50/32")]
        );

        // 3. Replay той же последовательности отклоняется!
        assert!(matches!(
            eng.ingest_signed_envelope(&env1, 1020),
            Err(PostureError::StaleSequence { .. })
        ));

        // 4. Blast Radius > 5% (6 из 100 узлов) -> POSTURE_BLAST_RADIUS_EXCEEDED!
        let blast_payload = PostureFeedPayload {
            monotonic_sequence: 2,
            issued_at_unix: 1020,
            total_managed_endpoints: 100,
            compliant_cidrs: vec![],
            quarantine_cidrs: (1..=6).map(|i| net(&format!("10.10.0.{i}/32"))).collect(),
        };
        let env_blast =
            sign_posture_payload(&signer, &blast_payload).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            eng.ingest_signed_envelope(&env_blast, 1025),
            Err(PostureError::BlastRadiusExceeded { .. })
        ));

        // 5. Per-node OpenID SSF Poll (stream_node_a vs stream_node_b независимы, обязательная подпись JWS EdDSA!)
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let ssf_rng = aws_lc_rs::rand::SystemRandom::new();
        let ssf_pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&ssf_rng).unwrap_or_else(|e| panic!("gen ed25519: {e}"));
        let ssf_kp =
            Ed25519KeyPair::from_pkcs8(ssf_pkcs8.as_ref()).unwrap_or_else(|e| panic!("{e}"));
        let ssf_pub = ssf_kp.public_key().as_ref().to_vec();

        let hdr_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA"}"#);
        let claims_b64 = URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://idp.corp.test","aud":"rust-firewall","iat":1050,"events":{"https://schemas.openid.net/secevent/caep/event-type/session-revoked":{"subject":{"email":"compromised@corp.test"}}}}"#,
        );
        let signing_input = format!("{hdr_b64}.{claims_b64}");
        let sig_b64 = URL_SAFE_NO_PAD.encode(ssf_kp.sign(signing_input.as_bytes()).as_ref());
        let jwt = format!("{signing_input}.{sig_b64}");
        let forged_jwt = format!("{signing_input}.forged_sig");
        let poll_body =
            serde_json::json!({ "sets": { "jti-999": jwt, "jti-forged": forged_jwt } }).to_string();

        // Без настроенного ключа проверки SSF трекер обязан отказать fail-closed!
        let mut unconfigured = PerNodeSsfTracker::new("stream_unconfigured");
        assert!(
            unconfigured
                .process_poll_response_json(poll_body.as_bytes())
                .is_err()
        );

        let mut node_a = PerNodeSsfTracker::new("stream_node_a").with_verifier(
            SsfVerifyAlg::Ed25519,
            ssf_pub.clone(),
            Some("https://idp.corp.test".to_owned()),
            Some("rust-firewall".to_owned()),
        );
        let mut node_b = PerNodeSsfTracker::new("stream_node_b").with_verifier(
            SsfVerifyAlg::Ed25519,
            ssf_pub,
            Some("https://idp.corp.test".to_owned()),
            Some("rust-firewall".to_owned()),
        );
        let ev_a = node_a
            .process_poll_response_json(poll_body.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
        let ev_b = node_b
            .process_poll_response_json(poll_body.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ev_a.len(), 1);
        assert_eq!(ev_a[0].subject, "compromised@corp.test");
        assert_eq!(ev_a[0].stream_id, "stream_node_a");
        assert_eq!(ev_b.len(), 1);
        assert_eq!(ev_b[0].stream_id, "stream_node_b");
        // Повторный опрос того же jti на node_a дедуплицируется
        assert!(
            node_a
                .process_poll_response_json(poll_body.as_bytes())
                .unwrap_or_default()
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn p0_ssh_fingerprint_revocation_port0_fix_uid_matrix_and_forward_secret_audit_key()
    -> Result<(), AgentError> {
        use std::sync::Arc;

        use aws_lc_rs::digest;
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
        use firewall_crypto::DeviceKeyStore;
        use tokio::sync::Mutex;

        // 1. SshMode::Disabled с port=0 НЕ должен генерировать "Port 0"!
        let mut cfg = empty_test_config("fw-p0", "cl-p0");
        cfg.cluster_shared.management_auth.ssh.mode = SshMode::Disabled;
        cfg.cluster_shared.management_auth.ssh.port = 0;
        let disabled_cfg =
            render_hardened_sshd_config(&cfg.cluster_shared.management_auth, Some(0));
        assert!(!disabled_cfg.contains("Port 0"));
        assert!(disabled_cfg.contains("ListenAddress 127.0.0.1"));
        assert!(disabled_cfg.contains("DenyUsers *"));

        // 2. Отзыв SSH-ключа по отпечатку SHA256:<b64_nopad> обязан работать при смене комментария!
        cfg.cluster_shared.management_auth.ssh.mode = SshMode::CliEnabled;
        cfg.cluster_shared.management_auth.ssh.port = 22;
        let key_blob_b64 = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t";
        let decoded = STANDARD
            .decode(key_blob_b64)
            .unwrap_or_else(|e| panic!("b64 decode: {e}"));
        let fp = format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(digest::digest(&digest::SHA256, &decoded).as_ref())
        );
        cfg.cluster_shared.management_auth.users = vec![AdminUserConfig {
            id: "alice".to_owned(),
            role: AdminRole::SecurityAdmin,
            enabled: true,
            allowed_channels: vec![AuthChannel::Ssh],
            allowed_source_cidrs: vec![],
            ssh_public_keys: vec![format!(
                "sk-ssh-ed25519@openssh.com {key_blob_b64} alice@renamed-comment"
            )],
        }];
        let overlay = RevocationOverlayV1 {
            revoked_key_ids: vec![fp],
            ..Default::default()
        };
        let keys_out = render_authorized_keys(&cfg.cluster_shared.management_auth, &overlay);
        assert!(
            keys_out.trim().is_empty(),
            "revoked fingerprint key leaked into authorized_keys: {keys_out}"
        );

        // 3. Матрица авторизации agent.sock по UID (_fwcli=943, _fwapi=941, root=0)
        assert!(authorize_agent_request_for_uid(&AgentRequest::DeriveBootAuditKey, 943).is_err());
        assert!(authorize_agent_request_for_uid(&AgentRequest::GetSnapshot, 943).is_err());
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::CryptoShred {
                    luks2_header_path: None
                },
                943
            )
            .is_err()
        );
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::CryptoShred {
                    luks2_header_path: None
                },
                941
            )
            .is_err()
        );
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::AuthorizeSshCommand {
                    peer_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    username: "alice".to_owned(),
                    subcommand: "status".to_owned(),
                    is_emergency_revoke: false,
                },
                941
            )
            .is_err()
        );
        assert!(authorize_agent_request_for_uid(&AgentRequest::DeriveBootAuditKey, 941).is_ok());
        assert!(authorize_agent_request_for_uid(&AgentRequest::GetStatus, 943).is_ok());
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::CryptoShred {
                    luks2_header_path: None
                },
                0
            )
            .is_ok()
        );

        // 4. Forward-secret DeriveBootAuditKey: cooldown 2s + новый epoch и новый ключ без кэширования K_0!
        let dir = tempfile::tempdir()?;
        let mut hsm = InMemoryHsm::new();
        let keystore =
            DeviceKeyStore::load_or_init(&dir.path().join("ks"), &mut hsm, 1_750_000_000)?;
        let st = Arc::new(Mutex::new(AgentDaemonState {
            orchestrator: PolicyOrchestrator::new(dir.path(), SystemSlot::SlotA),
            keystore,
            hsm: Box::new(hsm),
            executor: MockExecutor::new(),
            last_audit_key_derivation: None,
        }));

        let r1 =
            crate::ipc_server::handle_agent_request(AgentRequest::DeriveBootAuditKey, 0, &st).await;
        let (ep1, k1) = match r1 {
            AgentResponse::Ok {
                boot_audit_key: Some(dto),
                ..
            } => (dto.boot_epoch, dto.initial_key_b64),
            other => panic!("expected boot_audit_key 1, got {other:?}"),
        };
        // Мгновенный повторный вызов ограничен 2s cooldown
        let r_cool =
            crate::ipc_server::handle_agent_request(AgentRequest::DeriveBootAuditKey, 0, &st).await;
        assert!(matches!(r_cool, AgentResponse::Error { .. }));

        // После сброса окна cooldown выводится НОВЫЙ ключ на epoch + 1 (forward secrecy!)
        st.lock().await.last_audit_key_derivation = None;
        let r2 =
            crate::ipc_server::handle_agent_request(AgentRequest::DeriveBootAuditKey, 0, &st).await;
        let (ep2, k2) = match r2 {
            AgentResponse::Ok {
                boot_audit_key: Some(dto),
                ..
            } => (dto.boot_epoch, dto.initial_key_b64),
            other => panic!("expected boot_audit_key 2, got {other:?}"),
        };
        assert_eq!(ep2, ep1 + 1);
        assert_ne!(k1, k2);
        Ok(())
    }

    #[tokio::test]
    async fn p1_audit_draft_unfreeze_replay_ha_config_merge_and_cli_four_eyes_block()
    -> Result<(), AgentError> {
        use firewall_crypto::DeviceKeyStore;
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use tokio::sync::Mutex;

        // 1. MultiDraftStore::approve_async_four_eyes размораживает черновик и отклоняет повторный approve!
        let dir = tempfile::tempdir()?;
        let mut drafts = MultiDraftStore::default();
        let cfg1 = base_cfg(8443, false, false);
        let d1 = drafts
            .upsert_draft("d-p1", "P1 Draft", "admin1", 1, None, cfg1.clone(), 1, 1000)
            .unwrap_or_else(|e| panic!("upsert 1: {e}"));
        let prop = drafts
            .propose_async_four_eyes("d-p1", "admin1", 120, 1, 1010)
            .unwrap_or_else(|e| panic!("propose: {e}"));
        assert!(
            drafts
                .get_draft("d-p1")
                .is_some_and(|d| d.frozen_proposal_id.as_deref() == Some(prop.proposal_id.as_str()))
        );

        let (approved, _) = drafts
            .approve_async_four_eyes(&prop.proposal_id, "admin2", &prop.action_hash_hex, 1, 1020)
            .unwrap_or_else(|e| panic!("approve 1: {e}"));
        assert_eq!(approved.approved_by.as_deref(), Some("admin2"));
        // Черновик разморожен — его снова можно редактировать с актуальным ETag!
        assert!(
            drafts
                .get_draft("d-p1")
                .is_some_and(|d| d.frozen_proposal_id.is_none())
        );
        let _ = drafts
            .upsert_draft(
                "d-p1",
                "P1 Draft Updated",
                "admin1",
                1,
                Some(&d1.etag),
                cfg1.clone(),
                1,
                1025,
            )
            .unwrap_or_else(|e| panic!("draft must be editable after approval: {e}"));
        // Повторное утверждение уже утверждённой заявки (replay) обязано отклоняться!
        assert!(matches!(
            drafts.approve_async_four_eyes(
                &prop.proposal_id,
                "admin2",
                &prop.action_hash_hex,
                1,
                1030
            ),
            Err(DraftError::ProposalInvalidated(_))
        ));

        // 2. sync_p1_runtime_snapshots сохраняет секретные/операторские поля ha-config.json и добавляет peer_addr + floating_vips
        let rt_dir = dir.path().join("rt");
        std::fs::create_dir_all(&rt_dir)?;
        std::fs::write(
            rt_dir.join("ha-config.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "psk_b64": "SECRET_PSK_PRESERVED",
                "initial_active": false,
                "bind_addr": "169.254.100.1:49152",
                "peer_node_id": "fw-peer-b"
            }))
            .unwrap_or_else(|e| panic!("json: {e}")),
        )?;
        let mut ha_cfg = base_cfg(8443, false, false);
        ha_cfg.cluster_shared.ha.enabled = true;
        ha_cfg.cluster_shared.ha.peer_sync_ip = Some(IpAddr::V4(Ipv4Addr::new(169, 254, 100, 2)));
        ha_cfg.cluster_shared.ha.sync_port = 49152;
        ha_cfg.node_local.interfaces[1]
            .floating_vips
            .push(firewall_config::FloatingVipConfig {
                address: net("198.51.100.10/32"),
                input_policy: Default::default(),
            });
        crate::saga::sync_p1_runtime_snapshots(&rt_dir, &ha_cfg, None);
        let merged_raw = std::fs::read_to_string(rt_dir.join("ha-config.json"))?;
        let merged: serde_json::Value =
            serde_json::from_str(&merged_raw).unwrap_or_else(|e| panic!("parse merged ha: {e}"));
        assert_eq!(merged["psk_b64"], "SECRET_PSK_PRESERVED");
        assert_eq!(merged["initial_active"], false);
        assert_eq!(merged["bind_addr"], "169.254.100.1:49152");
        assert_eq!(merged["peer_node_id"], "fw-peer-b");
        assert_eq!(merged["peer_addr"], "169.254.100.2:49152");
        assert!(
            merged["floating_vips"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty()),
            "floating_vips must be populated in ha-config.json"
        );

        // 3. CLI StageCommitConfirm (four_eyes_verified: false) отклоняется, если в active_config >= 2 approvers!
        let mut hsm = InMemoryHsm::new();
        let keystore =
            DeviceKeyStore::load_or_init(&dir.path().join("ks-fe"), &mut hsm, 1_750_000_000)?;
        let mut orch = PolicyOrchestrator::new(dir.path().join("orch-fe"), SystemSlot::SlotA);
        let mut multi_cfg = base_cfg(8443, false, false);
        multi_cfg.cluster_shared.management_auth.users = vec![
            AdminUserConfig {
                id: "admin1".to_owned(),
                role: AdminRole::Superadmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Web, AuthChannel::Ssh],
                allowed_source_cidrs: vec![],
                ssh_public_keys: vec![],
            },
            AdminUserConfig {
                id: "secadmin2".to_owned(),
                role: AdminRole::SecurityAdmin,
                enabled: true,
                allowed_channels: vec![AuthChannel::Web, AuthChannel::Ssh],
                allowed_source_cidrs: vec![],
                ssh_public_keys: vec![],
            },
        ];
        let mut mock_exec = MockExecutor::new();
        orch.stage_commit_confirm(
            &multi_cfg,
            None,
            None,
            120,
            &[],
            keystore.device_signer(),
            &mut mock_exec,
        )?;
        orch.confirm_pending(keystore.device_signer(), &mut hsm, &mut mock_exec, true)?;

        let st = Arc::new(Mutex::new(AgentDaemonState {
            orchestrator: orch,
            keystore,
            hsm: Box::new(hsm),
            executor: mock_exec,
            last_audit_key_derivation: None,
        }));

        let cli_blocked = crate::ipc_server::handle_agent_request(
            AgentRequest::StageCommitConfirm {
                config: Box::new(multi_cfg.clone()),
                expected_base_rev_id: Some(1),
                admin_source_ip: None,
                confirm_ttl_secs: 120,
                four_eyes_verified: false,
            },
            943,
            &st,
        )
        .await;
        assert!(
            matches!(cli_blocked, AgentResponse::Error { .. }),
            "unilateral CLI stage with >= 2 approvers must be rejected, got {cli_blocked:?}"
        );

        let api_verified = crate::ipc_server::handle_agent_request(
            AgentRequest::StageCommitConfirm {
                config: Box::new(multi_cfg),
                expected_base_rev_id: Some(1),
                admin_source_ip: None,
                confirm_ttl_secs: 120,
                four_eyes_verified: true,
            },
            941,
            &st,
        )
        .await;
        assert!(
            matches!(api_verified, AgentResponse::Ok { .. }),
            "Four-Eyes-verified stage from API must succeed, got {api_verified:?}"
        );

        // 4. P0: `_fwcli` (UID 943) НЕ имеет права на `AgentRequest::HaForcePromote` напрямую без FIDO2 Step-Up!
        let cli_ha_denied = crate::ipc_server::handle_agent_request(
            AgentRequest::HaForcePromote {
                incident_reason: "INC-2026-UNAUTHORIZED-CLI-BYPASS".to_owned(),
            },
            943,
            &st,
        )
        .await;
        assert!(
            matches!(cli_ha_denied, AgentResponse::Error { .. }),
            "_fwcli must NOT be allowed to invoke HaForcePromote directly: {cli_ha_denied:?}"
        );

        // 5. P0: при откате первого OOBE-кандидата `/run/firewall/sshd/{sshd_config,authorized_keys}`
        //    принудительно переводятся в fail-closed lockdown (`SshMode::Disabled`, `DenyUsers *`)!
        let oobe_sshd_dir = dir.path().join("oobe-sshd-runtime");
        let mut oobe_orch =
            PolicyOrchestrator::new(dir.path().join("orch-oobe-sshd"), SystemSlot::SlotA)
                .with_sshd_runtime_dir(&oobe_sshd_dir);
        let mut oobe_hsm = InMemoryHsm::new();
        let oobe_ks = DeviceKeyStore::load_or_init(
            &dir.path().join("ks-oobe-sshd"),
            &mut oobe_hsm,
            1_750_000_000,
        )?;
        let mut oobe_exec = MockExecutor::new();
        let mut ssh_enabled_cfg = base_cfg(8443, false, false);
        ssh_enabled_cfg.cluster_shared.management_auth.ssh.mode =
            firewall_config::SshMode::BreakGlassOnly;
        ssh_enabled_cfg.cluster_shared.management_auth.users = vec![AdminUserConfig {
            id: "bg-admin".to_owned(),
            role: AdminRole::BreakGlass,
            enabled: true,
            allowed_channels: vec![AuthChannel::Ssh],
            allowed_source_cidrs: vec![],
            ssh_public_keys: vec![
                "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEf/////////////////////////////////////////AAAAF3NzaDpmaXJld2FsbC1icmVhay1nbGFzcw==".to_owned(),
            ],
        }];
        oobe_orch.stage_commit_confirm(
            &ssh_enabled_cfg,
            None,
            None,
            120,
            &[],
            oobe_ks.device_signer(),
            &mut oobe_exec,
        )?;
        let staged_sshd_cfg = std::fs::read_to_string(oobe_sshd_dir.join("sshd_config"))?;
        assert!(!staged_sshd_cfg.contains("DenyUsers *"));

        oobe_orch.rollback_pending(oobe_ks.device_signer(), &mut oobe_hsm, &mut oobe_exec)?;
        let rolled_sshd_cfg = std::fs::read_to_string(oobe_sshd_dir.join("sshd_config"))?;
        let rolled_keys = std::fs::read_to_string(oobe_sshd_dir.join("authorized_keys"))?;
        assert!(
            rolled_sshd_cfg.contains("DenyUsers *"),
            "OOBE rollback must lock down sshd_config with DenyUsers *: {rolled_sshd_cfg}"
        );
        assert!(
            rolled_keys.trim().is_empty(),
            "OOBE rollback must clear authorized_keys"
        );
        Ok(())
    }

    #[test]
    fn stage6_web_crypto_shred_acl_secrets_vault_wg_keygen_and_uki_slot_flow_work()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. ACL: CryptoShred остаётся строго UID=0, а WebEmergencyCryptoShred разрешён для _fwapi (941) и запрещён для _fwcli (943).
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::CryptoShred {
                    luks2_header_path: None
                },
                941
            )
            .is_err()
        );
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::WebEmergencyCryptoShred {
                    actor: "admin".to_owned(),
                    incident_reason: "INC-2026-EMERGENCY-WIPE".to_owned()
                },
                941
            )
            .is_ok()
        );
        assert!(
            authorize_agent_request_for_uid(
                &AgentRequest::WebEmergencyCryptoShred {
                    actor: "admin".to_owned(),
                    incident_reason: "INC-2026-EMERGENCY-WIPE".to_owned()
                },
                943
            )
            .is_err()
        );

        // 2. Secrets store CRUD + path-traversal rejection + WireGuard X25519 keygen
        let dir = tempfile::tempdir()?;
        let sec_dir = dir.path().join("secrets");
        assert!(put_secret_in_dir(&sec_dir, "../escape", "val").is_err());
        assert!(put_secret_in_dir(&sec_dir, ".hidden", "val").is_err());
        let saved = put_secret_in_dir(&sec_dir, "ipsec_branch_psk", "super-secret-psk-value")?;
        assert_eq!(saved.name, "ipsec_branch_psk");
        let listed = list_secrets_in_dir(&sec_dir)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "ipsec_branch_psk");

        let mat = generate_wg_key_material_helper(
            None,
            &sec_dir,
            Some("wg0_server_key"),
            true,
            true,
            None,
        )?;
        assert_eq!(mat.secret_ref.as_deref(), Some("secret:wg0_server_key"));
        assert!(
            mat.server_public_key_b64
                .as_deref()
                .is_some_and(|s| s.len() == 44)
        );
        assert!(
            mat.client_private_key_b64
                .as_deref()
                .is_some_and(|s| s.len() == 44)
        );
        assert!(
            mat.client_public_key_b64
                .as_deref()
                .is_some_and(|s| s.len() == 44)
        );
        assert!(
            mat.preshared_key_b64
                .as_deref()
                .is_some_and(|s| s.len() == 44)
        );

        // Verify deriving pubkey from the stored server private key produces the exact same public key
        let stored_path = sec_dir.join("wg0_server_key");
        let derived = derive_wg_public_key_b64_from_ref(Some(&stored_path.display().to_string()));
        assert_eq!(derived, mat.server_public_key_b64);
        assert!(delete_secret_in_dir(&sec_dir, "ipsec_branch_psk")?);
        assert!(!delete_secret_in_dir(&sec_dir, "ipsec_branch_psk")?);

        // 3. UKI A/B install -> stage -> rollback -> stage -> confirm
        let state_dir = dir.path().join("slot-state");
        let slot_mgr = build_agent_slot_manager(&state_dir);
        let mut hsm = InMemoryHsm::new();
        let ks = firewall_crypto::DeviceKeyStore::load_or_init(
            &dir.path().join("ks-uki"),
            &mut hsm,
            1_750_000_000,
        )?;
        let mut fake_uki = vec![0x90u8; 256];
        fake_uki[0] = b'M';
        fake_uki[1] = b'Z';
        let uki_sha =
            hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &fake_uki).as_ref());
        let manifest_bytes = firewall_update::sign_update_manifest(
            ks.device_signer(),
            &firewall_update::UpdateManifestHeader {
                version: "1.2.0".to_owned(),
                security_epoch: 1,
                target_slot: SystemSlot::SlotB,
                created_at_utc: "2026-12-06T00:00:00Z".to_owned(),
            },
            &firewall_update::UpdateManifestPayload {
                image_size_bytes: 256,
                rootfs_sha256: "a".repeat(64),
                verity_root_hash: "b".repeat(64),
                uki_sha256: uki_sha,
                notes: "test".to_owned(),
            },
        )?;
        let manifest_str = String::from_utf8(manifest_bytes)?;
        let uki_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &fake_uki);
        let (st_after_install, _) = install_signed_uki_with_policy(
            &slot_mgr,
            "1.2.0",
            &uki_b64,
            Some(&manifest_str),
            &ks.device_signer().public_key(),
            0,
        )?;
        assert!(
            st_after_install
                .installed_uki_files
                .iter()
                .any(|f| f == "firewall-slot-b-1.2.0.efi")
        );
        let staged = slot_mgr.stage_next_slot("1.2.0")?;
        assert!(staged.pending_upgrade);
        assert_eq!(staged.active_slot, SystemSlot::SlotB);
        let rolled = slot_mgr.rollback_pending_upgrade()?;
        assert!(!rolled.pending_upgrade);
        assert_eq!(rolled.active_slot, SystemSlot::SlotA);
        Ok(())
    }
}
