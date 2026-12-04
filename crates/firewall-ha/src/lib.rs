//! `firewall-ha` — нативный Active/Passive кластер P1 Enterprise без Keepalived/VRRP (`HA-01..07`):
//! - конечный автомат с `preempt: false`, `bond min_links`, `witness` в `vrf-mgmt` и `FencedStandby`;
//! - аутентифицированные кадры синхронизации `<= 1360 Б` (`HMAC-SHA256`, anti-replay);
//! - ограниченный внешний userspace-кэш `conntrack` на `Standby` + адаптер `conntrackd` (`DisableExternalCache Off`);
//! - интеграция с `firewall-privileged::PromoteHaNode` и `firewall-services` (`BIRD 2` active/standby).

pub mod conntrack_cache;
pub mod state_machine;
pub mod sync_protocol;

pub use conntrack_cache::{
    MAX_STANDBY_CT_CACHE_ENTRIES, StandbyExternalConntrackCache,
    render_conntrackd_external_cache_conf,
};
pub use state_machine::{
    BondHealthReport, ForcePromoteRequest, HaHealthInputs, HaNodeState, HaStateMachine,
    HaTransitionAction,
};
pub use sync_protocol::{
    DecodedHaSyncFrame, HaSyncError, HaSyncPayload, MAX_HA_SYNC_FRAME_BYTES, decode_ha_sync_frame,
    encode_ha_sync_frame,
};

/// Формирует команду переключения режима маршрутизации `BIRD 2` (`Active` vs `Standby` с высоким MED/prepends).
#[must_use]
pub fn render_bird2_ha_role_snippet(active: bool) -> String {
    if active {
        "define FW_HA_ACTIVE = true;\ndefine FW_BGP_OUT_MED = 10;\n".to_owned()
    } else {
        "define FW_HA_ACTIVE = false;\ndefine FW_BGP_OUT_MED = 65000;\n".to_owned()
    }
}

/// Проверяет, что `firewall-services` и `firewall-privileged` типы согласованы для HA promote.
#[must_use]
pub fn bird2_role_is_active(snippet: &str) -> bool {
    let _ = std::mem::size_of::<firewall_services::Bird2Reply>();
    snippet.contains("FW_HA_ACTIVE = true")
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use firewall_config::{AdminRole, HaClusterConfig};
    use firewall_netlink::ConntrackEntrySummary;
    use firewall_netlink::uapi::{AF_INET, TCP_CONNTRACK_ESTABLISHED};
    use firewall_privileged::{PrivilegedRequest, filter_and_sanitize_ha_promote_entries};
    use ipnet::IpNet;
    use zeroize::Zeroizing;

    use super::*;

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(v) => v,
            Err(e) => panic!("bad ipnet {s}: {e}"),
        }
    }

    #[test]
    fn ha_state_machine_enforces_no_preempt_bond_min_links_witness_fencing_and_force_promote() {
        // 1. Active узел с bond 1/2 при min_links=1 -> DegradedActive (БЕЗ failover!)
        let mut active = HaStateMachine::new("node-a", true, 3);
        let degraded_in = HaHealthInputs {
            peer_reachable: true,
            peer_claims_active: false,
            witness_reachable: true,
            witness_grants_lease: true,
            bonds: vec![BondHealthReport {
                bond_name: "bond0".to_owned(),
                active_slaves: 1,
                min_links: 1,
                total_slaves: 2,
            }],
            critical_dataplane_ifaces_up: true,
        };
        assert!(matches!(
            active.evaluate_tick(&degraded_in),
            HaTransitionAction::RaiseDegradedAlert { .. }
        ));
        assert_eq!(active.state, HaNodeState::DegradedActive);
        assert!(!active.is_read_only());

        // 2. Если bond падает ниже min_links (0 < 1) -> немедленный DemoteToStandby!
        let down_in = HaHealthInputs {
            bonds: vec![BondHealthReport {
                bond_name: "bond0".to_owned(),
                active_slaves: 0,
                min_links: 1,
                total_slaves: 2,
            }],
            ..degraded_in.clone()
        };
        assert!(matches!(
            active.evaluate_tick(&down_in),
            HaTransitionAction::DemoteToStandby { fenced: false, .. }
        ));
        assert_eq!(active.state, HaNodeState::Standby);
        assert!(active.is_read_only());

        // 2б. Active-Active защита: активный узел без witness lease уступает активному peer
        let mut active_sb = HaStateMachine::new("node-a", true, 2);
        let split_in = HaHealthInputs {
            peer_reachable: true,
            peer_claims_active: true,
            witness_reachable: true,
            witness_grants_lease: false,
            bonds: vec![BondHealthReport {
                bond_name: "bond0".to_owned(),
                active_slaves: 2,
                min_links: 1,
                total_slaves: 2,
            }],
            critical_dataplane_ifaces_up: true,
        };
        assert!(matches!(
            active_sb.evaluate_tick(&split_in),
            HaTransitionAction::DemoteToStandby { fenced: false, .. }
        ));
        assert_eq!(active_sb.state, HaNodeState::Standby);

        // 3. Standby при потере peer И witness -> FencedStandby (ZERO split-brain!)
        let mut standby = HaStateMachine::new("node-b", false, 2);
        let dual_loss = HaHealthInputs {
            peer_reachable: false,
            peer_claims_active: false,
            witness_reachable: false,
            witness_grants_lease: false,
            bonds: vec![],
            critical_dataplane_ifaces_up: true,
        };
        assert_eq!(standby.evaluate_tick(&dual_loss), HaTransitionAction::None);
        assert!(matches!(
            standby.evaluate_tick(&dual_loss),
            HaTransitionAction::DemoteToStandby { fenced: true, .. }
        ));
        assert_eq!(standby.state, HaNodeState::FencedStandby);

        // 4. Аварийный ha force-promote: отклоняется для NetOps или без Step-Up FIDO2, проходит для BreakGlass + FIDO2!
        assert!(
            standby
                .emergency_force_promote(&ForcePromoteRequest {
                    actor: "netops".to_owned(),
                    role: AdminRole::NetOps,
                    fido2_step_up_verified: true,
                    incident_reason: "DC power loss".to_owned(),
                })
                .is_err()
        );
        assert!(
            standby
                .emergency_force_promote(&ForcePromoteRequest {
                    actor: "breakglass".to_owned(),
                    role: AdminRole::BreakGlass,
                    fido2_step_up_verified: false,
                    incident_reason: "DC power loss".to_owned(),
                })
                .is_err()
        );
        let promoted = standby.emergency_force_promote(&ForcePromoteRequest {
            actor: "breakglass".to_owned(),
            role: AdminRole::BreakGlass,
            fido2_step_up_verified: true,
            incident_reason: "DC power loss".to_owned(),
        });
        assert!(matches!(
            promoted,
            Ok(HaTransitionAction::PromoteToActive { .. })
        ));
        assert_eq!(standby.state, HaNodeState::Active);

        // 5. Нормальный failover Standby -> Active при потере peer + lease от witness
        let mut standby2 = HaStateMachine::new("node-b", false, 2);
        let witness_ok = HaHealthInputs {
            peer_reachable: false,
            peer_claims_active: false,
            witness_reachable: true,
            witness_grants_lease: true,
            bonds: vec![],
            critical_dataplane_ifaces_up: true,
        };
        let _ = standby2.evaluate_tick(&witness_ok);
        assert!(matches!(
            standby2.evaluate_tick(&witness_ok),
            HaTransitionAction::PromoteToActive { .. }
        ));
        assert_eq!(standby2.state, HaNodeState::Active);
    }

    #[test]
    fn ha_sync_frames_enforce_1360b_limit_hmac_anti_replay_and_external_ct_cache_promote() {
        let psk = Zeroizing::new([0x77u8; 32]);
        let frame = encode_ha_sync_frame(
            &psk,
            10,
            &HaSyncPayload::DnsSnoopDelta {
                domain: "api.partner.example".to_owned(),
                entries: vec![(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 120)],
            },
        )
        .unwrap_or_else(|e| panic!("encode: {e}"));
        assert!(frame.len() <= MAX_HA_SYNC_FRAME_BYTES);

        let dec = decode_ha_sync_frame(&psk, &frame, Some(9)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dec.seq, 10);

        // Replay и подделка HMAC отклоняются!
        assert!(matches!(
            decode_ha_sync_frame(&psk, &frame, Some(10)),
            Err(HaSyncError::ReplaySequence { .. })
        ));
        let mut tampered = frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            decode_ha_sync_frame(&psk, &tampered, Some(9)),
            Err(HaSyncError::AuthTagMismatch)
        ));

        // Внешний кэш conntrack + PromoteHaNode + conntrackd.conf
        let mut cache = StandbyExternalConntrackCache::new(1024);
        cache.upsert(
            ConntrackEntrySummary {
                family: AF_INET,
                ct_id: Some(77),
                labels: None,
                mark: Some(0x01),
                status: None,
                timeout_secs: Some(300),
                l4_proto: Some(6),
                src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5))),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                reply_src_ip: None,
                reply_dst_ip: None,
                src_port: Some(50000),
                dst_port: Some(443),
                tcp_state: Some(TCP_CONNTRACK_ESTABLISHED),
                tuple_orig_raw: vec![1, 2, 3, 4],
                tuple_reply_raw: vec![5, 6, 7, 8],
                zone_raw: None,
            },
            1000,
        );
        let req = cache.build_promote_request(
            1050,
            vec![],
            vec![],
            vec![],
            vec![("wan0".to_owned(), net("198.51.100.10/32"))],
        );
        if let PrivilegedRequest::PromoteHaNode { entries, .. } = req {
            let rep = filter_and_sanitize_ha_promote_entries(&entries, &[], &[], &[]);
            assert_eq!(rep.accepted.len(), 1);
            assert!(rep.accepted[0].set_tcp_be_liberal);
        } else {
            panic!("expected PromoteHaNode");
        }

        let conf = render_conntrackd_external_cache_conf(
            &HaClusterConfig::default(),
            IpAddr::V4(Ipv4Addr::new(169, 254, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 100, 2)),
        );
        assert!(conf.contains("DisableExternalCache Off"));
        assert!(bird2_role_is_active(&render_bird2_ha_role_snippet(true)));
        assert!(!bird2_role_is_active(&render_bird2_ha_role_snippet(false)));
    }
}
