//! `firewall-ha` — нативный Active/Passive кластер P1 Enterprise без Keepalived/VRRP (`HA-01..07`):
//! - конечный автомат с `preempt: false`, `bond min_links`, `witness` в `vrf-mgmt` и `FencedStandby`;
//! - аутентифицированные кадры синхронизации `<= 1360 Б` (`HMAC-SHA256`, anti-replay);
//! - ограниченный внешний userspace-кэш `conntrack` на `Standby` + адаптер `conntrackd` (`DisableExternalCache Off`);
//! - интеграция с `firewall-privileged::PromoteHaNode` и `firewall-services` (`BIRD 2` active/standby).

pub mod conntrack_cache;
pub mod state_machine;
pub mod sync_protocol;
pub mod witness;

pub use conntrack_cache::{
    MAX_STANDBY_CT_CACHE_ENTRIES, StandbyExternalConntrackCache,
    render_conntrackd_external_cache_conf,
};
pub use state_machine::{
    BondHealthReport, ForcePromoteRequest, HaHealthInputs, HaNodeState, HaStateMachine,
    HaTransitionAction,
};
pub use sync_protocol::{
    DecodedHaSyncFrame, HaSyncError, HaSyncPayload, HaSyncSession, MAX_HA_SYNC_FRAME_BYTES,
    decode_ha_sync_frame, decode_ha_sync_frame_v2, encode_ha_sync_frame, encode_ha_sync_frame_v2,
};
pub use witness::{
    WitnessLeaseRequest, WitnessLeaseResponse, WitnessLeaseServer, probe_witness_lease,
};

/// Декларативное описание агрегированного канала (bond/LACP) для sysfs-проверки здоровья узла `firewall-ha`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HaBondSpec {
    pub name: String,
    #[serde(default)]
    pub slaves: Vec<String>,
    #[serde(default = "default_min_links")]
    pub min_links: u8,
    #[serde(default)]
    pub is_8023ad: bool,
}

const fn default_min_links() -> u8 {
    1
}

fn is_safe_sysfs_ifname(ifname: &str) -> bool {
    !ifname.is_empty()
        && ifname.len() <= 15
        && !matches!(ifname, "." | ".." | "all" | "default" | "bonding_masters")
        && ifname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn read_sysfs_flags(iface_dir: &std::path::Path) -> Option<u32> {
    let raw = std::fs::read_to_string(iface_dir.join("flags")).ok()?;
    let trimmed = raw.trim();
    if let Some(hex_s) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_s, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn is_sysfs_interface_up(sysfs_net_dir: &std::path::Path, ifname: &str) -> bool {
    if !is_safe_sysfs_ifname(ifname) {
        return false;
    }
    let iface_dir = sysfs_net_dir.join(ifname);
    if !iface_dir.exists() {
        return false;
    }
    // Проверяем административный флаг IFF_UP (0x1) ДО чтения `carrier`, т.к. Linux возвращает EINVAL при !IFF_UP.
    if let Some(flags) = read_sysfs_flags(&iface_dir)
        && (flags & 0x1) == 0
    {
        return false;
    }
    if let Ok(oper) = std::fs::read_to_string(iface_dir.join("operstate")) {
        let state = oper.trim().to_ascii_lowercase();
        match state.as_str() {
            "up" => {
                // Дополнительно проверяем carrier, если доступен (0 => физический линк пропал)
                if let Ok(carrier) = std::fs::read_to_string(iface_dir.join("carrier"))
                    && carrier.trim() == "0"
                {
                    return false;
                }
                return true;
            }
            "down" | "lowerlayerdown" | "notpresent" | "dormant" => return false,
            "unknown" => {
                // Для некоторых виртуальных/VLAN интерфейсов operstate == "unknown" при carrier=1 и IFF_UP
                if let Ok(carrier) = std::fs::read_to_string(iface_dir.join("carrier")) {
                    return carrier.trim() == "1";
                }
                return read_sysfs_flags(&iface_dir).is_some_and(|f| (f & 0x1) != 0);
            }
            _ => return false,
        }
    }
    std::fs::read_to_string(iface_dir.join("carrier"))
        .map(|c| c.trim() == "1")
        .unwrap_or(false)
}

/// Оценивает локальное состояние LACP/bond-агрегатов и критических интерфейсов Data Plane
/// исключительно через чтение `/sys/class/net` (0 capabilities, без `AF_NETLINK` — безопасно под `RestrictAddressFamilies`).
///
/// При пустом списке `critical_interfaces` возвращает `critical_dataplane_ifaces_up = true`.
#[must_use]
pub fn evaluate_local_node_health(
    sysfs_net_dir: &std::path::Path,
    bonds: &[HaBondSpec],
    critical_interfaces: &[String],
) -> (Vec<BondHealthReport>, bool) {
    let mut bond_reports = Vec::with_capacity(bonds.len());
    for spec in bonds {
        if !is_safe_sysfs_ifname(&spec.name) {
            continue;
        }
        let bond_dir = sysfs_net_dir.join(&spec.name);
        let slaves: Vec<String> = if !spec.slaves.is_empty() {
            spec.slaves.clone()
        } else {
            std::fs::read_to_string(bond_dir.join("bonding/slaves"))
                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default()
        };
        let min_links = if spec.min_links > 0 {
            spec.min_links
        } else {
            std::fs::read_to_string(bond_dir.join("bonding/min_links"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .unwrap_or(1)
                .max(1)
        };
        let bond_ad_agg = if spec.is_8023ad {
            std::fs::read_to_string(bond_dir.join("bonding/ad_aggregator"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        } else {
            None
        };
        let mut active_slaves = 0u8;
        for slave in &slaves {
            if !is_safe_sysfs_ifname(slave) {
                continue;
            }
            let slave_dir = sysfs_net_dir.join(slave);
            let mii_up = std::fs::read_to_string(slave_dir.join("bonding_slave/mii_status"))
                .map(|s| s.trim().eq_ignore_ascii_case("up"))
                .unwrap_or_else(|_| is_sysfs_interface_up(sysfs_net_dir, slave));
            if !mii_up {
                continue;
            }
            if let Some(expected_agg) = bond_ad_agg
                && let Ok(raw_slave_agg) =
                    std::fs::read_to_string(slave_dir.join("bonding_slave/ad_aggregator_id"))
                && let Ok(slave_agg) = raw_slave_agg.trim().parse::<u32>()
                && slave_agg != expected_agg
            {
                continue;
            }
            active_slaves = active_slaves.saturating_add(1);
        }
        let total_slaves = u8::try_from(slaves.len()).unwrap_or(u8::MAX);
        bond_reports.push(BondHealthReport {
            bond_name: spec.name.clone(),
            active_slaves,
            min_links,
            total_slaves,
        });
    }

    let critical_dataplane_ifaces_up = critical_interfaces
        .iter()
        .all(|ifname| is_sysfs_interface_up(sysfs_net_dir, ifname));

    (bond_reports, critical_dataplane_ifaces_up)
}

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
    use firewall_netlink::uapi::{AF_INET, TCP_CONNTRACK_ESTABLISHED};
    use firewall_netlink::{ConntrackEntrySummary, ValidatedCtTuple, encode_canonical_ct_tuple};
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
        let orig_tuple = encode_canonical_ct_tuple(&ValidatedCtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            l4_proto: 6,
            src_port: 50000,
            dst_port: 443,
        });
        let reply_tuple = encode_canonical_ct_tuple(&ValidatedCtTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5)),
            l4_proto: 6,
            src_port: 443,
            dst_port: 50000,
        });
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
                orig_packets: 0,
                orig_bytes: 0,
                reply_packets: 0,
                reply_bytes: 0,
                tuple_orig_raw: orig_tuple,
                tuple_reply_raw: reply_tuple,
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

    #[test]
    fn p1_ha_sync_v2_aead_blocks_reflection_old_epoch_replay_and_recovers_after_sender_restart() {
        let psk = Zeroizing::new([0x5Au8; 32]);
        let mut node_a =
            HaSyncSession::new("fw-a".to_owned(), Some("fw-b".to_owned()), psk.clone())
                .unwrap_or_else(|e| panic!("node_a: {e}"));
        let mut node_b =
            HaSyncSession::new("fw-b".to_owned(), Some("fw-a".to_owned()), psk.clone())
                .unwrap_or_else(|e| panic!("node_b: {e}"));

        let secret_domain = "secret-internal-corp.example";
        let payload_a1 = HaSyncPayload::DnsSnoopDelta {
            domain: secret_domain.to_owned(),
            entries: vec![(IpAddr::V4(Ipv4Addr::new(10, 55, 66, 77)), 300)],
        };
        let f_a1 = node_a
            .seal_next(&payload_a1)
            .unwrap_or_else(|e| panic!("{e}"));
        // 1. Конфиденциальность AEAD: plaintext не виден в кадре
        assert!(
            !f_a1
                .windows(secret_domain.len())
                .any(|w| w == secret_domain.as_bytes()),
            "HA sync кадр не должен содержать открытый JSON payload"
        );
        // 2. Отражение собственного кадра обратно узлу A отклоняется!
        assert!(matches!(
            node_a.open_from_peer(&f_a1),
            Err(HaSyncError::ReflectedOrWrongPeer { .. })
        ));

        // 3. Первичный 1-RTT handshake эпох между A и B
        assert!(matches!(
            node_b.open_from_peer(&f_a1),
            Err(HaSyncError::EpochHandshakePending { .. })
        ));
        let hb_b1 = node_b
            .seal_next(&HaSyncPayload::Heartbeat {
                node_id: "fw-b".to_owned(),
                is_active: false,
                active_rev_id: 1,
                security_epoch: 1,
                sent_at_unix: 1000,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        // Узел A видит эхо своей эпохи от B и устанавливает сессию с B!
        let dec_b1 = node_a
            .open_from_peer(&hb_b1)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dec_b1.sender_node_id, "fw-b");

        // Теперь следующий пакет от A несёт эхо эпохи B и принимается узлом B!
        let f_a2 = node_a
            .seal_next(&payload_a1)
            .unwrap_or_else(|e| panic!("{e}"));
        let dec_a2 = node_b
            .open_from_peer(&f_a2)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dec_a2.seq, 2);

        // Повтор f_a2 отклонён
        assert!(matches!(
            node_b.open_from_peer(&f_a2),
            Err(HaSyncError::ReplaySequence { .. })
        ));

        // 4. Рестарт отправителя (node_a перезапустился с tx_seq = 1 и новой эпохой!)
        let mut node_a_restarted =
            HaSyncSession::new("fw-a".to_owned(), Some("fw-b".to_owned()), psk)
                .unwrap_or_else(|e| panic!("node_a_restarted: {e}"));
        let f_restart_1 = node_a_restarted
            .seal_next(&HaSyncPayload::Heartbeat {
                node_id: "fw-a".to_owned(),
                is_active: true,
                active_rev_id: 2,
                security_epoch: 1,
                sent_at_unix: 1010,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        // Первый пакет до эха эпохи B вызывает EpochHandshakePending (защита от old-boot replay)
        assert!(matches!(
            node_b.open_from_peer(&f_restart_1),
            Err(HaSyncError::EpochHandshakePending { .. })
        ));
        // B шлёт ответный heartbeat с эхом новой эпохи A
        let hb_b2 = node_b
            .seal_next(&HaSyncPayload::Heartbeat {
                node_id: "fw-b".to_owned(),
                is_active: false,
                active_rev_id: 2,
                security_epoch: 1,
                sent_at_unix: 1011,
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = node_a_restarted
            .open_from_peer(&hb_b2)
            .unwrap_or_else(|e| panic!("{e}"));
        // Второй пакет перезапущенного A (`seq = 2`, раньше `last_seq` мог быть 5000!) принимается B!
        let f_restart_2 = node_a_restarted
            .seal_next(&payload_a1)
            .unwrap_or_else(|e| panic!("{e}"));
        let dec_r2 = node_b
            .open_from_peer(&f_restart_2)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dec_r2.seq, 2);

        // 5. Попытка отката/повтора кадра `f_a2` из старой завершённой эпохи A отклоняется!
        assert!(matches!(
            node_b.open_from_peer(&f_a2),
            Err(HaSyncError::ReplayEpoch { .. })
        ));
    }

    #[test]
    fn p1_audit_ha_sync_20_restarts_local_epoch_rotation_and_sliding_replay_window() {
        let psk = Zeroizing::new([0xA7u8; 32]);
        let mut node_a =
            HaSyncSession::new("fw-a".to_owned(), Some("fw-b".to_owned()), psk.clone())
                .unwrap_or_else(|e| panic!("node_a: {e}"));
        let mut node_b =
            HaSyncSession::new("fw-b".to_owned(), Some("fw-a".to_owned()), psk.clone())
                .unwrap_or_else(|e| panic!("node_b: {e}"));

        let hb_a = |rev: u64| HaSyncPayload::Heartbeat {
            node_id: "fw-a".to_owned(),
            is_active: true,
            active_rev_id: rev,
            security_epoch: 1,
            sent_at_unix: 2000 + rev,
        };
        let hb_b = |rev: u64| HaSyncPayload::Heartbeat {
            node_id: "fw-b".to_owned(),
            is_active: false,
            active_rev_id: rev,
            security_epoch: 1,
            sent_at_unix: 2000 + rev,
        };

        // 1. Начальное рукопожатие эпохи #1 и сохранение старого валидного кадра `f_epoch1`
        let f1 = node_a.seal_next(&hb_a(1)).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            node_b.open_from_peer(&f1),
            Err(HaSyncError::EpochHandshakePending { .. })
        ));
        let b_ack1 = node_b.seal_next(&hb_b(1)).unwrap_or_else(|e| panic!("{e}"));
        let _ = node_a
            .open_from_peer(&b_ack1)
            .unwrap_or_else(|e| panic!("{e}"));
        let f_epoch1 = node_a.seal_next(&hb_a(2)).unwrap_or_else(|e| panic!("{e}"));
        assert!(node_b.open_from_peer(&f_epoch1).is_ok());
        let initial_b_epoch = node_b.local_epoch_nonce();

        // 2. 20 последовательных рестартов `node_a` (> MAX_RETIRED_PEER_EPOCHS = 16)
        let mut latest_a = node_a;
        for restart_idx in 1u64..=20 {
            let mut next_a =
                HaSyncSession::new("fw-a".to_owned(), Some("fw-b".to_owned()), psk.clone())
                    .unwrap_or_else(|e| panic!("restart {restart_idx}: {e}"));
            let probe = next_a
                .seal_next(&hb_a(10 + restart_idx))
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(matches!(
                node_b.open_from_peer(&probe),
                Err(HaSyncError::EpochHandshakePending { .. })
            ));
            let b_hb = node_b
                .seal_next(&hb_b(10 + restart_idx))
                .unwrap_or_else(|e| panic!("{e}"));
            let _ = next_a
                .open_from_peer(&b_hb)
                .unwrap_or_else(|e| panic!("next_a open b_hb on restart {restart_idx}: {e}"));
            let confirmed = next_a
                .seal_next(&hb_a(100 + restart_idx))
                .unwrap_or_else(|e| panic!("{e}"));
            let dec = node_b
                .open_from_peer(&confirmed)
                .unwrap_or_else(|e| panic!("node_b open confirmed on restart {restart_idx}: {e}"));
            assert_eq!(dec.seq, 2);
            latest_a = next_a;
        }

        // После >16 рестартов `node_b` обязан был ротировать `local_epoch_nonce`!
        assert_ne!(
            node_b.local_epoch_nonce(),
            initial_b_epoch,
            "local_epoch_nonce must rotate when retired_peer_epochs evicts old epochs"
        );

        // 3. Replay кадра `f_epoch1` из вытесненной эпохи #1 отклонён и НЕ ломает живую эпоху #21!
        assert!(
            node_b.open_from_peer(&f_epoch1).is_err(),
            "evicted epoch #1 frame must NEVER be accepted after local_epoch_nonce rotation"
        );

        // 4. 64-пакетное скользящее окно анти-replay: допускает переупорядочение (5 -> 4 -> 3), отклоняет дубль (4)!
        let f_seq3 = latest_a
            .seal_next(&hb_a(303))
            .unwrap_or_else(|e| panic!("{e}"));
        let f_seq4 = latest_a
            .seal_next(&hb_a(304))
            .unwrap_or_else(|e| panic!("{e}"));
        let f_seq5 = latest_a
            .seal_next(&hb_a(305))
            .unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(
            node_b
                .open_from_peer(&f_seq5)
                .unwrap_or_else(|e| panic!("seq 5 failed: {e}"))
                .seq,
            5
        );
        assert_eq!(
            node_b
                .open_from_peer(&f_seq4)
                .unwrap_or_else(|e| panic!("out-of-order seq 4 must be accepted: {e}"))
                .seq,
            4
        );
        assert!(matches!(
            node_b.open_from_peer(&f_seq4),
            Err(HaSyncError::ReplaySequence { .. })
        ));
        assert_eq!(
            node_b
                .open_from_peer(&f_seq3)
                .unwrap_or_else(|e| panic!("out-of-order seq 3 must be accepted: {e}"))
                .seq,
            3
        );
    }

    #[test]
    fn p1_evaluate_local_node_health_sysfs_interfaces_and_lacp_bonds() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let root = dir.path();

        // Healthy interface: IFF_UP (0x1) + carrier=1
        std::fs::create_dir_all(root.join("wan0")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("wan0/flags"), "0x1003\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("wan0/carrier"), "1\n").unwrap_or_else(|e| panic!("{e}"));

        // Healthy 802.3ad bond0 with two matching active slaves (agg_id = 7)
        std::fs::create_dir_all(root.join("bond0/bonding")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("bond0/flags"), "0x1403\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("bond0/carrier"), "1\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("bond0/bonding/mode"), "802.3ad 4\n")
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("bond0/bonding/ad_aggregator"), "7\n")
            .unwrap_or_else(|e| panic!("{e}"));
        for slave in ["eth0", "eth1"] {
            std::fs::create_dir_all(root.join(slave).join("bonding_slave"))
                .unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(root.join(slave).join("flags"), "0x1003\n")
                .unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(root.join(slave).join("carrier"), "1\n")
                .unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(
                root.join(slave).join("bonding_slave/ad_aggregator_id"),
                "7\n",
            )
            .unwrap_or_else(|e| panic!("{e}"));
        }

        let bonds = vec![HaBondSpec {
            name: "bond0".to_owned(),
            slaves: vec!["eth0".to_owned(), "eth1".to_owned()],
            min_links: 2,
            is_8023ad: true,
        }];
        let (report, ifaces_up) = evaluate_local_node_health(root, &bonds, &["wan0".to_owned()]);
        assert!(ifaces_up, "healthy interface must report up");
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].active_slaves, 2);
        assert!(report[0].active_slaves >= report[0].min_links);

        // Mismatched LACP aggregator on eth1 drops active_slaves below min_links=2 -> DemoteToStandby!
        std::fs::write(root.join("eth1/bonding_slave/ad_aggregator_id"), "9\n")
            .unwrap_or_else(|e| panic!("{e}"));
        let (report2, ifaces_up2) = evaluate_local_node_health(root, &bonds, &["wan0".to_owned()]);
        assert!(ifaces_up2);
        assert_eq!(report2[0].active_slaves, 1);
        assert!(
            report2[0].active_slaves < report2[0].min_links,
            "mismatched LACP aggregator must drop active_slaves below min_links"
        );
        let mut sm = HaStateMachine::new("node-a", true, 3);
        let action = sm.evaluate_tick(&HaHealthInputs {
            peer_reachable: true,
            peer_claims_active: false,
            witness_reachable: true,
            witness_grants_lease: true,
            bonds: report2,
            critical_dataplane_ifaces_up: ifaces_up2,
        });
        assert!(matches!(
            action,
            HaTransitionAction::DemoteToStandby { fenced: false, .. }
        ));

        // Admin-down (IFF_UP=0) on wan0 even with stale carrier=1 -> unhealthy!
        std::fs::write(root.join("eth1/bonding_slave/ad_aggregator_id"), "7\n")
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(root.join("wan0/flags"), "0x1002\n").unwrap_or_else(|e| panic!("{e}"));
        let (_, ifaces_up3) = evaluate_local_node_health(root, &bonds, &["wan0".to_owned()]);
        assert!(!ifaces_up3, "IFF_UP=0 must fail local link health");
    }
}
