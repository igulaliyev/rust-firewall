//! Типизированные `Zero-Shell` адаптеры системных служб `P1 Enterprise`:
//! - `BIRD 2` (`/run/bird/bird.ctl`, `BGP`/`OSPF`/`BFD`/`RPKI-RTR`/`RTBH`);
//! - `WireGuard + Rosenpass` (`Zeroizing` постквантовый PSK -> `WG_CMD_SET_DEVICE`);
//! - `strongSwan` (бинарный протокол `VICI` `/run/charon.vici`, `XFRM if_id`);
//! - `Kea DHCP` (JSON-RPC UDS, защита от `DHCP Starvation` и `Option 55`);
//! - `Multi-WAN SLA Prober` (`SO_BINDTODEVICE` + `SO_MARK`, `flush_states_on_down` / `recover`).

use core::fmt;

pub mod bird2;
pub mod dhcp_snooper;
pub mod kea_ctrl;
pub mod mstpd;
pub mod strongswan_vici;
pub mod wan_prober;
pub mod wireguard_rosenpass;

pub use bird2::{
    Bird2ControlClient, Bird2Reply, filter_flowspec_rx_with_policy_guard,
    filter_rtbh_with_policy_guard, render_bird2_config,
};
pub use dhcp_snooper::{
    BindingSource, BindingSyncDiff, BridgeBindingTable, BridgeDaiBinding, MAX_BRIDGE_DAI_BINDINGS,
    parse_dhcpv4_ack_frame, parse_dhcpv6_reply_frame,
};
pub use kea_ctrl::{DhcpLeaseRecord, KeaControlClient, build_kea4_hardening_limits};
pub use mstpd::{MstpdCommand, MstpdControlClient, build_mstpd_commands};
pub use strongswan_vici::{
    IpsecXfrmConnSpec, StrongSwanViciClient, ViciSectionItem, build_xfrm_load_conn_items,
    decode_vici_flat_kv, encode_vici_items,
};
pub use wan_prober::{
    GatewayHealthStatus, MAX_WAN_TIMELINE_BYTES, MultiWanHealthTracker, ProbeSample,
    WanTransitionAction, open_isolated_wan_probe_socket,
};
pub use wireguard_rosenpass::{build_wg_netlink_spec, decode_wg_key_b64, read_rosenpass_psk};

#[derive(Debug)]
pub enum ServiceError {
    Io(std::io::Error),
    InvalidConfig(String),
    Protocol(String),
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "ошибка ввода-вывода службы: {e}"),
            Self::InvalidConfig(m) => write!(f, "некорректная конфигурация службы: {m}"),
            Self::Protocol(m) => write!(f, "ошибка протокола управления службой: {m}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<std::io::Error> for ServiceError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::net::UnixListener;
    use std::thread;

    use firewall_config::{
        AddressFamily, BfdProfileConfig, BgpAuthConfig, BgpAuthMode, BgpConfig, BgpHaStandbyMode,
        BgpMaxPrefixConfig, BgpNeighborConfig, BgpRole, BogonsFilterMode, DynamicRoutingConfig,
        FailbackPolicy, FlushStatesMode, GatewayGroupConfig, GatewayGroupMemberConfig,
        GatewayGroupMode, GatewayHealthCheckConfig, InterfaceConfig, InterfaceKind,
        MaxPrefixAction, MultiWanRoutingConfig, PrefixListConfig, PrefixListEntryConfig,
        RpkiConfig, RpkiValidatorConfig, WanGatewayConfig, ZoneConfig, ZoneRole, empty_test_config,
    };
    use ipnet::IpNet;
    use policy_ir::{CompileContext, compile_policy};

    use super::*;

    fn net(s: &str) -> IpNet {
        match s.parse() {
            Ok(n) => n,
            Err(e) => panic!("bad cidr {s}: {e}"),
        }
    }

    #[test]
    fn bird2_renders_tcp_ao_otc_rpki_standby_and_executes_two_phase_uds() {
        let mut cfg = empty_test_config("fw-edge-1", "cl-ent");
        cfg.cluster_shared.zones = vec![ZoneConfig {
            name: "wan".to_owned(),
            role: ZoneRole::External,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::Strict,
        }];
        cfg.node_local.interfaces = vec![InterfaceConfig {
            name: "wan0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("wan".to_owned()),
            node_addresses: vec![net("198.51.100.2/24")],
            ..Default::default()
        }];
        cfg.cluster_shared.ti_and_dns.never_block_allowlist = vec![net("203.0.113.10/32")];
        cfg.cluster_shared.dynamic_routing = Some(DynamicRoutingConfig {
            router_id: "10.255.0.1".to_owned(),
            ecmp_l4_hash: true,
            bfd_profiles: vec![BfdProfileConfig {
                name: "bfd-fast".to_owned(),
                min_tx_ms: 100,
                min_rx_ms: 100,
                detect_multiplier: 3,
                gtsm_ttl_255: true,
            }],
            rpki: RpkiConfig {
                enabled: true,
                rov_strict: true,
                stale_ttl_sec: 3600,
                validators: vec![RpkiValidatorConfig {
                    address: IpAddr::V4(Ipv4Addr::new(192, 168, 250, 50)),
                    port: 8282,
                    vrf: "vrf-mgmt".to_owned(),
                }],
            },
            prefix_lists: vec![
                PrefixListConfig {
                    name: "pl-in".to_owned(),
                    family: AddressFamily::Ipv4,
                    entries: vec![PrefixListEntryConfig {
                        seq: 10,
                        permit: true,
                        cidr: net("0.0.0.0/0"),
                    }],
                },
                PrefixListConfig {
                    name: "pl-out".to_owned(),
                    family: AddressFamily::Ipv4,
                    entries: vec![PrefixListEntryConfig {
                        seq: 10,
                        permit: true,
                        cidr: net("198.51.100.0/24"),
                    }],
                },
            ],
            bgp: BgpConfig {
                enabled: true,
                local_as: 65100,
                ebgp_requires_policy: true,
                graceful_restart: true,
                graceful_shutdown_drain_sec: 15,
                ha_standby_mode: BgpHaStandbyMode::DegradedAnnounce,
                neighbors: vec![BgpNeighborConfig {
                    id: "isp1".to_owned(),
                    peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    remote_as: 64501,
                    interface: "wan0".to_owned(),
                    bgp_role: Some(BgpRole::Customer),
                    gtsm_hops: 1,
                    auth: Some(BgpAuthConfig {
                        mode: BgpAuthMode::TcpAo,
                        key_ref: "secret:bgp-isp1".to_owned(),
                    }),
                    bfd_profile: Some("bfd-fast".to_owned()),
                    max_prefix: Some(BgpMaxPrefixConfig {
                        limit: 10_000,
                        warning_percent: 80,
                        action: MaxPrefixAction::Restart,
                    }),
                    import_policy: Some("pl-in".to_owned()),
                    export_policy: Some("pl-out".to_owned()),
                    rtbh_community: Some("64501:666".to_owned()),
                    flowspec_tx: true,
                    flowspec_rx: true,
                }],
                rtbh_prefixes: vec![net("192.0.2.77/32")],
            },
            ospf: Default::default(),
            allowed_tenant_vrfs: vec![],
        });

        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(v) => v,
            Err(e) => panic!("compile_policy failed: {e:?}"),
        };
        let mut secrets = BTreeMap::new();
        secrets.insert("secret:bgp-isp1".to_owned(), "super-ao-secret".to_owned());

        let active_conf = match render_bird2_config(&ir, false, &secrets) {
            Ok(c) => c,
            Err(e) => panic!("render active: {e}"),
        };
        assert!(active_conf.contains("authentication ao;"));
        assert!(active_conf.contains("algorithm hmac sha256"));
        assert!(active_conf.contains("local role customer;"));
        assert!(active_conf.contains("ttl security on;"));
        assert!(active_conf.contains("vrf \"vrf-mgmt\";"));
        assert!(active_conf.contains("roa_check(rpki_roa4"));
        assert!(active_conf.contains("import limit 10000 action restart;"));

        let standby_conf = match render_bird2_config(&ir, true, &secrets) {
            Ok(c) => c,
            Err(e) => panic!("render standby: {e}"),
        };
        assert!(standby_conf.contains("bgp_community.add((65535, 0))"));
        assert!(standby_conf.contains("bgp_path.prepend(65100)"));

        // Отсутствующий секрет BGP или инъекция кавычек обязаны отклоняться!
        assert!(render_bird2_config(&ir, false, &BTreeMap::new()).is_err());
        let mut injected = BTreeMap::new();
        injected.insert("secret:bgp-isp1".to_owned(), "bad\"inject;".to_owned());
        assert!(render_bird2_config(&ir, false, &injected).is_err());

        // Проверяем двухфазный UDS-протокол `bird.ctl` против локального mock-сервера
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let sock_path = dir.path().join("bird.ctl");
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => panic!("bind bird mock: {e}"),
        };
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let _ = s.write_all(b"0001 BIRD 2.17 ready.\n");
                    let mut r = BufReader::new(match s.try_clone() {
                        Ok(c) => c,
                        Err(_) => return,
                    });
                    let mut cmd = String::new();
                    let _ = r.read_line(&mut cmd);
                    if cmd.starts_with("configure check") {
                        let _ = s.write_all(b"0020 Configuration OK\n");
                    } else if cmd.starts_with("configure ") {
                        let _ = s.write_all(b"0003 Reconfigured\n");
                    }
                }
            }
        });

        let client = Bird2ControlClient::new(&sock_path);
        let reply = match client.configure_two_phase(&dir.path().join("bird.conf")) {
            Ok(r) => r,
            Err(e) => panic!("two-phase bird.ctl failed: {e}"),
        };
        assert_eq!(reply.code, 3);
        let _ = srv.join();
    }

    #[test]
    fn vici_and_kea_uds_clients_and_multiwan_recover_flush_backup_marks() {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };

        // 1. VICI mock server
        let vici_path = dir.path().join("charon.vici");
        let vici_listener = match UnixListener::bind(&vici_path) {
            Ok(l) => l,
            Err(e) => panic!("vici bind: {e}"),
        };
        let vici_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = vici_listener.accept() {
                let mut lbuf = [0u8; 4];
                let _ = s.read_exact(&mut lbuf);
                let len = u32::from_be_bytes(lbuf) as usize;
                let mut req = vec![0u8; len];
                let _ = s.read_exact(&mut req);
                let mut resp = vec![strongswan_vici::VICI_PKT_CMD_RESPONSE];
                let _ = encode_vici_items(
                    &[ViciSectionItem::KeyValue(
                        "success".to_owned(),
                        b"yes".to_vec(),
                    )],
                    &mut resp,
                );
                let rlen = u32::try_from(resp.len()).unwrap_or(0);
                let _ = s.write_all(&rlen.to_be_bytes());
                let _ = s.write_all(&resp);
            }
        });
        let vici = StrongSwanViciClient::new(&vici_path);
        let res = vici.load_xfrm_conn(&IpsecXfrmConnSpec {
            name: "s2s-dc".to_owned(),
            if_id: 42,
            local_addrs: vec!["198.51.100.4".to_owned()],
            remote_addrs: vec!["203.0.113.10".to_owned()],
            local_ts: vec!["10.100.0.0/24".to_owned()],
            remote_ts: vec!["10.200.0.0/24".to_owned()],
            esp_proposals: "aes256gcm16-x25519".to_owned(),
            ike_proposals: "aes256gcm16-prfsha384-x25519".to_owned(),
        });
        assert!(res.is_ok());
        let _ = vici_srv.join();

        // 2. Kea mock server
        let kea_path = dir.path().join("kea4.sock");
        let kea_listener = match UnixListener::bind(&kea_path) {
            Ok(l) => l,
            Err(e) => panic!("kea bind: {e}"),
        };
        let kea_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = kea_listener.accept() {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                let reply = br#"{"result":0,"arguments":{"leases":[{"ip-address":"10.100.0.55","hw-address":"52:54:00:aa:bb:cc","hostname":"ws-01","subnet-id":1,"valid-lft":3600,"option55":"1,3,6,15"}]}}"#;
                let _ = s.write_all(reply);
            }
        });
        let kea = KeaControlClient::new(&kea_path);
        let leases = match kea.list_leases4() {
            Ok(l) => l,
            Err(e) => panic!("kea leases failed: {e}"),
        };
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].option55_fingerprint.as_deref(), Some("1,3,6,15"));
        let _ = kea_srv.join();

        // 3. Multi-WAN SLA tracker: при recover первичного WAN (mark=1) сбрасывается UDP-трафик резервного (mark=2)!
        let routing = MultiWanRoutingConfig {
            gateways: vec![
                WanGatewayConfig {
                    id: "gw-isp1".to_owned(),
                    interface: "wan0".to_owned(),
                    family: AddressFamily::Ipv4,
                    nexthop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                    table_id: 101,
                    mark_id: 1,
                    health_check: GatewayHealthCheckConfig {
                        down_threshold: 2,
                        up_threshold: 2,
                        flush_states_on_down: FlushStatesMode::All,
                        flush_states_on_recover: FlushStatesMode::Udp,
                        ..Default::default()
                    },
                },
                WanGatewayConfig {
                    id: "gw-isp2".to_owned(),
                    interface: "wan1".to_owned(),
                    family: AddressFamily::Ipv4,
                    nexthop: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                    table_id: 102,
                    mark_id: 2,
                    health_check: GatewayHealthCheckConfig::default(),
                },
            ],
            gateway_groups: vec![GatewayGroupConfig {
                id: "grp-inet".to_owned(),
                mode: GatewayGroupMode::Failover,
                failback: FailbackPolicy::Auto,
                sticky: Default::default(),
                members: vec![
                    GatewayGroupMemberConfig {
                        gateway: "gw-isp1".to_owned(),
                        tier: 1,
                        weight: 50,
                    },
                    GatewayGroupMemberConfig {
                        gateway: "gw-isp2".to_owned(),
                        tier: 2,
                        weight: 50,
                    },
                ],
                on_all_down: Default::default(),
                allow_cross_zone_failover: false,
            }],
            pbr_rules: vec![],
        };
        let mut tracker = MultiWanHealthTracker::new(&routing);
        assert!(
            tracker
                .record_probe("gw-isp1", false, None, 1000)
                .is_empty()
        );
        let down_actions = tracker.record_probe("gw-isp1", false, None, 1001);
        assert!(down_actions.iter().any(|a| matches!(
            a,
            WanTransitionAction::SetTableBlackhole { table_id: 101, .. }
        )));
        assert!(down_actions.iter().any(|a| matches!(
            a,
            WanTransitionAction::FlushConntrackByWanMark {
                target_mark_id: 1,
                only_l4_proto: None,
                ..
            }
        )));
        assert!(tracker.down_marks().contains(&1));

        assert!(
            tracker
                .record_probe("gw-isp1", true, Some(5000), 1010)
                .is_empty()
        );
        let rec_actions = tracker.record_probe("gw-isp1", true, Some(4800), 1011);
        // Обязательно сброс UDP (proto=17) с РЕЗЕРВНОГО шлюза mark_id=2 (а не 1)!
        assert!(rec_actions.iter().any(|a| matches!(
            a,
            WanTransitionAction::FlushConntrackByWanMark {
                target_mark_id: 2,
                only_l4_proto: Some(17),
                ..
            }
        )));
    }

    #[test]
    fn p2_mstpd_uds_dhcp_snooper_dual_source_and_flowspec_rx_guard() {
        // 1. mstpd Zero-Shell UDS клиент
        let profile = firewall_config::BridgeProfileConfig {
            bridge: "br0".to_owned(),
            ports: vec![firewall_config::BridgePortSecurityConfig {
                name: "eth1".to_owned(),
                bpdu_guard: true,
                root_guard: true,
                loop_guard: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let cmds = match build_mstpd_commands(&profile) {
            Ok(c) => c,
            Err(e) => panic!("build_mstpd_commands failed: {e}"),
        };
        assert!(cmds.iter().any(|c| c.verb == "setforcevers"));
        assert!(cmds.iter().any(|c| c.verb == "setportbpduguard"));
        assert!(cmds.iter().any(|c| c.verb == "setportrestrrole"));

        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => panic!("tempdir: {e}"),
        };
        let sock_path = dir.path().join("mstpd.sock");
        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => panic!("bind mstpd mock: {e}"),
        };
        let expected_cmds = cmds.len();
        let handle = thread::spawn(move || {
            for _ in 0..expected_cmds {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut r = BufReader::new(match s.try_clone() {
                        Ok(c) => c,
                        Err(_) => return,
                    });
                    let mut line = String::new();
                    let _ = r.read_line(&mut line);
                    let _ = s.write_all(b"OK\n");
                }
            }
        });
        let mclient = MstpdControlClient::new(&sock_path);
        assert_eq!(
            mclient.apply_bridge_profile(&profile).ok(),
            Some(expected_cmds)
        );
        let _ = handle.join();

        // 2. Двойной источник DAI: Kea UDS + пассивный разбор DHCPv4 ACK с trusted_dhcp
        let mut table = BridgeBindingTable::new();
        let kea_diff = table.ingest_kea_leases(
            "eth1",
            &[DhcpLeaseRecord {
                ip_address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)),
                hw_address: "52:54:00:01:02:03".to_owned(),
                hostname: String::new(),
                subnet_id: 1,
                valid_lft_sec: 1000,
                option55_fingerprint: None,
            }],
            1000,
        );
        assert_eq!(kea_diff.added_v4.len(), 1);

        // Собираем эталонный Ethernet + IPv4 + UDP (67->68) + DHCPv4 ACK кадр
        let mut bootp = vec![0u8; 252];
        bootp[0] = 2; // BOOTREPLY
        bootp[1] = 1; // Ethernet
        bootp[2] = 6; // hlen
        bootp[16..20].copy_from_slice(&[10, 10, 0, 44]); // yiaddr
        bootp[28..34].copy_from_slice(&[0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]); // chaddr
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        bootp[240..243].copy_from_slice(&[53, 1, 5]); // DHCPACK
        bootp[243..249].copy_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]); // lease 3600s
        bootp[249] = 255; // end

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]); // dst mac
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // src mac
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let ip_len = u16::try_from(20 + 8 + bootp.len()).unwrap_or(280);
        let mut ip_hdr = [
            0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0, 10, 10, 0, 1, 10, 10, 0, 44,
        ];
        ip_hdr[2..4].copy_from_slice(&ip_len.to_be_bytes());
        frame.extend_from_slice(&ip_hdr);
        frame.extend_from_slice(&67u16.to_be_bytes());
        frame.extend_from_slice(&68u16.to_be_bytes());
        frame.extend_from_slice(&u16::try_from(8 + bootp.len()).unwrap_or(260).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&bootp);

        let snoop_diff = table.ingest_trusted_dhcp_frame("eth1", &frame, 1000);
        assert!(snoop_diff.is_some());
        assert!(table.contains(
            "eth1",
            [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc],
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 44)),
        ));
        let pruned = table.prune_expired(5000);
        assert_eq!(pruned.removed_v4.len(), 2);

        // 3. Policy Guard для BGP FlowSpec RX (`ROUTE-03`)
        let (ok_fs, blk_fs) = filter_flowspec_rx_with_policy_guard(
            &[
                firewall_config::FlowSpecRuleConfig {
                    id: "fs-good".to_owned(),
                    family: AddressFamily::Ipv4,
                    src_prefix: None,
                    dst_prefix: net("198.51.100.77/32"),
                    protocol: Some(firewall_config::L4Proto::Udp),
                    dst_port: Some(53),
                    action: firewall_config::FlowSpecAction::Drop,
                },
                firewall_config::FlowSpecRuleConfig {
                    id: "fs-never-block".to_owned(),
                    family: AddressFamily::Ipv4,
                    src_prefix: None,
                    dst_prefix: net("203.0.113.10/32"),
                    protocol: None,
                    dst_port: None,
                    action: firewall_config::FlowSpecAction::Drop,
                },
                firewall_config::FlowSpecRuleConfig {
                    id: "fs-too-broad".to_owned(),
                    family: AddressFamily::Ipv4,
                    src_prefix: None,
                    dst_prefix: net("198.51.0.0/16"),
                    protocol: None,
                    dst_port: None,
                    action: firewall_config::FlowSpecAction::Drop,
                },
            ],
            &[net("203.0.113.10/32")],
            &[net("192.168.250.0/24")],
        );
        assert_eq!(ok_fs.len(), 1);
        assert_eq!(blk_fs.len(), 2);
    }
}
