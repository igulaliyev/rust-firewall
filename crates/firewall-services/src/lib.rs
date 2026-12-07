//! Типизированные `Zero-Shell` адаптеры системных служб `P1 Enterprise`:
//! - `BIRD 2` (`/run/bird/bird.ctl`, `BGP`/`OSPF`/`BFD`/`RPKI-RTR`/`RTBH`);
//! - `WireGuard + Rosenpass` (`Zeroizing` постквантовый PSK -> `WG_CMD_SET_DEVICE`);
//! - `strongSwan` (бинарный протокол `VICI` `/run/charon.vici`, `XFRM if_id`);
//! - `Kea DHCP` (JSON-RPC UDS, защита от `DHCP Starvation` и `Option 55`);
//! - `Multi-WAN SLA Prober` (`SO_BINDTODEVICE` + `SO_MARK`, `flush_states_on_down` / `recover`).

use core::fmt;

pub mod bird2;
pub mod chrony;
pub mod dhcp4_client;
pub mod dhcp_relay;
pub mod dhcp_snooper;
pub mod ipv6_ra;
pub mod kea_ctrl;
pub mod mstpd;
pub mod strongswan_vici;
pub mod wan_prober;
pub mod wireguard_rosenpass;

pub use bird2::{
    Bird2ControlClient, Bird2Reply, BirdLookingGlassQuery, filter_flowspec_rx_with_policy_guard,
    filter_rtbh_with_policy_guard, render_bird2_config,
};
pub use chrony::render_chrony_nts_config;
pub use dhcp4_client::{
    Dhcp4Lease, Dhcp4MsgType, ParsedDhcp4Reply, build_dhcp4_discover, build_dhcp4_release,
    build_dhcp4_request_renewing, build_dhcp4_request_selecting, parse_dhcp4_reply,
};
pub use dhcp_relay::{
    extract_dhcpv4_giaddr, inject_dhcpv4_option82, is_valid_dhcpv4_packet, strip_dhcpv4_option82,
};
pub use dhcp_snooper::{
    BindingSource, BindingSyncDiff, BridgeBindingTable, BridgeDaiBinding, MAX_BRIDGE_DAI_BINDINGS,
    parse_dhcpv4_ack_frame, parse_dhcpv6_reply_frame,
};
pub use dhcp4_client::{
    Dhcp4Lease, Dhcp4MsgType, ParsedDhcp4Reply, build_dhcp4_discover, build_dhcp4_release,
    build_dhcp4_request_renewing, build_dhcp4_request_selecting, parse_dhcp4_reply,
};
pub use ipv6_ra::{build_icmpv6_ra_packet, render_radvd_config};
pub use kea_ctrl::{
    DhcpLeaseRecord, KeaControlClient, build_kea_dhcp4_server_config,
    build_kea_dhcp6_server_config, build_kea4_hardening_limits,
};
pub use mstpd::{MstpdCommand, MstpdControlClient, build_mstpd_commands};
pub use strongswan_vici::{
    IpsecChildSaRuntimeStatus, IpsecSaRuntimeStatus, IpsecXfrmConnSpec, StrongSwanViciClient,
    ViciSectionItem, build_xfrm_load_conn_items, decode_vici_flat_kv, decode_vici_tree,
    encode_vici_items,
};
pub use wan_prober::{
    GatewayHealthStatus, MAX_WAN_TIMELINE_BYTES, MultiWanHealthTracker, ProbeSample,
    WanGatewayRuntimeStatus, WanTransitionAction, open_isolated_wan_probe_socket,
    probe_wan_icmp_isolated,
};
pub use wireguard_rosenpass::{
    build_wg_netlink_spec, build_wg_psk_rotation_spec, decode_wg_key_b64, read_rosenpass_psk,
    render_rosenpass_config,
};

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
                        ge: None,
                        le: None,
                    }],
                },
                PrefixListConfig {
                    name: "pl-out".to_owned(),
                    family: AddressFamily::Ipv4,
                    entries: vec![PrefixListEntryConfig {
                        seq: 10,
                        permit: true,
                        cidr: net("198.51.100.0/24"),
                        ge: None,
                        le: None,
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
                    enabled: true,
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
                    description: Some("Кириллический провайдер ISP-1 основной канал связи резервный магистральный".to_owned()),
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
        assert!(active_conf.contains("if net ~ [ 0.0.0.0/0+ ] then return true;"));
        assert!(active_conf.contains("if net ~ [ 198.51.100.0/24+ ] then return true;"));
        assert!(active_conf.contains("description \"Кириллический провайдер ISP-1"));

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

    #[test]
    fn p1_rosenpass_fail_closed_and_strict_base64_and_bird_utf8_safety() {
        use firewall_config::{WireguardConfig, WireguardPeerConfig};
        use zeroize::Zeroizing;

        // 1. Fail-closed: при `rosenpass_enabled = true` отсутствие PSK или нулевой PSK обязаны вернуть ошибку!
        let valid_pub = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let wg_cfg = WireguardConfig {
            listen_port: 51820,
            fwmark: 100,
            rosenpass_enabled: true,
            peers: vec![WireguardPeerConfig {
                public_key_b64: valid_pub.to_owned(),
                endpoint: Some("198.51.100.2:51820".to_owned()),
                allowed_ips: vec![net("10.200.0.0/24")],
                persistent_keepalive_sec: 25,
                rosenpass_peer_id: Some("peer-pq-1".to_owned()),
            }],
            ..Default::default()
        };
        assert!(build_wg_netlink_spec("wg0", &wg_cfg, None, &BTreeMap::new()).is_err());

        let mut zero_psks = BTreeMap::new();
        zero_psks.insert("peer-pq-1".to_owned(), Zeroizing::new([0u8; 32]));
        assert!(build_wg_netlink_spec("wg0", &wg_cfg, None, &zero_psks).is_err());

        let mut ok_psks = BTreeMap::new();
        ok_psks.insert("peer-pq-1".to_owned(), Zeroizing::new([0x42u8; 32]));
        let spec = build_wg_netlink_spec("wg0", &wg_cfg, None, &ok_psks)
            .unwrap_or_else(|e| panic!("valid rosenpass spec failed: {e}"));
        assert_eq!(spec.peers[0].preshared_key, Some([0x42u8; 32]));

        // 2. Ранний '=' в base64-ключе и ненулевые биты дополнения обязаны отклоняться!
        let early_pad = "AAA=AAA=AAA=AAA=AAA=AAA=AAA=AAA=AAA=AAA=AAA=";
        assert!(decode_wg_key_b64(early_pad).is_err());
        let non_canonical_pad = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF=";
        assert!(decode_wg_key_b64(non_canonical_pad).is_err());
        assert!(decode_wg_key_b64(valid_pub).is_ok());

        // 3. Кириллический ответ bird.ctl не вызывает UTF-8 panic в read_bird_response
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("bird-utf8.ctl");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all("AТестовая-строка\n0001 BIRD ready\n".as_bytes());
                let mut r = BufReader::new(s.try_clone().unwrap_or_else(|e| panic!("{e}")));
                let mut cmd = String::new();
                let _ = r.read_line(&mut cmd);
                let _ = s.write_all("0000 ОК\n".as_bytes());
            }
        });
        let reply = Bird2ControlClient::new(&sock_path)
            .execute_command("show status")
            .unwrap_or_else(|e| panic!("utf8 bird ctl failed: {e}"));
        assert_eq!(reply.code, 0);
        let _ = srv.join();
    }

    #[test]
    fn p1_p2_chrony_ipv6_ra_dhcp_relay_wg_psk_rotation_and_wan_snapshot() {
        use firewall_config::{NtpConfig, NtpServerConfig, WireguardConfig, WireguardPeerConfig};
        use zeroize::Zeroizing;

        // 1. Chrony + NTS config renderer
        let ntp = NtpConfig {
            enabled: true,
            vrf: "vrf-mgmt".to_owned(),
            servers: vec![NtpServerConfig {
                address: "time.cloudflare.com".to_owned(),
                nts: true,
                iburst: true,
            }],
        };
        let chrony = render_chrony_nts_config(&ntp);
        assert!(chrony.contains("binddevice vrf-mgmt"));
        assert!(chrony.contains("server time.cloudflare.com iburst nts"));

        // 2. IPv6 RA packet & radvd config (Active vs Standby lifetime 0)
        let pfx: ipnet::Ipv6Net = "2001:db8:10::/64".parse().unwrap_or_else(|e| panic!("{e}"));
        let ra = build_icmpv6_ra_packet(&[pfx], 1500, 1800);
        assert_eq!(ra[0], 134); // ICMPv6 RA
        assert_eq!(u16::from_be_bytes([ra[6], ra[7]]), 1800);
        assert!(ra.len() >= 16 + 8 + 32);

        let mut cfg = empty_test_config("fw-ra-1", "cl-ra");
        cfg.cluster_shared.zones = vec![ZoneConfig {
            name: "lan".to_owned(),
            role: ZoneRole::Internal,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::default(),
        }];
        cfg.node_local.interfaces = vec![InterfaceConfig {
            name: "lan0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("lan".to_owned()),
            node_addresses: vec![net("2001:db8:10::1/64")],
            ipv6_ra_server: true,
            mtu: 1500,
            ..Default::default()
        }];
        let ir = compile_policy(&cfg, &CompileContext::default())
            .unwrap_or_else(|e| panic!("compile_policy: {e:?}"));
        let radvd_active = render_radvd_config(&ir.network, false);
        assert!(radvd_active.contains("AdvDefaultLifetime 1800;"));
        let radvd_standby = render_radvd_config(&ir.network, true);
        assert!(radvd_standby.contains("AdvDefaultLifetime 0;"));

        // 3. DHCPv4 Option 82 inject & strip
        let mut req = vec![0u8; 244];
        req[0] = 1; // BOOTREQUEST
        req[236..240].copy_from_slice(&[99, 130, 83, 99]);
        req[240] = 53;
        req[241] = 1;
        req[242] = 1; // DHCPDISCOVER
        req[243] = 255;
        let relayed = inject_dhcpv4_option82(&req, Ipv4Addr::new(10, 10, 0, 1), Some(b"fw:lan0"))
            .unwrap_or_else(|| panic!("inject opt82 failed"));
        assert_eq!(relayed[3], 1); // hops incremented
        assert_eq!(
            extract_dhcpv4_giaddr(&relayed),
            Some(Ipv4Addr::new(10, 10, 0, 1))
        );
        assert!(relayed.windows(7).any(|w| w == b"fw:lan0"));

        let mut reply = relayed;
        reply[0] = 2; // BOOTREPLY
        let stripped =
            strip_dhcpv4_option82(&reply).unwrap_or_else(|| panic!("strip opt82 failed"));
        assert!(!stripped.windows(7).any(|w| w == b"fw:lan0"));

        // 4. Rosenpass in-place PSK rotation (`replace_peers == false`)
        let wg_cfg = WireguardConfig {
            listen_port: 51820,
            fwmark: 100,
            rosenpass_enabled: true,
            peers: vec![WireguardPeerConfig {
                public_key_b64: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned(),
                endpoint: Some("198.51.100.2:51820".to_owned()),
                allowed_ips: vec![net("10.200.0.0/24")],
                persistent_keepalive_sec: 25,
                rosenpass_peer_id: Some("peer-pq-1".to_owned()),
            }],
            ..Default::default()
        };
        let rot = build_wg_psk_rotation_spec(
            "wg0",
            &[(
                wg_cfg.peers[0].public_key_b64.clone(),
                Zeroizing::new([0x77u8; 32]),
            )],
        )
        .unwrap_or_else(|e| panic!("psk rotation spec: {e}"));
        assert!(
            !rot.replace_peers,
            "PSK rotation must update in-place without replace_peers"
        );
        assert_eq!(rot.peers[0].preshared_key, Some([0x77u8; 32]));
        let rp_toml = render_rosenpass_config("wg0", &wg_cfg);
        assert!(rp_toml.contains("peer-pq-1.psk"));

        // 5. MultiWanHealthTracker::snapshot
        let routing = MultiWanRoutingConfig {
            gateways: vec![WanGatewayConfig {
                id: "wan1".to_owned(),
                interface: "wan0".to_owned(),
                family: AddressFamily::Ipv4,
                nexthop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                table_id: 101,
                mark_id: 1,
                health_check: GatewayHealthCheckConfig {
                    targets: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                    interval_ms: 1000,
                    down_threshold: 2,
                    up_threshold: 1,
                    flush_states_on_down: FlushStatesMode::Udp,
                    flush_states_on_recover: FlushStatesMode::Udp,
                    ..Default::default()
                },
            }],
            gateway_groups: vec![],
            pbr_rules: vec![],
        };
        let mut tracker = MultiWanHealthTracker::new(&routing);
        let _ = tracker.record_probe("wan1", true, Some(4200), 1_750_000_000);
        let snap = tracker.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].id, "wan1");
        assert_eq!(snap[0].last_rtt_us, Some(4200));
        assert_eq!(snap[0].status, GatewayHealthStatus::Up);
    }

    #[test]
    fn strongswan_vici_list_sas_event_stream_roundtrip_works() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let sock_path = dir.path().join("charon.vici");
        let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| panic!("bind: {e}"));

        let srv = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let read_pkt = |s: &mut std::os::unix::net::UnixStream| -> Option<Vec<u8>> {
                let mut lb = [0u8; 4];
                s.read_exact(&mut lb).ok()?;
                let n = usize::try_from(u32::from_be_bytes(lb)).ok()?;
                let mut buf = vec![0u8; n];
                s.read_exact(&mut buf).ok()?;
                Some(buf)
            };
            let write_pkt = |s: &mut std::os::unix::net::UnixStream, payload: &[u8]| {
                let len = u32::try_from(payload.len()).unwrap_or(0);
                let _ = s.write_all(&len.to_be_bytes());
                let _ = s.write_all(payload);
                let _ = s.flush();
            };

            // 1. EVENT_REGISTER "list-sa" -> EVENT_CONFIRM
            let reg = read_pkt(&mut stream).unwrap_or_default();
            assert_eq!(
                reg.first().copied(),
                Some(strongswan_vici::VICI_PKT_EVENT_REGISTER)
            );
            write_pkt(&mut stream, &[strongswan_vici::VICI_PKT_EVENT_CONFIRM]);

            // 2. CMD_REQUEST "list-sas" -> EVENT "list-sa" + CMD_RESPONSE
            let cmd = read_pkt(&mut stream).unwrap_or_default();
            assert_eq!(
                cmd.first().copied(),
                Some(strongswan_vici::VICI_PKT_CMD_REQUEST)
            );

            let sa_tree = vec![ViciSectionItem::Section(
                "ipsec_hq".to_owned(),
                vec![
                    ViciSectionItem::KeyValue("uniqueid".to_owned(), b"1".to_vec()),
                    ViciSectionItem::KeyValue("state".to_owned(), b"ESTABLISHED".to_vec()),
                    ViciSectionItem::KeyValue("local-host".to_owned(), b"198.51.100.2".to_vec()),
                    ViciSectionItem::KeyValue("remote-host".to_owned(), b"203.0.113.50".to_vec()),
                    ViciSectionItem::KeyValue("initiator-spi".to_owned(), b"aabbccdd".to_vec()),
                    ViciSectionItem::KeyValue("responder-spi".to_owned(), b"11223344".to_vec()),
                    ViciSectionItem::KeyValue("established".to_owned(), b"600".to_vec()),
                    ViciSectionItem::Section(
                        "child-sas".to_owned(),
                        vec![ViciSectionItem::Section(
                            "ipsec_hq-child".to_owned(),
                            vec![
                                ViciSectionItem::KeyValue(
                                    "state".to_owned(),
                                    b"INSTALLED".to_vec(),
                                ),
                                ViciSectionItem::KeyValue("mode".to_owned(), b"TUNNEL".to_vec()),
                                ViciSectionItem::KeyValue("bytes-in".to_owned(), b"50000".to_vec()),
                                ViciSectionItem::KeyValue(
                                    "bytes-out".to_owned(),
                                    b"75000".to_vec(),
                                ),
                                ViciSectionItem::KeyValue("packets-in".to_owned(), b"100".to_vec()),
                                ViciSectionItem::KeyValue(
                                    "packets-out".to_owned(),
                                    b"150".to_vec(),
                                ),
                                ViciSectionItem::List(
                                    "local-ts".to_owned(),
                                    vec![b"10.0.10.0/24".to_vec()],
                                ),
                                ViciSectionItem::List(
                                    "remote-ts".to_owned(),
                                    vec![b"10.100.0.0/24".to_vec()],
                                ),
                            ],
                        )],
                    ),
                ],
            )];
            let mut ev_pkt = vec![strongswan_vici::VICI_PKT_EVENT, 7];
            ev_pkt.extend_from_slice(b"list-sa");
            encode_vici_items(&sa_tree, &mut ev_pkt).unwrap_or_else(|e| panic!("{e}"));
            write_pkt(&mut stream, &ev_pkt);
            write_pkt(&mut stream, &[strongswan_vici::VICI_PKT_CMD_RESPONSE]);
            let _ = read_pkt(&mut stream); // EVENT_UNREGISTER
        });

        let client = StrongSwanViciClient::new(&sock_path);
        let sas = client
            .list_sas()
            .unwrap_or_else(|e| panic!("list_sas: {e}"));
        let _ = srv.join();
        assert_eq!(sas.len(), 1);
        assert_eq!(sas[0].name, "ipsec_hq");
        assert_eq!(sas[0].state, "ESTABLISHED");
        assert_eq!(sas[0].established_sec, 600);
        assert_eq!(sas[0].children.len(), 1);
        assert_eq!(sas[0].children[0].bytes_in, 50_000);
        assert_eq!(sas[0].children[0].bytes_out, 75_000);
        assert_eq!(sas[0].children[0].local_ts, vec!["10.0.10.0/24"]);
    }
}
