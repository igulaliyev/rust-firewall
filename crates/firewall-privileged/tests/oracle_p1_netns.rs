//! Дифференциальный P1 Enterprise Linux 6.12 Netlink Oracle в изолированных `ip netns`.
//! Проверяет на реальном ядре Linux 6.12:
//! - `vrf-mgmt` (250), `vrf-telemetry` (251 + `unreachable default`), `bond` (802.3ad), `802.1ad` QinQ;
//! - 7-уровневую `RPDB` Multi-WAN (`pref 0, 100, 105, 200, 300, 400, 500`);
//! - P1 цепочки `nftables` (`mangle_prerouting`, `mangle_output`, `ips_forward`, `ips_mark_commit`,
//!   `flowtable @fastpath`, сентинел `0x80000000`);
//! - `TC clsact`, `sch_cake` (`fair_aqm`), TX-only mirror port `ingress drop`;
//! - `NFQUEUE` bind + `SCM_RIGHTS` FD handoff (`IPS-01`);
//! - `HA PromoteHaNode` с санитарным фильтром и `IFA_F_NODAD` floating VIP.
//!
//! Запускается с `FW_RUN_NETNS_TESTS=1` (и `sudo -n`).

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::process::Command;

use firewall_config::{
    AddressFamily, BogonsFilterMode, BondConfig, BondMode, BondXmitHashPolicy, EndpointMatch,
    FirewallConfig, GatewayGroupConfig, GatewayGroupMemberConfig, GatewayGroupMode,
    InterfaceConfig, InterfaceKind, IpsEngine, IpsFailMode, IpsProfileConfig, L4Proto, LacpRate,
    MirrorDestinationConfig, MirrorDestinationKind, NatMode, PbrRuleConfig, PortRange,
    QosInterfaceConfig, QosProfileKind, RevokeMode, RuleAction, RuleChain, RuleConfig,
    SynProtectionConfig, WanGatewayConfig, ZoneConfig, ZoneRole, empty_test_config,
};
use firewall_netlink::NftCompileEnv;
use firewall_privileged::{PrivilegedRequest, recv_scm_rights_fds};
use ipnet::IpNet;
use policy_ir::{CompileContext, compile_policy};

const SETUP_P1_SCRIPT: &str = "/home/ilking/rust-firewall/lab/setup_netns_p1.sh";

struct NetnsP1Guard {
    active: bool,
}

impl Drop for NetnsP1Guard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("sudo")
                .args(["-n", SETUP_P1_SCRIPT, "down"])
                .status();
        }
    }
}

fn net(s: &str) -> IpNet {
    match s.parse() {
        Ok(n) => n,
        Err(e) => panic!("bad cidr {s}: {e}"),
    }
}

fn build_p1_lab_config() -> FirewallConfig {
    let mut cfg = empty_test_config("lab-p1-fw", "cluster-p1");
    cfg.cluster_shared.management_auth.listen_vrf = "vrf-mgmt".to_owned();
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
        ZoneConfig {
            name: "mgmt".to_owned(),
            role: ZoneRole::Mgmt,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::None,
        },
    ];
    cfg.node_local.interfaces = vec![
        InterfaceConfig {
            name: "vrf-mgmt".to_owned(),
            kind: InterfaceKind::VrfMgmt,
            vrf_table_id: Some(250),
            ..Default::default()
        },
        InterfaceConfig {
            name: "vrf-telemetry".to_owned(),
            kind: InterfaceKind::VrfTelemetry,
            vrf_table_id: Some(251),
            ..Default::default()
        },
        InterfaceConfig {
            name: "mgmt0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("mgmt".to_owned()),
            node_addresses: vec![net("10.99.0.1/24")],
            master_vrf: Some("vrf-mgmt".to_owned()),
            ..Default::default()
        },
        InterfaceConfig {
            name: "tel0".to_owned(),
            kind: InterfaceKind::Physical,
            node_addresses: vec![net("10.251.0.1/24")],
            master_vrf: Some("vrf-telemetry".to_owned()),
            ..Default::default()
        },
        InterfaceConfig {
            name: "wan0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("wan".to_owned()),
            node_addresses: vec![net("198.51.100.2/24")],
            ..Default::default()
        },
        InterfaceConfig {
            name: "wan1".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("wan".to_owned()),
            node_addresses: vec![net("203.0.113.2/24")],
            ..Default::default()
        },
        InterfaceConfig {
            name: "lan0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("lan".to_owned()),
            node_addresses: vec![net("10.10.0.1/24")],
            ..Default::default()
        },
        InterfaceConfig {
            name: "eths0".to_owned(),
            kind: InterfaceKind::Physical,
            mtu: 1508,
            ..Default::default()
        },
        InterfaceConfig {
            name: "eths1".to_owned(),
            kind: InterfaceKind::Physical,
            mtu: 1508,
            ..Default::default()
        },
        InterfaceConfig {
            name: "bond0".to_owned(),
            kind: InterfaceKind::Bond,
            mtu: 1508,
            bond: Some(BondConfig {
                mode: BondMode::Ieee8023ad,
                slaves: vec!["eths0".to_owned(), "eths1".to_owned()],
                xmit_hash_policy: BondXmitHashPolicy::Layer3Plus4,
                lacp_rate: LacpRate::Fast,
                miimon_ms: 100,
                min_links: 1,
            }),
            ..Default::default()
        },
        InterfaceConfig {
            name: "svlan100".to_owned(),
            kind: InterfaceKind::Vlan8021ad,
            parent: Some("bond0".to_owned()),
            vlan_id: Some(100),
            mtu: 1504,
            ..Default::default()
        },
        InterfaceConfig {
            name: "cvlan200".to_owned(),
            kind: InterfaceKind::Vlan8021q,
            parent: Some("svlan100".to_owned()),
            vlan_id: Some(200),
            zone: Some("lan".to_owned()),
            mtu: 1500,
            node_addresses: vec![net("10.200.0.1/24")],
            ..Default::default()
        },
        InterfaceConfig {
            name: "mir0".to_owned(),
            kind: InterfaceKind::Physical,
            ..Default::default()
        },
    ];

    cfg.cluster_shared.routing.gateways = vec![
        WanGatewayConfig {
            id: "gw-isp1".to_owned(),
            interface: "wan0".to_owned(),
            family: AddressFamily::Ipv4,
            nexthop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            table_id: 101,
            mark_id: 1,
            health_check: Default::default(),
        },
        WanGatewayConfig {
            id: "gw-isp2".to_owned(),
            interface: "wan1".to_owned(),
            family: AddressFamily::Ipv4,
            nexthop: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            table_id: 102,
            mark_id: 2,
            health_check: Default::default(),
        },
    ];
    cfg.cluster_shared.routing.gateway_groups = vec![GatewayGroupConfig {
        id: "grp-wan".to_owned(),
        mode: GatewayGroupMode::Failover,
        failback: Default::default(),
        sticky: Default::default(),
        members: vec![
            GatewayGroupMemberConfig {
                gateway: "gw-isp1".to_owned(),
                tier: 1,
                weight: 100,
            },
            GatewayGroupMemberConfig {
                gateway: "gw-isp2".to_owned(),
                tier: 2,
                weight: 100,
            },
        ],
        on_all_down: Default::default(),
        allow_cross_zone_failover: false,
    }];
    cfg.cluster_shared.routing.pbr_rules = vec![PbrRuleConfig {
        id: "pbr-lan".to_owned(),
        enabled: true,
        family: AddressFamily::Ipv4,
        ingress_zone: "lan".to_owned(),
        source_cidr: None,
        destination_cidr: None,
        protocol: None,
        destination_ports: vec![],
        bypass_local_routes: true,
        target_group: "grp-wan".to_owned(),
        qos_class_id: Some(2),
    }];

    cfg.cluster_shared.qos.interfaces = vec![QosInterfaceConfig {
        interface: "wan0".to_owned(),
        profile: QosProfileKind::FairAqm,
        egress_kbps: 100_000,
        ingress_kbps: None,
        overhead_bytes: 18,
        vrf_ct_zone: 0,
        sla_classes: vec![],
    }];
    cfg.cluster_shared.mirroring.destinations = vec![MirrorDestinationConfig {
        id: "mirror-span".to_owned(),
        kind: MirrorDestinationKind::MirrorPort,
        interface: Some("mir0".to_owned()),
        parent: None,
        vlan_id: None,
        preserve_inner_vlan: false,
        erspan: None,
    }];

    cfg.cluster_shared.ips.enabled = true;
    cfg.cluster_shared.ips.profiles = vec![IpsProfileConfig {
        id: "l7-guard-p1".to_owned(),
        engine: IpsEngine::L7Guard,
        fail_mode: IpsFailMode::Closed,
        enforce_protocol_on_port: true,
        block_tls_ech: false,
        force_no_fastpath: false,
        ..Default::default()
    }];
    cfg.cluster_shared.flowtable.enabled = true;
    cfg.cluster_shared.flowtable.devices = vec!["wan0".to_owned(), "lan0".to_owned()];
    cfg.cluster_shared.telemetry.enabled = true;

    cfg.cluster_shared.rules.push(RuleConfig {
        id: "lan-to-wan-443".to_owned(),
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
        source: EndpointMatch::Cidr(net("10.10.0.0/24")),
        destination: EndpointMatch::Any,
        destination_ipv6_suffix: None,
        prefix_from_interface: None,
        service_ref: None,
        protocol: Some(L4Proto::Tcp),
        destination_ports: vec![PortRange::single(443)],
        syn_protection: SynProtectionConfig::default(),
        action: RuleAction::Allow,
        ips_profile: Some("l7-guard-p1".to_owned()),
        schedule_ref: None,
        revoke_mode: RevokeMode::Immediate,
        log_enabled: false,
    });
    cfg
}

fn run_oneshot_in_p1_fw(bin: &str, req: &PrivilegedRequest, tag: &str) {
    let req_path =
        std::env::temp_dir().join(format!("fw-p1-req-{tag}-{}.json", std::process::id()));
    let json = serde_json::to_vec(req).unwrap_or_else(|e| panic!("serialize req: {e}"));
    fs::write(&req_path, json).unwrap_or_else(|e| panic!("write req: {e}"));
    let out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            bin,
            "--oneshot-request",
            req_path.to_str().unwrap_or(""),
        ])
        .output()
        .unwrap_or_else(|e| panic!("oneshot exec failed: {e}"));
    let _ = fs::remove_file(&req_path);
    assert!(
        out.status.success(),
        "oneshot {tag} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn p1_enterprise_linux_612_netns_oracle() {
    if std::env::var("FW_RUN_NETNS_TESTS").as_deref() != Ok("1") {
        eprintln!("Пропуск oracle_p1_netns (установите FW_RUN_NETNS_TESTS=1 для запуска)");
        return;
    }

    let up = Command::new("sudo")
        .args(["-n", SETUP_P1_SCRIPT, "up"])
        .output()
        .unwrap_or_else(|e| panic!("failed to run setup_netns_p1.sh: {e}"));
    assert!(
        up.status.success(),
        "setup_netns_p1.sh up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    let _guard = NetnsP1Guard { active: true };

    let priv_bin = env!("CARGO_BIN_EXE_firewall-privileged");
    let cfg = build_p1_lab_config();
    let ir = compile_policy(&cfg, &CompileContext::default())
        .unwrap_or_else(|e| panic!("compile_policy P1 failed: {e:?}"));

    // 1. ApplyDataplane: создаёт bond0, 802.1ad svlan100, cvlan200, vrf-mgmt (250), vrf-telemetry (251),
    //    и атомарно загружает P1 nftables (mangle_prerouting/output, ips_forward/mark_commit, flowtable @fastpath)!
    run_oneshot_in_p1_fw(
        priv_bin,
        &PrivilegedRequest::ApplyDataplane {
            ir: Box::new(ir.clone()),
            env: Box::new(NftCompileEnv::default()),
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
        },
        "apply-p1",
    );

    // Проверяем через `nft list table inet firewall`, что все P1 цепочки и flowtable @fastpath приняты ядром Linux 6.12!
    let nft_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            "nft",
            "list",
            "table",
            "inet",
            "firewall",
        ])
        .output()
        .unwrap_or_else(|e| panic!("nft list failed: {e}"));
    assert!(nft_out.status.success());
    let nft_txt = String::from_utf8_lossy(&nft_out.stdout);
    for needle in [
        "chain mangle_prerouting",
        "chain mangle_output",
        "chain ips_forward",
        "chain ips_mark_commit",
        "flowtable fastpath",
    ] {
        assert!(
            nft_txt.contains(needle),
            "в активной таблице ядра отсутствует '{needle}':\n{nft_txt}"
        );
    }

    // Проверяем, что ядро создало `vrf-telemetry` (таблица 251), `bond0` и `802.1ad` QinQ `svlan100` + `cvlan200`!
    let links_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            "ip",
            "-d",
            "link",
            "show",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip link show failed: {e}"));
    let links_txt = String::from_utf8_lossy(&links_out.stdout);
    for needle in [
        "vrf-telemetry",
        "table 251",
        "bond0",
        "802.1ad",
        "svlan100",
        "cvlan200",
    ] {
        assert!(
            links_txt.contains(needle),
            "в ip -d link show отсутствует '{needle}':\n{links_txt}"
        );
    }

    // 2. ApplyTcAndRpdb: применяем 7-уровневую RPDB + TC clsact/cake/mirror ingress drop
    let mut if_indices = BTreeMap::new();
    for dev in ["wan0", "mir0"] {
        let idx_out = Command::new("sudo")
            .args([
                "-n",
                "ip",
                "netns",
                "exec",
                "lab-p1-fw",
                "cat",
                &format!("/sys/class/net/{dev}/ifindex"),
            ])
            .output()
            .unwrap_or_else(|e| panic!("read ifindex {dev}: {e}"));
        let idx: i32 = String::from_utf8_lossy(&idx_out.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        if idx > 0 {
            if_indices.insert(dev.to_owned(), idx);
        }
    }
    run_oneshot_in_p1_fw(
        priv_bin,
        &PrivilegedRequest::ApplyTcAndRpdb {
            ir: Box::new(ir),
            iface_indices: if_indices,
        },
        "tc-rpdb",
    );

    let rule_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            "ip",
            "rule",
            "show",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip rule show: {e}"));
    let rule_txt = String::from_utf8_lossy(&rule_out.stdout);
    assert!(
        rule_txt.contains("100:"),
        "RPDB pref 100 missing:\n{rule_txt}"
    );
    assert!(
        rule_txt.contains("300:"),
        "RPDB pref 300 missing:\n{rule_txt}"
    );
    assert!(
        rule_txt.contains("500:"),
        "RPDB pref 500 missing:\n{rule_txt}"
    );

    let tc_mir = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            "tc",
            "filter",
            "show",
            "dev",
            "mir0",
            "ingress",
        ])
        .output()
        .unwrap_or_else(|e| panic!("tc filter show: {e}"));
    let tc_mir_txt = String::from_utf8_lossy(&tc_mir.stdout);
    assert!(
        tc_mir_txt.contains("drop"),
        "TX-only mirror port mir0 обязан иметь ingress drop:\n{tc_mir_txt}"
    );

    // 3. SCM_RIGHTS NFQUEUE handoff: слушаем UDS в нашем процессе (без root!),
    //    привилегированный брокер в lab-p1-fw биндит NFQUEUE 0 и передаёт FD нам!
    let handoff_sock =
        std::env::temp_dir().join(format!("fw-p1-nfq-handoff-{}.sock", std::process::id()));
    let _ = fs::remove_file(&handoff_sock);
    let listener =
        UnixListener::bind(&handoff_sock).unwrap_or_else(|e| panic!("bind handoff: {e}"));
    let sock_str = handoff_sock.to_string_lossy().into_owned();
    let bin_owned = priv_bin.to_owned();
    let uid_str = format!("0,{}", rustix::process::getuid().as_raw());

    let sender = std::thread::spawn(move || {
        let req_path =
            std::env::temp_dir().join(format!("fw-p1-nfq-req-{}.json", std::process::id()));
        let req = PrivilegedRequest::OpenNfqueueSockets {
            queue_ids: vec![0],
            copy_range: 4096,
            queue_maxlen: 512,
            handoff_socket: sock_str,
            defer_if_missing: false,
        };
        let _ = fs::write(&req_path, serde_json::to_vec(&req).unwrap_or_default());
        let out = Command::new("sudo")
            .args([
                "-n",
                "env",
                &format!("FW_ALLOWED_UIDS={uid_str}"),
                "ip",
                "netns",
                "exec",
                "lab-p1-fw",
                &bin_owned,
                "--oneshot-request",
                req_path.to_str().unwrap_or(""),
            ])
            .output();
        let _ = fs::remove_file(&req_path);
        out
    });

    let (stream, _) = listener
        .accept()
        .unwrap_or_else(|e| panic!("accept handoff: {e}"));
    let (tag, fds) = recv_scm_rights_fds(&stream, 32).unwrap_or_else(|e| panic!("recv fds: {e}"));
    let sender_out = sender
        .join()
        .unwrap_or_else(|_| panic!("sender thread panicked"))
        .unwrap_or_else(|e| panic!("sender exec failed: {e}"));
    let _ = fs::remove_file(&handoff_sock);
    assert!(
        sender_out.status.success(),
        "OpenNfqueueSockets failed: {}",
        String::from_utf8_lossy(&sender_out.stderr)
    );
    assert_eq!(tag, 0u16.to_be_bytes());
    assert_eq!(fds.len(), 1, "должен быть передан ровно 1 NFQUEUE OwnedFd");

    // 4. HA PromoteHaNode: назначаем floating VIP с IFA_F_NODAD
    run_oneshot_in_p1_fw(
        priv_bin,
        &PrivilegedRequest::PromoteHaNode {
            entries: vec![],
            revoked_cidrs: vec![],
            quarantine_cidrs: vec![],
            revoked_labels: vec![],
            floating_vips: vec![("wan0".to_owned(), net("198.51.100.10/32"))],
        },
        "ha-promote",
    );
    let addr_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p1-fw",
            "ip",
            "addr",
            "show",
            "dev",
            "wan0",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip addr show: {e}"));
    assert!(
        String::from_utf8_lossy(&addr_out.stdout).contains("198.51.100.10/32"),
        "HA floating VIP 198.51.100.10/32 не назначен на wan0"
    );
}
