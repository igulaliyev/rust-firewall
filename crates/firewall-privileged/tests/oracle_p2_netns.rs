//! Дифференциальный P2 Extensions Linux 6.12 Netlink & eBPF Oracle в изолированных `ip netns`.
//! Проверяет на реальном ядре Linux 6.12:
//! 1. `VLAN-aware Bridge` (`vlan_filtering 1`, SVI `br0.10`), `table bridge firewall` (`NFPROTO_BRIDGE`,
//!    `br_netfilter == 0`, `ip6 nexthdr 44 drop`, RA/DHCP Guard, `@dai_bindings_v4`, `@ndp_bindings_v6`)
//!    и перевод slave-портов в `ADMIN DOWN` при `HA Standby`;
//! 2. `Multi-Tenant VRF-Lite` (`vrf-tenant-a` table 1001, `vrf-tenant-b` table 1002) с перекрывающимися
//!    подсетями `10.0.0.0/24`, картой `@vrf_iface_to_zone` (`ct zone`), переносом `ip rule`
//!    (`pref 150 l3mdev`, `pref 160 lookup local`, без `pref 0`) и меж-VRF маршрутом;
//! 3. Реальную загрузку в верификатор Linux 6.12 (`BPF_PROG_LOAD`) и прогон `BPF_PROG_TEST_RUN`
//!    (`XDP_DROP` для нефрагментированных v4/v6, **строго `XDP_PASS` для IPv4-фрагментов и IPv6 `nexthdr=44`**,
//!    атомарный flip `gen 0 <-> gen 1`), прикрепление `IFLA_XDP (SKB_MODE)` на `wan0`,
//!    `sch_fq` + `TC clsact egress EDT` + `TC clsact ingress pref 250 RTT` и `raw_tracepoint kfree_skb` (`pwru`).
//!
//! Запускается с `FW_RUN_NETNS_TESTS=1` (и `sudo -n`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use firewall_config::{
    AddressFamily, BogonsFilterMode, BridgePortSecurityConfig, BridgeProfileConfig,
    BridgeStpConfig, EndpointMatch, FirewallConfig, InterVrfLeakRouteConfig, InterfaceConfig,
    InterfaceKind, L4Proto, NatMode, RevokeMode, RuleAction, RuleChain, RuleConfig,
    StaticBridgeBindingConfig, SynProtectionConfig, TenantVrfConfig, ZoneConfig, ZoneRole,
    empty_test_config,
};
use firewall_netlink::NftCompileEnv;
use firewall_privileged::PrivilegedRequest;
use ipnet::IpNet;
use policy_ir::{CompileContext, compile_policy};

const SETUP_P2_SCRIPT: &str = "/home/ilking/rust-firewall/lab/setup_netns_p2.sh";

struct NetnsP2Guard {
    active: bool,
}

impl Drop for NetnsP2Guard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("sudo")
                .args(["-n", SETUP_P2_SCRIPT, "down"])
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

fn build_p2_lab_config() -> FirewallConfig {
    let mut cfg = empty_test_config("lab-p2-fw", "cluster-p2");
    cfg.cluster_shared.zones = vec![
        ZoneConfig {
            name: "wan".to_owned(),
            role: ZoneRole::External,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::Strict,
        },
        ZoneConfig {
            name: "br_lan".to_owned(),
            role: ZoneRole::Internal,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::None,
        },
        ZoneConfig {
            name: "tenant_a".to_owned(),
            role: ZoneRole::Internal,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::None,
        },
        ZoneConfig {
            name: "tenant_b".to_owned(),
            role: ZoneRole::Internal,
            default_intra_zone_deny: true,
            bogons_filter: BogonsFilterMode::None,
        },
    ];

    cfg.node_local.interfaces = vec![
        InterfaceConfig {
            name: "wan0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("wan".to_owned()),
            node_addresses: vec![net("198.51.100.2/24")],
            ..Default::default()
        },
        // VLAN-aware Bridge + 2 slave ports + SVI br0.10
        InterfaceConfig {
            name: "br0".to_owned(),
            kind: InterfaceKind::Bridge,
            ..Default::default()
        },
        InterfaceConfig {
            name: "brp0".to_owned(),
            kind: InterfaceKind::Physical,
            master_bridge: Some("br0".to_owned()),
            ..Default::default()
        },
        InterfaceConfig {
            name: "brp1".to_owned(),
            kind: InterfaceKind::Physical,
            master_bridge: Some("br0".to_owned()),
            ..Default::default()
        },
        InterfaceConfig {
            name: "br0.10".to_owned(),
            kind: InterfaceKind::BridgeSvi,
            parent: Some("br0".to_owned()),
            vlan_id: Some(10),
            zone: Some("br_lan".to_owned()),
            master_vrf: Some("vrf-shared".to_owned()),
            node_addresses: vec![net("10.50.10.1/24")],
            ..Default::default()
        },
        // Multi-Tenant VRF-Lite: vrf-tenant-a и vrf-tenant-b с ПЕРЕКРЫВАЮЩИМИСЯ подсетями 10.0.0.1/24
        // + непересекающийся vrf-shared для контролируемого inter-VRF route leaking!
        InterfaceConfig {
            name: "vrf-tenant-a".to_owned(),
            kind: InterfaceKind::VrfTenant,
            vrf_table_id: Some(1001),
            ..Default::default()
        },
        InterfaceConfig {
            name: "vrf-tenant-b".to_owned(),
            kind: InterfaceKind::VrfTenant,
            vrf_table_id: Some(1002),
            ..Default::default()
        },
        InterfaceConfig {
            name: "vrf-shared".to_owned(),
            kind: InterfaceKind::VrfTenant,
            vrf_table_id: Some(1003),
            ..Default::default()
        },
        InterfaceConfig {
            name: "ta0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("tenant_a".to_owned()),
            master_vrf: Some("vrf-tenant-a".to_owned()),
            node_addresses: vec![net("10.0.0.1/24")],
            ..Default::default()
        },
        InterfaceConfig {
            name: "tb0".to_owned(),
            kind: InterfaceKind::Physical,
            zone: Some("tenant_b".to_owned()),
            master_vrf: Some("vrf-tenant-b".to_owned()),
            node_addresses: vec![net("10.0.0.1/24")],
            ..Default::default()
        },
    ];

    cfg.cluster_shared.bridge_profiles = vec![BridgeProfileConfig {
        bridge: "br0".to_owned(),
        fdb_max_learned: 4096,
        transparent_mode: false,
        stp: BridgeStpConfig::default(),
        ports: vec![
            BridgePortSecurityConfig {
                name: "brp0".to_owned(),
                mac_limit: 256,
                bpdu_guard: false,
                root_guard: true,
                port_isolation: false,
                dai: true,
                dhcp_snooping: true,
                ra_guard: true,
                ndp_inspection: true,
                trusted_dhcp: true,
                trusted_ra: true,
                learning_locked: false,
                ..Default::default()
            },
            BridgePortSecurityConfig {
                name: "brp1".to_owned(),
                mac_limit: 16,
                bpdu_guard: true,
                root_guard: false,
                port_isolation: true,
                dai: true,
                dhcp_snooping: true,
                ra_guard: true,
                ndp_inspection: true,
                trusted_dhcp: false,
                trusted_ra: false,
                learning_locked: false,
                ..Default::default()
            },
        ],
        static_bindings: vec![StaticBridgeBindingConfig {
            port: "brp1".to_owned(),
            mac: "52:54:00:aa:bb:cc".to_owned(),
            ip: IpAddr::V4(Ipv4Addr::new(10, 50, 10, 25)),
        }],
        ..Default::default()
    }];

    cfg.cluster_shared.tenant_vrfs = vec![
        TenantVrfConfig {
            name: "vrf-tenant-a".to_owned(),
            vrf_id: 1001,
            table_id: 1001,
            interfaces: vec!["ta0".to_owned()],
            fail_closed_unreachable: true,
        },
        TenantVrfConfig {
            name: "vrf-tenant-b".to_owned(),
            vrf_id: 1002,
            table_id: 1002,
            interfaces: vec!["tb0".to_owned()],
            fail_closed_unreachable: true,
        },
        TenantVrfConfig {
            name: "vrf-shared".to_owned(),
            vrf_id: 1003,
            table_id: 1003,
            interfaces: vec!["br0.10".to_owned()],
            fail_closed_unreachable: true,
        },
    ];

    cfg.cluster_shared.rules.push(RuleConfig {
        id: "allow-ta-to-shared-svc".to_owned(),
        enabled: true,
        uid: Some(501),
        chain: RuleChain::Forward,
        family: AddressFamily::Ipv4,
        ingress_zone: "tenant_a".to_owned(),
        ingress_interface: None,
        egress_zone: "br_lan".to_owned(),
        egress_interface: None,
        nat_mode: NatMode::Routed,
        dnat_ref: None,
        source: EndpointMatch::Cidr(net("10.0.0.0/24")),
        destination: EndpointMatch::Cidr(net("10.99.50.0/24")),
        destination_ipv6_suffix: None,
        prefix_from_interface: None,
        service_ref: None,
        protocol: Some(L4Proto::Tcp),
        destination_ports: vec![],
        syn_protection: SynProtectionConfig::default(),
        action: RuleAction::Allow,
        ips_profile: None,
        schedule_ref: None,
        revoke_mode: RevokeMode::Immediate,
        log_enabled: false,
    });
    cfg.cluster_shared.inter_vrf_leaks = vec![InterVrfLeakRouteConfig {
        from_vrf: "vrf-tenant-a".to_owned(),
        to_vrf: "vrf-shared".to_owned(),
        destination_cidr: net("10.99.50.0/24"),
        required_forward_rule_id: "allow-ta-to-shared-svc".to_owned(),
    }];

    cfg
}

fn run_oneshot_in_p2_fw(bin: &str, req: &PrivilegedRequest, tag: &str) {
    let req_path =
        std::env::temp_dir().join(format!("fw-p2-req-{tag}-{}.json", std::process::id()));
    let json = serde_json::to_vec(req).unwrap_or_else(|e| panic!("serialize req: {e}"));
    fs::write(&req_path, json).unwrap_or_else(|e| panic!("write req: {e}"));
    let out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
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
fn p2_extensions_linux_612_bridge_vrf_lite_and_ebpf_xdp_oracle() {
    if std::env::var("FW_RUN_NETNS_TESTS").as_deref() != Ok("1") {
        eprintln!("Пропуск oracle_p2_netns (установите FW_RUN_NETNS_TESTS=1 для запуска)");
        return;
    }

    let up = Command::new("sudo")
        .args(["-n", SETUP_P2_SCRIPT, "up"])
        .output()
        .unwrap_or_else(|e| panic!("failed to run setup_netns_p2.sh: {e}"));
    assert!(
        up.status.success(),
        "setup_netns_p2.sh up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    let _guard = NetnsP2Guard { active: true };

    let priv_bin = env!("CARGO_BIN_EXE_firewall-privileged");
    let cfg = build_p2_lab_config();
    let ir = compile_policy(&cfg, &CompileContext::default())
        .unwrap_or_else(|e| panic!("compile_policy P2 failed: {e:?}"));

    // 1. ApplyDataplane: создаёт VLAN-aware br0 + SVI br0.10, vrf-tenant-a (1001), vrf-tenant-b (1002),
    //    применяет inet (с @vrf_iface_to_zone ct zone), arp и table bridge (NFPROTO_BRIDGE)!
    run_oneshot_in_p2_fw(
        priv_bin,
        &PrivilegedRequest::ApplyDataplane {
            ir: Box::new(ir.clone()),
            env: Box::new(NftCompileEnv::default()),
            table_name: "firewall".to_owned(),
            reconcile_routes: true,
            apply_sysctls: true,
        },
        "apply-p2",
    );

    // 2. Проверяем реальную таблицу ядра `table bridge firewall` через `nft -j list table bridge firewall`
    let nft_br = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "nft",
            "-j",
            "list",
            "table",
            "bridge",
            "firewall",
        ])
        .output()
        .unwrap_or_else(|e| panic!("nft -j list bridge failed: {e}"));
    assert!(
        nft_br.status.success(),
        "nft bridge list failed: {}",
        String::from_utf8_lossy(&nft_br.stderr)
    );
    let br_json_str = String::from_utf8_lossy(&nft_br.stdout);
    let _parsed_br: serde_json::Value = serde_json::from_str(&br_json_str)
        .unwrap_or_else(|e| panic!("invalid nft bridge json: {e}\n{br_json_str}"));
    for needle in [
        "dai_bindings_v4",
        "ndp_bindings_v6",
        "bridge_prerouting",
        "bridge_forward",
    ] {
        assert!(
            br_json_str.contains(needle),
            "в table bridge firewall отсутствует '{needle}':\n{br_json_str}"
        );
    }

    // 3. Проверяем `table inet firewall` (`@vrf_iface_to_zone` и `ct zone`)
    let nft_inet = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "nft",
            "list",
            "table",
            "inet",
            "firewall",
        ])
        .output()
        .unwrap_or_else(|e| panic!("nft list inet failed: {e}"));
    assert!(
        nft_inet.status.success(),
        "nft list table inet firewall failed ({:?}):\nstdout: {}\nstderr: {}",
        nft_inet.status,
        String::from_utf8_lossy(&nft_inet.stdout),
        String::from_utf8_lossy(&nft_inet.stderr)
    );
    let inet_txt = String::from_utf8_lossy(&nft_inet.stdout);
    assert!(
        inet_txt.contains("vrf_iface_to_zone") && inet_txt.contains("ct zone set"),
        "в table inet firewall отсутствует изоляция VRF ct zone:\n{inet_txt}"
    );

    // 4. Проверяем VLAN-aware bridge (`vlan_filtering 1`), `vrf-tenant-a (1001)`, `vrf-tenant-b (1002)`
    let links_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "ip",
            "-d",
            "link",
            "show",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip -d link show: {e}"));
    let links_txt = String::from_utf8_lossy(&links_out.stdout);
    for needle in [
        "br0",
        "vlan_filtering 1",
        "br0.10",
        "vrf-tenant-a",
        "table 1001",
        "vrf-tenant-b",
        "table 1002",
    ] {
        assert!(
            links_txt.contains(needle),
            "в ip -d link show отсутствует '{needle}':\n{links_txt}"
        );
    }

    // 5. Проверяем перенос RPDB (`pref 150 l3mdev`, `pref 160 lookup local`, БЕЗ `0: from all lookup local`)
    let rule_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "ip",
            "rule",
            "show",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip rule show: {e}"));
    let rule_txt = String::from_utf8_lossy(&rule_out.stdout);
    assert!(
        rule_txt.contains("150:") && rule_txt.contains("l3mdev"),
        "RPDB pref 150 l3mdev отсутствует:\n{rule_txt}"
    );
    assert!(
        rule_txt.contains("160:") && rule_txt.contains("lookup local"),
        "RPDB pref 160 lookup local отсутствует:\n{rule_txt}"
    );
    assert!(
        !rule_txt
            .lines()
            .any(|l| l.starts_with("0:") && l.contains("lookup local")),
        "RPDB pref 0 lookup local должен быть удалён после создания pref 160:\n{rule_txt}"
    );

    // 6. Проверяем меж-VRF маршрут в таблице 1001 -> dev vrf-shared
    let route_1001 = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "ip",
            "route",
            "show",
            "table",
            "1001",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip route show table 1001: {e}"));
    let r1001_txt = String::from_utf8_lossy(&route_1001.stdout);
    assert!(
        r1001_txt.contains("10.99.50.0/24") && r1001_txt.contains("vrf-shared"),
        "меж-VRF маршрут 10.99.50.0/24 -> vrf-shared отсутствует в таблице 1001:\n{r1001_txt}"
    );

    // 7. Проверяем HA Standby bridge: slave-порты brp0/brp1 принудительно переводятся в ADMIN DOWN!
    run_oneshot_in_p2_fw(
        priv_bin,
        &PrivilegedRequest::ApplyP2BridgeAndVrf {
            ir: Box::new(ir),
            table_name: "firewall".to_owned(),
            ha_standby: true,
        },
        "bridge-standby",
    );
    let brp1_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "ip",
            "link",
            "show",
            "dev",
            "brp1",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip link show brp1: {e}"));
    let brp1_txt = String::from_utf8_lossy(&brp1_out.stdout);
    assert!(
        !brp1_txt.contains(",UP") && !brp1_txt.contains("<UP"),
        "HA Standby обязан переводить slave-порт brp1 в ADMIN DOWN:\n{brp1_txt}"
    );

    // 8. Живой тест Linux 6.12 eBPF/XDP/TC EDT/TC RTT pref 250/pwru (`--p2-ebpf-selftest wan0`)
    let ebpf_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            priv_bin,
            "--p2-ebpf-selftest",
            "wan0",
        ])
        .output()
        .unwrap_or_else(|e| panic!("p2-ebpf-selftest failed to spawn: {e}"));
    assert!(
        ebpf_out.status.success(),
        "p2-ebpf-selftest failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ebpf_out.stdout),
        String::from_utf8_lossy(&ebpf_out.stderr)
    );

    // Внешняя проверка ядра: XDP прикреплён на wan0, sch_fq + TC clsact egress EDT + ingress pref 250 RTT!
    let xdp_link = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "ip",
            "-d",
            "link",
            "show",
            "dev",
            "wan0",
        ])
        .output()
        .unwrap_or_else(|e| panic!("ip link show wan0: {e}"));
    let xdp_txt = String::from_utf8_lossy(&xdp_link.stdout);
    assert!(
        xdp_txt.contains("xdpgeneric") || xdp_txt.contains("prog/xdp"),
        "XDP программа не прикреплена на wan0:\n{xdp_txt}"
    );

    let qdisc_out = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "tc",
            "qdisc",
            "show",
            "dev",
            "wan0",
        ])
        .output()
        .unwrap_or_else(|e| panic!("tc qdisc show wan0: {e}"));
    let qdisc_txt = String::from_utf8_lossy(&qdisc_out.stdout);
    assert!(
        qdisc_txt.contains("qdisc fq ") && qdisc_txt.contains("qdisc clsact"),
        "sch_fq и clsact обязаны быть прикреплены на wan0:\n{qdisc_txt}"
    );

    let tc_in = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "tc",
            "filter",
            "show",
            "dev",
            "wan0",
            "ingress",
        ])
        .output()
        .unwrap_or_else(|e| panic!("tc filter show ingress: {e}"));
    let tc_in_txt = String::from_utf8_lossy(&tc_in.stdout);
    assert!(
        tc_in_txt.contains("pref 250") && tc_in_txt.contains("bpf"),
        "TC RTT telemetry pref 250 bpf отсутствует на wan0 ingress:\n{tc_in_txt}"
    );

    let tc_eg = Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-p2-fw",
            "tc",
            "filter",
            "show",
            "dev",
            "wan0",
            "egress",
        ])
        .output()
        .unwrap_or_else(|e| panic!("tc filter show egress: {e}"));
    let tc_eg_txt = String::from_utf8_lossy(&tc_eg.stdout);
    assert!(
        tc_eg_txt.contains("bpf"),
        "TC egress EDT bpf отсутствует на wan0 egress:\n{tc_eg_txt}"
    );
}
