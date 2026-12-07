//! Дифференциальный Netlink + Live Packet + `nft -j` Round-Trip оракул в изолированных `ip netns`.
//! Запускается с `FW_RUN_NETNS_TESTS=1` (и `sudo -n`).

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use firewall_config::{
    AddressFamily, BogonsFilterMode, EndpointMatch, FirewallConfig, InterfaceConfig, InterfaceKind,
    L4Proto, NatMode, PortRange, RevokeMode, RoutedNatPoolConfig, RuleAction, RuleChain,
    RuleConfig, SnatMode, SnatRuleConfig, SynProtectionConfig, ZoneConfig, ZoneRole,
    empty_test_config,
};
use firewall_netlink::NftCompileEnv;
use firewall_privileged::PrivilegedRequest;
use ipnet::IpNet;
use packet_core::{FlowDirection, PROTO_TCP, SimulatedConnState, SimulatedPacket, TcpFlags};
use policy_core::{RuntimeEvaluationEnv, Verdict, evaluate_packet};
use policy_ir::{CompileContext, compile_policy};

const SETUP_SCRIPT: &str = "/home/ilking/rust-firewall/lab/setup_netns_p0.sh";

struct NetnsGuard {
    active: bool,
}

impl Drop for NetnsGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("sudo")
                .args(["-n", SETUP_SCRIPT, "down"])
                .status();
        }
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn net(s: &str) -> IpNet {
    match s.parse() {
        Ok(n) => n,
        Err(e) => panic!("bad cidr {s}: {e}"),
    }
}

fn build_lab_config() -> FirewallConfig {
    let mut cfg = empty_test_config("lab-fw", "cluster-p0");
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
            parent: None,
            vlan_id: None,
            vrf_table_id: Some(250),
            zone: None,
            untagged_trunk: false,
            mtu: 1500,
            pci_or_mac_match: None,
            node_addresses: vec![],
            floating_vips: vec![],
            dhcp4_client: false,
            wan_slaac: false,
            ipv6_ra_server: false,
            master_vrf: None,
            ..Default::default()
        },
        InterfaceConfig {
            name: "mgmt0".to_owned(),
            kind: InterfaceKind::Physical,
            parent: None,
            vlan_id: None,
            vrf_table_id: None,
            zone: None,
            untagged_trunk: false,
            mtu: 1500,
            pci_or_mac_match: None,
            node_addresses: vec![net("10.99.0.1/24")],
            floating_vips: vec![],
            dhcp4_client: false,
            wan_slaac: false,
            ipv6_ra_server: false,
            master_vrf: Some("vrf-mgmt".to_owned()),
            ..Default::default()
        },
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
            node_addresses: vec![net("198.51.100.2/24"), net("2001:db8:100::2/64")],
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
            node_addresses: vec![net("10.0.0.1/24"), net("2001:db8:200::1/64")],
            floating_vips: vec![],
            dhcp4_client: false,
            wan_slaac: false,
            ipv6_ra_server: false,
            master_vrf: None,
            ..Default::default()
        },
    ];
    cfg.cluster_shared
        .routed_nat_pools
        .push(RoutedNatPoolConfig {
            id: "snat-pool-1".to_owned(),
            interface: "wan0".to_owned(),
            cidr: net("203.0.113.0/28"),
        });
    cfg.cluster_shared.nat.snat.push(SnatRuleConfig {
        id: "lan-snat".to_owned(),
        enabled: true,
        ingress_zones: vec!["lan".to_owned()],
        egress_zone: "wan".to_owned(),
        egress_interface: Some("wan0".to_owned()),
        family: AddressFamily::Ipv4,
        mode: SnatMode::InterfaceIp,
        static_source: None,
    });
    cfg.cluster_shared.management_auth.web_portal.port = 8443;
    cfg.cluster_shared.management_auth.web_portal.allowed_cidrs = vec![net("10.99.0.0/24")];
    cfg.cluster_shared.rules.push(RuleConfig {
        id: "lan-wan-8080".to_owned(),
        enabled: true,
        uid: Some(42),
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
        destination_ports: vec![PortRange::single(8080)],
        syn_protection: SynProtectionConfig::default(),
        action: RuleAction::Allow,
        ips_profile: None,
        schedule_ref: None,
        revoke_mode: RevokeMode::Immediate,
        log_enabled: false,
    });
    cfg
}

fn run_sudo(args: &[&str]) -> String {
    let out = match Command::new("sudo").args(["-n"]).args(args).output() {
        Ok(o) => o,
        Err(e) => panic!("sudo {:?} failed to spawn: {e}", args),
    };
    if !out.status.success() {
        panic!(
            "sudo {:?} exited {}: stdout={} stderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn differential_netns_roundtrip_and_live_traffic_and_revocation_oracle() {
    if std::env::var("FW_RUN_NETNS_TESTS").ok().as_deref() != Some("1") {
        eprintln!("Пропуск oracle_netns: задайте FW_RUN_NETNS_TESTS=1 для живого netns-теста.");
        return;
    }

    run_sudo(&[SETUP_SCRIPT, "up"]);
    let _guard = NetnsGuard { active: true };

    // 1. ROUTE-04: проверка Boot Lockdown (ip_forward = 0 до первой валидной политики)
    let fwd_before = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "cat",
        "/proc/sys/net/ipv4/ip_forward",
    ]);
    assert_eq!(fwd_before.trim(), "0");

    // 2. Компиляция PolicyIr
    let cfg = build_lab_config();
    let ir = match compile_policy(&cfg, &CompileContext::default()) {
        Ok(ir) => ir,
        Err(e) => panic!("compile_policy failed: {e:?}"),
    };
    let rule_label = ir.rules[0].ct_label;

    let priv_bin = env!("CARGO_BIN_EXE_firewall-privileged");
    let tmp_dir = std::env::temp_dir().join(format!("fw-oracle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::create_dir_all(&tmp_dir);
    let apply_json = tmp_dir.join("apply.json");
    let req = PrivilegedRequest::ApplyDataplane {
        ir: Box::new(ir.clone()),
        env: Box::new(NftCompileEnv::default()),
        table_name: "firewall".to_owned(),
        reconcile_routes: true,
        apply_sysctls: true,
    };
    if let Err(e) = fs::write(&apply_json, serde_json::to_vec(&req).unwrap_or_default()) {
        panic!("write apply.json: {e}");
    }

    let apply_path_str = apply_json.to_string_lossy().to_string();
    eprintln!("[ORACLE] 2. applying dataplane via pure-Rust Netlink inside lab-fw...");
    let apply_out = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        priv_bin,
        "--oneshot-request",
        &apply_path_str,
    ]);
    assert!(
        apply_out.contains("dataplane updated atomically"),
        "apply_out={apply_out}"
    );
    eprintln!("[ORACLE] 3. checking sysctl, blackhole and vrf-mgmt...");

    // 3. Проверка sysctl + RTN_BLACKHOLE + vrf-mgmt в lab-fw
    let fwd_after = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "cat",
        "/proc/sys/net/ipv4/ip_forward",
    ]);
    assert_eq!(fwd_after.trim(), "1");
    let be_lib = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "cat",
        "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal",
    ]);
    assert_eq!(be_lib.trim(), "0");
    let tcp_loose = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "cat",
        "/proc/sys/net/netfilter/nf_conntrack_tcp_loose",
    ]);
    assert_eq!(tcp_loose.trim(), "0");
    let routes_out = run_sudo(&["ip", "netns", "exec", "lab-fw", "ip", "route", "show"]);
    assert!(
        routes_out.contains("blackhole 203.0.113.0/28"),
        "routes={routes_out}"
    );
    let links_out = run_sudo(&["ip", "netns", "exec", "lab-fw", "ip", "-br", "link"]);
    assert!(links_out.contains("vrf-mgmt"), "links={links_out}");

    // 4. Round-Trip Equivalence Oracle: nft -j list table inet firewall
    let nft_json_raw = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "/usr/sbin/nft",
        "-j",
        "list",
        "table",
        "inet",
        "firewall",
    ]);
    let nft_val: serde_json::Value = match serde_json::from_str(&nft_json_raw) {
        Ok(v) => v,
        Err(e) => panic!("invalid nft -j output: {e}\n{nft_json_raw}"),
    };
    let arr = nft_val["nftables"].as_array().cloned().unwrap_or_default();
    let mut chain_names = Vec::new();
    let mut set_names = Vec::new();
    let mut fwd_rules_json = Vec::new();
    for item in &arr {
        if let Some(ch) = item.get("chain")
            && let Some(name) = ch.get("name").and_then(|v| v.as_str())
        {
            chain_names.push(name.to_owned());
        }
        if let Some(st) = item.get("set")
            && let Some(name) = st.get("name").and_then(|v| v.as_str())
        {
            set_names.push(name.to_owned());
        }
        if let Some(rl) = item.get("rule")
            && rl.get("chain").and_then(|v| v.as_str()) == Some("filter_forward")
        {
            fwd_rules_json.push(rl.to_string());
        }
    }
    for required_chain in [
        "raw_prerouting",
        "raw_output",
        "check_wan_bogons",
        "nat_prerouting",
        "filter_input",
        "filter_forward",
        "filter_output",
        "nat_postrouting",
    ] {
        assert!(
            chain_names.iter().any(|c| c == required_chain),
            "missing chain {required_chain} in {chain_names:?}"
        );
    }
    let arp_json_raw = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        "/usr/sbin/nft",
        "-j",
        "list",
        "table",
        "arp",
        "firewall",
    ]);
    assert!(
        arp_json_raw.contains("arp_input"),
        "missing table arp firewall chain arp_input: {arp_json_raw}"
    );
    for required_set in ["revoked_rule_gens", "edl_deny_v4", "edl_deny_v6"] {
        assert!(
            set_names.iter().any(|s| s == required_set),
            "missing set {required_set} in {set_names:?}"
        );
    }

    let rev_idx = match fwd_rules_json
        .iter()
        .position(|s| s.contains("revoked_rule_gens"))
    {
        Some(i) => i,
        None => panic!("missing revoked_rule_gens rule"),
    };
    let est_idx = match fwd_rules_json
        .iter()
        .position(|s| s.contains("established"))
    {
        Some(i) => i,
        None => panic!("missing established rule"),
    };
    assert!(
        rev_idx < est_idx,
        "revoked_rule_gens must precede established"
    );
    assert!(
        fwd_rules_json
            .iter()
            .any(|s| s.contains("maxseg") && s.contains("rt")),
        "missing dynamic maxseg size set rt mtu"
    );

    // 5. Differential Packet & Instant Revocation (RULE-05):
    // 5a) Эталонный policy-core разрешает 10.0.0.10 -> 198.51.100.100:8080 и запрещает :9999
    let allowed_pkt = SimulatedPacket {
        ingress_iface: "lan0".to_owned(),
        vrf_name: None,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100)),
        proto: PROTO_TCP,
        src_port: Some(40000),
        dst_port: Some(8080),
        tcp_flags: Some(TcpFlags(TcpFlags::SYN)),
        tcp_mss: Some(1460),
        icmp_type: None,
        icmp_code: None,
        icmp_payload_len: 0,
        pmtud_mtu: None,
        hoplimit_or_ttl: 64,
        is_fragment: false,
        conn_state: SimulatedConnState::New,
        direction: FlowDirection::Original,
        is_dnat_marked: false,
        ct_rule_uid: None,
        ct_rule_gen: None,
    };
    let denied_pkt = SimulatedPacket {
        dst_port: Some(9999),
        ..allowed_pkt.clone()
    };
    assert_eq!(
        evaluate_packet(&ir, &RuntimeEvaluationEnv::default(), &allowed_pkt).verdict,
        Verdict::Allow
    );
    assert_eq!(
        evaluate_packet(&ir, &RuntimeEvaluationEnv::default(), &denied_pkt).verdict,
        Verdict::Drop
    );

    // 5b) Поднимаем долгоживущий TCP сервер в lab-wan:8080 и клиента в lab-lan
    eprintln!("[ORACLE] 5b. starting wan server & lan client...");
    let srv_script = r#"
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 8080))
s.listen(4)
print('READY', flush=True)
while True:
    c, _ = s.accept()
    c.settimeout(5)
    try:
        while True:
            d = c.recv(1024)
            if not d: break
            c.sendall(b'ECHO:' + d)
    except Exception:
        pass
    c.close()
"#;
    let mut srv = match Command::new("sudo")
        .args([
            "-n", "ip", "netns", "exec", "lab-wan", "python3", "-u", "-c", srv_script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn wan server: {e}"),
    };
    let mut ready_buf = [0u8; 6];
    if let Some(stdout) = srv.stdout.as_mut() {
        let _ = stdout.read_exact(&mut ready_buf);
    }
    let _srv_guard = ChildGuard(Some(srv));

    // Запускаем клиента в lab-lan, который шлёт "PING1", ждёт команду по stdin, затем шлёт "PING2"
    let cli_script = r#"
import socket, sys
s = socket.socket()
s.settimeout(1.5)
s.connect(('198.51.100.100', 8080))
s.sendall(b'PING1\n')
r1 = s.recv(64).decode()
print('R1:' + r1.strip(), flush=True)
sys.stdin.readline()
try:
    s.sendall(b'PING2\n')
    r2 = s.recv(64).decode()
    print('R2:' + r2.strip(), flush=True)
except Exception as e:
    print('R2_BLOCKED:' + type(e).__name__, flush=True)
"#;
    let mut cli = match Command::new("sudo")
        .args([
            "-n", "ip", "netns", "exec", "lab-lan", "python3", "-u", "-c", cli_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn lan client: {e}"),
    };

    let mut r1_buf = String::new();
    if let Some(stdout) = cli.stdout.as_mut() {
        let mut byte = [0u8; 1];
        while stdout.read(&mut byte).unwrap_or(0) > 0 {
            r1_buf.push(byte[0] as char);
            if byte[0] == b'\n' {
                break;
            }
        }
    }
    assert!(
        r1_buf.contains("R1:ECHO:PING1"),
        "expected R1 echo, got {r1_buf}"
    );

    // 5c) Проверяем что запрещённый порт 9999 реально не проходит через lab-fw
    let deny_probe = match Command::new("sudo")
        .args([
            "-n",
            "ip",
            "netns",
            "exec",
            "lab-lan",
            "python3",
            "-c",
            "import socket; s=socket.socket(); s.settimeout(0.4); print(s.connect_ex(('198.51.100.100', 9999)))",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run port 9999 probe: {e}"),
    };
    let probe_code = String::from_utf8_lossy(&deny_probe.stdout);
    assert_ne!(
        probe_code.trim(),
        "0",
        "port 9999 must be dropped by filter_forward"
    );

    // 5d) Мгновенный отзыв RULE-05: @revoked_rule_gens + ctnetlink delete
    let revoke_json = tmp_dir.join("revoke.json");
    let revoke_req = PrivilegedRequest::RevokeImmediate {
        table_name: "firewall".to_owned(),
        labels: vec![rule_label],
    };
    let _ = fs::write(
        &revoke_json,
        serde_json::to_vec(&revoke_req).unwrap_or_default(),
    );
    let revoke_path_str = revoke_json.to_string_lossy().to_string();
    eprintln!("[ORACLE] 5d. invoking Rule-05 immediate revoke...");
    let rev_out = run_sudo(&[
        "ip",
        "netns",
        "exec",
        "lab-fw",
        priv_bin,
        "--oneshot-request",
        &revoke_path_str,
    ]);
    assert!(rev_out.contains("revocation enforced"), "rev_out={rev_out}");

    // Просим клиента послать PING2 в УЖЕ ОТКРЫТЫЙ TCP-сокет!
    eprintln!("[ORACLE] 5e. testing PING2 after revoke...");
    if let Some(stdin) = cli.stdin.as_mut() {
        let _ = stdin.write_all(b"go\n");
        let _ = stdin.flush();
    }
    let cli_res = match cli.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("wait cli: {e}"),
    };
    let cli_out = String::from_utf8_lossy(&cli_res.stdout);
    assert!(
        cli_out.contains("R2_BLOCKED:"),
        "ESTABLISHED flow should be terminated immediately after revoke, got: {cli_out}"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
    std::thread::sleep(Duration::from_millis(50));
}
