//! Точка входа привилегированного демона `firewall-privileged` и oneshot-режима для `netns`.

use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;

use firewall_netlink::{NftNetlinkClient, build_bootstrap_lockdown_table};
use firewall_privileged::{
    BrokerConfig, MAX_IPC_FRAME_BYTES, PrivilegedRequest, PrivilegedResponse, SharedDataplaneState,
    TraceWatchdog, apply_sysctl_plan, plan_boot_lockdown, process_request, resolve_allowed_uids,
    run_broker_server,
};
use tokio::sync::Mutex;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proc_root = PathBuf::from("/proc/sys");

    let args: Vec<String> = std::env::args().collect();
    #[cfg(not(feature = "appliance-release"))]
    if args.len() >= 3 && args[1] == "--p2-ebpf-selftest" {
        run_p2_ebpf_kernel_selftest(&args[2])?;
        return Ok(());
    }
    if args.len() >= 3 && args[1] == "--oneshot-request" {
        let f = std::fs::File::open(&args[2])?;
        let mut raw = Vec::new();
        f.take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_IPC_FRAME_BYTES {
            return Err("превышен максимальный размер oneshot-запроса (8 МиБ)".into());
        }
        let req: PrivilegedRequest = serde_json::from_slice(&raw)?;
        if matches!(
            req,
            PrivilegedRequest::EnableNftrace { .. } | PrivilegedRequest::EnablePwruTrace { .. }
        ) {
            return Err(
                "EnableNftrace/EnablePwruTrace запрещены в --oneshot-request (невозможен контроль TraceWatchdog)"
                    .into(),
            );
        }
        let dp_state = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let watchdog = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp_state))));
        let allowed = parse_allowed_uids();
        let resp = process_request(req, &dp_state, &watchdog, &proc_root, &allowed).await;
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let PrivilegedResponse::Error { message } = resp {
            return Err(message.into());
        }
        return Ok(());
    }

    // При штатном старте включаем fail-closed Boot Lockdown (ip_forward=0 + таблица DROP)
    apply_sysctl_plan(&proc_root, &plan_boot_lockdown(), false)?;
    let mut nft = NftNetlinkClient::open()?;
    nft.apply_atomic(&build_bootstrap_lockdown_table("firewall"))?;

    let sock_path = std::env::var("FW_PRIVILEGED_SOCK").map_or_else(
        |_| PathBuf::from("/run/firewall/privileged.sock"),
        PathBuf::from,
    );
    let allowed_uids = parse_allowed_uids();
    let ha_socket_path = std::env::var_os("FW_PRIVILEGED_HA_SOCK")
        .map(PathBuf::from)
        .or_else(|| {
            let p = PathBuf::from("/run/firewall-ha-ipc/privileged.sock");
            p.parent().is_some_and(std::path::Path::exists).then_some(p)
        });
    let ha_allowed_uids = parse_ha_allowed_uids();
    let dns_socket_path = std::env::var_os("FW_PRIVILEGED_DNS_SOCK")
        .map(PathBuf::from)
        .or_else(|| {
            let p = PathBuf::from("/run/firewall-dns-ipc/privileged.sock");
            p.parent().is_some_and(std::path::Path::exists).then_some(p)
        });
    let dns_allowed_uids = parse_dns_allowed_uids();

    run_broker_server(BrokerConfig {
        socket_path: sock_path,
        allowed_uids,
        ha_socket_path,
        ha_allowed_uids,
        dns_socket_path,
        dns_allowed_uids,
        proc_sys_root: proc_root,
    })
    .await?;

    Ok(())
}

fn parse_allowed_uids() -> Vec<u32> {
    #[cfg(not(feature = "appliance-release"))]
    {
        if let Ok(raw) = std::env::var("FW_ALLOWED_UIDS") {
            let parsed: Vec<u32> = raw
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect();
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if let Ok(raw) = std::env::var("FW_AGENT_UID")
            && let Ok(uid) = raw.trim().parse::<u32>()
        {
            return vec![0, uid];
        }
    }
    resolve_allowed_uids(&["root", "_fwagent"], &[0, 940])
}

fn parse_ha_allowed_uids() -> Vec<u32> {
    #[cfg(not(feature = "appliance-release"))]
    if let Ok(raw) = std::env::var("FW_HA_ALLOWED_UIDS") {
        let parsed: Vec<u32> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    resolve_allowed_uids(&["root", "_fwha"], &[0, 946])
}

fn parse_dns_allowed_uids() -> Vec<u32> {
    #[cfg(not(feature = "appliance-release"))]
    if let Ok(raw) = std::env::var("FW_DNS_ALLOWED_UIDS") {
        let parsed: Vec<u32> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    resolve_allowed_uids(&["root", "_fwdns"], &[0, 947])
}

/// Живой самотест Linux 6.12 eBPF/XDP/TC/pwru для `oracle_p2_netns` (исключён в `appliance-release`).
#[cfg(not(feature = "appliance-release"))]
fn run_p2_ebpf_kernel_selftest(ifname: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsRawFd as _;

    use firewall_bpf_sys::RingBufConsumer;
    use firewall_ebpf::{XDP_DROP, XDP_PASS};
    use firewall_privileged::{
        XdpLoadedState, attach_tc_edt_and_rtt, load_and_attach_pwru_kfree_skb,
        load_tc_egress_edt_prog, load_tc_ingress_policer_prog, load_tc_rtt_telemetry_prog,
    };
    use ipnet::IpNet;

    let ifindex: i32 = std::fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex"))?
        .trim()
        .parse()?;

    // 1. Загрузка XDP Early Filter в верификатор Linux 6.12
    let mut xdp = XdpLoadedState::load_into_kernel()?;
    let blocked_v4: IpNet = "198.51.100.50/32".parse()?;
    let blocked_v6: IpNet = "2001:db8:bad::1/128".parse()?;

    // Фаза 1: stage в неактивное поколение 1 -> Фаза 2: atomic flip gen 0 -> gen 1
    let g1 = xdp.stage_inactive_generation(&[blocked_v4, blocked_v6])?;
    if g1 != 1 {
        return Err(format!("expected staged gen 1, got {g1}").into());
    }
    xdp.flip_active_generation(1)?;

    // Сборка тестовых Ethernet+IPv4/IPv6 пакетов (64B)
    let mk_ipv4 = |src: [u8; 4], frag_hi: u8, frag_lo: u8| -> Vec<u8> {
        let mut pkt = vec![0u8; 64];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        pkt[14] = 0x45; // IPv4 IHL=5
        pkt[16] = 0x00;
        pkt[17] = 40;
        pkt[20] = frag_hi; // flags + frag offset hi
        pkt[21] = frag_lo; // frag offset lo
        pkt[22] = 64; // TTL
        pkt[23] = 6; // TCP
        pkt[26..30].copy_from_slice(&src);
        pkt[30..34].copy_from_slice(&[10, 10, 0, 1]);
        pkt
    };
    let mk_ipv6 = |src: [u8; 16], nexthdr: u8| -> Vec<u8> {
        let mut pkt = vec![0u8; 74];
        pkt[12] = 0x86;
        pkt[13] = 0xdd;
        pkt[14] = 0x60; // IPv6
        pkt[18] = 0;
        pkt[19] = 20;
        pkt[20] = nexthdr;
        pkt[21] = 64;
        pkt[22..38].copy_from_slice(&src);
        pkt[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt
    };
    let bad_v6_bytes: [u8; 16] = "2001:db8:bad::1".parse::<std::net::Ipv6Addr>()?.octets();

    let r_drop_v4 = xdp.test_run_packet(&mk_ipv4([198, 51, 100, 50], 0x40, 0x00))?; // DF=1, unfrag
    if r_drop_v4.retval != XDP_DROP as u32 {
        return Err(format!("expected XDP_DROP on blocked v4, got {}", r_drop_v4.retval).into());
    }
    let r_pass_v4 = xdp.test_run_packet(&mk_ipv4([198, 51, 100, 77], 0x40, 0x00))?;
    if r_pass_v4.retval != XDP_PASS as u32 {
        return Err(format!("expected XDP_PASS on clean v4, got {}", r_pass_v4.retval).into());
    }
    // Section 9 инвариант: IPv4-фрагмент (MF=1) даже от ЗАБЛОКИРОВАННОГО IP -> строго XDP_PASS!
    let r_frag_v4 = xdp.test_run_packet(&mk_ipv4([198, 51, 100, 50], 0x20, 0x00))?;
    if r_frag_v4.retval != XDP_PASS as u32 {
        return Err(format!(
            "Section 9 violated: IPv4 fragment returned {}",
            r_frag_v4.retval
        )
        .into());
    }
    let r_drop_v6 = xdp.test_run_packet(&mk_ipv6(bad_v6_bytes, 6))?;
    if r_drop_v6.retval != XDP_DROP as u32 {
        return Err(format!("expected XDP_DROP on blocked v6, got {}", r_drop_v6.retval).into());
    }
    // Section 9 инвариант: IPv6 Fragment Header (nexthdr=44) даже от ЗАБЛОКИРОВАННОГО IP -> строго XDP_PASS!
    let r_frag_v6 = xdp.test_run_packet(&mk_ipv6(bad_v6_bytes, 44))?;
    if r_frag_v6.retval != XDP_PASS as u32 {
        return Err(format!(
            "Section 9 violated: IPv6 frag header returned {}",
            r_frag_v6.retval
        )
        .into());
    }

    let stats = xdp.read_percpu_stats()?;
    if stats[1] < 1 || stats[2] < 1 || stats[3] < 2 {
        return Err(format!("unexpected XDP per-CPU stats: {stats:?}").into());
    }

    // Атомарный flip обратно на пустое поколение gen 0 -> 198.51.100.50 теперь XDP_PASS!
    let g0 = xdp.stage_inactive_generation(&[])?;
    xdp.flip_active_generation(g0)?;
    let r_after_flip = xdp.test_run_packet(&mk_ipv4([198, 51, 100, 50], 0x40, 0x00))?;
    if r_after_flip.retval != XDP_PASS as u32 {
        return Err(format!(
            "expected XDP_PASS after flip to gen0, got {}",
            r_after_flip.retval
        )
        .into());
    }

    // 2. Прикрепление XDP (SKB mode) к интерфейсу veth через pure-Rust rtnetlink
    xdp.attach_to_interface(ifindex, false)?;

    // 3. Загрузка и прикрепление TC egress EDT (sch_fq), TC ingress policer и TC RTT pref 250
    let (edt_fd, _edt_map) = load_tc_egress_edt_prog(1_000)?;
    let (_pol_fd, _pol_map) = load_tc_ingress_policer_prog(0)?;
    let (rtt_fd, rtt_rb) = load_tc_rtt_telemetry_prog(64 * 1024)?;
    let mut rtt_cons = RingBufConsumer::attach(rtt_rb, 64 * 1024)?;
    let _ = rtt_cons.drain_records(8);
    attach_tc_edt_and_rtt(ifindex, Some(edt_fd.as_raw_fd()), Some(rtt_fd.as_raw_fd()))?;

    // 4. Загрузка и подключение pwru raw_tracepoint "kfree_skb" + mmap RingBuf
    let (_pwru_prog, _pwru_link, _pwru_flt, pwru_rb) =
        load_and_attach_pwru_kfree_skb(0, 64 * 1024)?;
    let mut pwru_cons = RingBufConsumer::attach(pwru_rb, 64 * 1024)?;
    let _ = pwru_cons.drain_records(8);

    println!(
        "{}",
        serde_json::json!({
            "ebpf_selftest": "ok",
            "iface": ifname,
            "ifindex": ifindex,
            "xdp_stats": stats,
            "xdp_attached_skb": true,
            "tc_edt_fq_attached": true,
            "tc_rtt_pref250_attached": true,
            "pwru_kfree_skb_attached": true,
        })
    );
    Ok(())
}
