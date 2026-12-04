//! Привилегированный брокер системных границ (`firewall-privileged`).

pub mod error;
pub mod ipc;
pub mod p1_ops;
pub mod p2_ops;
pub mod sysctl;
pub mod trace_watchdog;

pub use error::PrivilegedError;
pub use ipc::{
    BrokerConfig, FLUSH_CONNTRACK_COOLDOWN_SECS, IPC_IO_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNS,
    MAX_IPC_FRAME_BYTES, PrivilegedRequest, PrivilegedResponse, process_request,
    process_request_for_peer, resolve_allowed_uids, run_broker_server, verify_peer_uid,
};
pub use p1_ops::{
    HaPromoteFilterReport, MAX_SCM_RIGHTS_FDS, SanitizedHaPromoteItem,
    filter_and_sanitize_ha_promote_entries, recv_scm_rights_fds, send_scm_rights_fds,
};
pub use p2_ops::{
    XdpLoadedState, attach_tc_edt_and_rtt, check_br_netfilter_disabled,
    exec_apply_p2_bridge_and_vrf, insns_to_le_bytes, load_and_attach_pwru_kfree_skb,
    load_tc_egress_edt_prog, load_tc_ingress_policer_prog, load_tc_rtt_telemetry_prog,
};
pub use sysctl::{
    SysctlDrift, SysctlPlan, apply_sysctl_plan, detect_sysctl_drift, plan_boot_lockdown,
    plan_policy_sysctls, read_total_ram_mb,
};
pub use trace_watchdog::{MAX_TRACE_TTL_SECS, PwruHandles, SharedDataplaneState, TraceWatchdog};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use firewall_config::empty_test_config;
    use firewall_netlink::NftraceFilter;
    use policy_ir::{CompileContext, compile_policy};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Mutex;

    use super::*;

    #[test]
    fn boot_lockdown_and_ordered_linux_612_sysctl_matrix_with_drift_detection()
    -> Result<(), PrivilegedError> {
        let dir = std::env::temp_dir().join(format!("fw-sysctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("net/ipv4/conf/all"))?;
        fs::create_dir_all(dir.join("net/ipv4/conf/default"))?;
        fs::create_dir_all(dir.join("net/ipv6/conf/all"))?;
        fs::create_dir_all(dir.join("net/ipv6/conf/default"))?;
        fs::create_dir_all(dir.join("net/netfilter"))?;
        fs::create_dir_all(dir.join("kernel/yama"))?;
        fs::create_dir_all(dir.join("net/core"))?;

        for (rel, init) in [
            ("net/ipv4/ip_forward", "1\n"),
            ("net/ipv4/tcp_syncookies", "1\n"),
            ("net/ipv4/conf/all/rp_filter", "1\n"),
            ("net/ipv6/conf/all/forwarding", "1\n"),
            ("net/ipv6/conf/default/forwarding", "1\n"),
            ("net/netfilter/nf_conntrack_tcp_be_liberal", "1\n"),
            ("net/netfilter/nf_conntrack_tcp_loose", "1\n"),
            ("net/netfilter/nf_conntrack_max", "65536\n"),
            (
                "net/netfilter/nf_conntrack_tcp_timeout_established",
                "432000\n",
            ),
            ("net/netfilter/nf_conntrack_tcp_timeout_syn_recv", "60\n"),
            ("net/netfilter/nf_conntrack_tcp_timeout_fin_wait", "120\n"),
            ("net/netfilter/nf_conntrack_udp_timeout", "30\n"),
            ("net/netfilter/nf_conntrack_udp_timeout_stream", "180\n"),
            ("net/netfilter/nf_conntrack_icmp_timeout", "30\n"),
            ("kernel/kptr_restrict", "0\n"),
            ("kernel/dmesg_restrict", "0\n"),
            ("kernel/yama/ptrace_scope", "0\n"),
            ("kernel/unprivileged_bpf_disabled", "0\n"),
            ("net/core/bpf_jit_harden", "0\n"),
        ] {
            fs::write(dir.join(rel), init.as_bytes())?;
        }

        // 1. Boot Lockdown
        apply_sysctl_plan(&dir, &plan_boot_lockdown(), true)?;
        assert_eq!(fs::read_to_string(dir.join("net/ipv4/ip_forward"))?, "0");
        assert_eq!(
            fs::read_to_string(dir.join("net/ipv6/conf/all/forwarding"))?,
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_tcp_be_liberal"))?,
            "0"
        );
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_tcp_loose"))?,
            "0"
        );
        assert_eq!(fs::read_to_string(dir.join("kernel/kptr_restrict"))?, "2");

        // 2. После валидной политики
        let cfg = empty_test_config("fw-1", "cl-1");
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("unexpected compile error: {e:?}"),
        };
        let plan = plan_policy_sysctls(&ir, 4096);
        // Проверяем, что conf/all/rp_filter = 0 и nf_conntrack_tcp_loose = 0
        assert!(
            plan.entries
                .iter()
                .any(|(k, v)| k == "net/ipv4/conf/all/rp_filter" && v == "0")
        );
        assert!(
            plan.entries
                .iter()
                .any(|(k, v)| k == "net/netfilter/nf_conntrack_tcp_loose" && v == "0")
        );

        apply_sysctl_plan(&dir, &plan, false)?;
        assert_eq!(fs::read_to_string(dir.join("net/ipv4/ip_forward"))?, "1");
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_max"))?,
            "262144"
        );
        assert!(detect_sysctl_drift(&dir, &plan).is_empty());

        // Симулируем дрейф
        fs::write(dir.join("net/netfilter/nf_conntrack_tcp_loose"), b"1")?;
        let drift = detect_sysctl_drift(&dir, &plan);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].key, "net/netfilter/nf_conntrack_tcp_loose");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn so_peercred_multi_uid_and_nftrace_empty_filter_rejected() -> Result<(), PrivilegedError>
    {
        let sock_path: PathBuf =
            std::env::temp_dir().join(format!("fw-peercred-test-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)?;

        let client_fut = UnixStream::connect(&sock_path);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let _client = client_res?;
        let (server_stream, _) = accept_res?;

        let current_uid = rustix::process::getuid().as_raw();
        let uid = verify_peer_uid(&server_stream, &[current_uid.wrapping_add(5), current_uid])?;
        assert_eq!(uid, current_uid);

        let bogus_uid = current_uid.wrapping_add(1);
        match verify_peer_uid(&server_stream, &[bogus_uid]) {
            Err(PrivilegedError::UnauthorizedPeer { .. }) => {}
            other => panic!("must reject wrong uid, got {other:?}"),
        }

        // Пустой NftraceFilter обязан отклоняться, а валидный — ограничиваться MAX_TRACE_TTL_SECS (30с)
        let dp = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let mut wd = TraceWatchdog::new(Arc::clone(&dp));
        assert!(wd.enable(10, NftraceFilter::default()).await.is_err());
        let actual_ttl = wd
            .enable(
                999,
                NftraceFilter {
                    iif: Some("wan0".to_owned()),
                    ..Default::default()
                },
            )
            .await?;
        assert_eq!(actual_ttl, MAX_TRACE_TTL_SECS);
        wd.disable().await?;

        let _ = fs::remove_file(&sock_path);
        Ok(())
    }

    #[test]
    fn scm_rights_fd_handoff_and_ha_promote_sanitization_work() -> Result<(), PrivilegedError> {
        use std::io::{Read as _, Write as _};
        use std::net::{IpAddr, Ipv4Addr};
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixStream as StdUnixStream;

        use firewall_netlink::ConntrackEntrySummary;
        use firewall_netlink::uapi::{
            AF_INET, MARK_IPS_BYPASS, MARK_IPS_DEEP_DPI_REQ, META_IPS_VERDICT_PENDING,
            TCP_CONNTRACK_ESTABLISHED,
        };
        use ipnet::IpNet;
        use policy_ir::CtRuleLabel;

        // 1. Safe SCM_RIGHTS: передаём pipe/socket FD через UnixStream pair без единого unsafe!
        let (tx, rx) = StdUnixStream::pair()?;
        let (mut payload_w, payload_r) = StdUnixStream::pair()?;
        payload_w.write_all(b"nfq-ok")?;
        send_scm_rights_fds(&tx, b"Q100", &[payload_r.as_fd()])?;

        let (tag, mut fds) = recv_scm_rights_fds(&rx, 64)?;
        assert_eq!(tag, b"Q100");
        assert_eq!(fds.len(), 1);
        let mut received_sock = StdUnixStream::from(fds.remove(0));
        let mut got = [0u8; 6];
        received_sock.read_exact(&mut got)?;
        assert_eq!(&got, b"nfq-ok");

        // 2. HA Promote санитарный фильтр:
        let revoked_lbl = CtRuleLabel::new(42, 7);
        let revoked_cidr: IpNet = "198.51.100.50/32"
            .parse()
            .unwrap_or_else(|e| panic!("bad ipnet: {e}"));
        let quarantine_cidr: IpNet = "10.10.0.99/32"
            .parse()
            .unwrap_or_else(|e| panic!("bad ipnet: {e}"));

        let mk =
            |src: Ipv4Addr, proto: u8, tcp_st: Option<u8>, mark: u32, lbl: Option<[u8; 16]>| {
                ConntrackEntrySummary {
                    family: AF_INET,
                    ct_id: Some(1),
                    labels: lbl,
                    mark: Some(mark),
                    status: None,
                    timeout_secs: Some(120),
                    l4_proto: Some(proto),
                    src_ip: Some(IpAddr::V4(src)),
                    dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                    reply_src_ip: None,
                    reply_dst_ip: None,
                    src_port: Some(40000),
                    dst_port: Some(443),
                    tcp_state: tcp_st,
                    tuple_orig_raw: vec![1, 2, 3, 4],
                    tuple_reply_raw: vec![5, 6, 7, 8],
                    zone_raw: None,
                }
            };

        let entries = vec![
            // Отозван по label
            mk(
                Ipv4Addr::new(10, 10, 0, 10),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                Some(revoked_lbl.to_be_bytes()),
            ),
            // Отозван по CIDR
            mk(
                Ipv4Addr::new(198, 51, 100, 50),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                None,
            ),
            // В карантине @posture_quarantine
            mk(
                Ipv4Addr::new(10, 10, 0, 99),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                0,
                None,
            ),
            // Легитимный TCP ESTABLISHED с DEEP_DPI_REQ | BYPASS | SENTINEL -> BYPASS обязан сняться!
            mk(
                Ipv4Addr::new(10, 10, 0, 20),
                6,
                Some(TCP_CONNTRACK_ESTABLISHED),
                MARK_IPS_DEEP_DPI_REQ | MARK_IPS_BYPASS | META_IPS_VERDICT_PENDING,
                None,
            ),
            // Легитимный TCP SYN_SENT (state=1) -> BE_LIBERAL НЕ должен выставляться!
            mk(Ipv4Addr::new(10, 10, 0, 21), 6, Some(1), 0x01, None),
        ];

        let rep = filter_and_sanitize_ha_promote_entries(
            &entries,
            &[revoked_cidr],
            &[quarantine_cidr],
            &[revoked_lbl],
        );
        assert_eq!(rep.dropped_revoked, 2);
        assert_eq!(rep.dropped_quarantined, 1);
        assert_eq!(rep.cleared_bypass_for_dpi, 1);
        assert_eq!(rep.accepted.len(), 2);
        assert_eq!(rep.accepted[0].sanitized_mark, MARK_IPS_DEEP_DPI_REQ);
        assert!(rep.accepted[0].set_tcp_be_liberal);
        assert!(!rep.accepted[1].set_tcp_be_liberal);
        Ok(())
    }
}
