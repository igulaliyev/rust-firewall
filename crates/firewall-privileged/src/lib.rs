//! Привилегированный брокер системных границ (`firewall-privileged`).

pub mod error;
pub mod ipc;
pub mod sysctl;
pub mod trace_watchdog;

pub use error::PrivilegedError;
pub use ipc::{
    BrokerConfig, FLUSH_CONNTRACK_COOLDOWN_SECS, IPC_IO_TIMEOUT_SECS, MAX_CONCURRENT_IPC_CONNS,
    MAX_IPC_FRAME_BYTES, PrivilegedRequest, PrivilegedResponse, process_request,
    resolve_allowed_uids, run_broker_server, verify_peer_uid,
};
pub use sysctl::{
    SysctlDrift, SysctlPlan, apply_sysctl_plan, detect_sysctl_drift, plan_boot_lockdown,
    plan_policy_sysctls, read_total_ram_mb,
};
pub use trace_watchdog::{MAX_TRACE_TTL_SECS, SharedDataplaneState, TraceWatchdog};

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
}
