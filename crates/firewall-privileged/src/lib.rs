//! Привилегированный брокер системных границ (`firewall-privileged`).

pub mod error;
pub mod ipc;
pub mod sysctl;
pub mod trace_watchdog;

pub use error::PrivilegedError;
pub use ipc::{
    BrokerConfig, PrivilegedRequest, PrivilegedResponse, process_request, run_broker_server,
    verify_peer_uid,
};
pub use sysctl::{
    SysctlPlan, apply_sysctl_plan, plan_boot_lockdown, plan_policy_sysctls, read_total_ram_mb,
};
pub use trace_watchdog::{MAX_TRACE_TTL_SECS, SharedDataplaneState, TraceWatchdog};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use firewall_config::empty_test_config;
    use policy_ir::{CompileContext, compile_policy};
    use tokio::net::{UnixListener, UnixStream};

    use super::*;

    #[test]
    fn boot_lockdown_sets_ip_forward_zero_and_policy_enables_forwarding()
    -> Result<(), PrivilegedError> {
        let dir = std::env::temp_dir().join(format!("fw-sysctl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("net/ipv4"))?;
        fs::create_dir_all(dir.join("net/ipv4/conf/all"))?;
        fs::create_dir_all(dir.join("net/ipv6/conf/all"))?;
        fs::create_dir_all(dir.join("net/netfilter"))?;

        fs::write(dir.join("net/ipv4/ip_forward"), b"1\n")?;
        fs::write(dir.join("net/ipv4/tcp_syncookies"), b"1\n")?;
        fs::write(dir.join("net/ipv4/conf/all/rp_filter"), b"0\n")?;
        fs::write(dir.join("net/ipv6/conf/all/forwarding"), b"1\n")?;
        fs::write(
            dir.join("net/netfilter/nf_conntrack_tcp_be_liberal"),
            b"1\n",
        )?;
        fs::write(dir.join("net/netfilter/nf_conntrack_max"), b"65536\n")?;
        fs::write(
            dir.join("net/netfilter/nf_conntrack_tcp_timeout_established"),
            b"432000\n",
        )?;
        fs::write(
            dir.join("net/netfilter/nf_conntrack_tcp_timeout_syn_recv"),
            b"60\n",
        )?;
        fs::write(dir.join("net/netfilter/nf_conntrack_udp_timeout"), b"30\n")?;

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

        // 2. После валидной политики
        let cfg = empty_test_config("fw-1", "cl-1");
        let ir = match compile_policy(&cfg, &CompileContext::default()) {
            Ok(ir) => ir,
            Err(e) => panic!("unexpected compile error: {e:?}"),
        };
        apply_sysctl_plan(&dir, &plan_policy_sysctls(&ir, 4096), false)?;
        assert_eq!(fs::read_to_string(dir.join("net/ipv4/ip_forward"))?, "1");
        assert_eq!(
            fs::read_to_string(dir.join("net/netfilter/nf_conntrack_max"))?,
            "262144"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn so_peercred_allows_matching_uid_and_rejects_mismatched_uid()
    -> Result<(), PrivilegedError> {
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
        let uid = verify_peer_uid(&server_stream, current_uid)?;
        assert_eq!(uid, current_uid);

        let bogus_uid = current_uid.wrapping_add(1);
        match verify_peer_uid(&server_stream, bogus_uid) {
            Err(PrivilegedError::UnauthorizedPeer { .. }) => {}
            other => panic!("must reject wrong uid, got {other:?}"),
        }

        let _ = fs::remove_file(&sock_path);
        Ok(())
    }
}
