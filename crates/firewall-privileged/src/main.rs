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
    if args.len() >= 3 && args[1] == "--oneshot-request" {
        let f = std::fs::File::open(&args[2])?;
        let mut raw = Vec::new();
        f.take((MAX_IPC_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_IPC_FRAME_BYTES {
            return Err("превышен максимальный размер oneshot-запроса (8 МиБ)".into());
        }
        let req: PrivilegedRequest = serde_json::from_slice(&raw)?;
        if matches!(req, PrivilegedRequest::EnableNftrace { .. }) {
            return Err(
                "EnableNftrace запрещён в --oneshot-request (невозможен контроль TraceWatchdog)"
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

    run_broker_server(BrokerConfig {
        socket_path: sock_path,
        allowed_uids,
        proc_sys_root: proc_root,
    })
    .await?;

    Ok(())
}

fn parse_allowed_uids() -> Vec<u32> {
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
    resolve_allowed_uids(&["root", "_fwagent", "_fwl7", "_fwha"], &[0, 940, 944, 946])
}
