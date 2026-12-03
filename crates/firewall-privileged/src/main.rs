//! Точка входа привилегированного демона `firewall-privileged` и oneshot-режима для `netns`.

use std::path::PathBuf;
use std::sync::Arc;

use firewall_privileged::{
    BrokerConfig, PrivilegedRequest, PrivilegedResponse, SharedDataplaneState, TraceWatchdog,
    apply_sysctl_plan, plan_boot_lockdown, process_request, run_broker_server,
};
use tokio::sync::Mutex;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proc_root = PathBuf::from("/proc/sys");

    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--oneshot-request" {
        let raw = std::fs::read_to_string(&args[2])?;
        let req: PrivilegedRequest = serde_json::from_str(&raw)?;
        let dp_state = Arc::new(Mutex::new(SharedDataplaneState::default()));
        let watchdog = Arc::new(Mutex::new(TraceWatchdog::new(Arc::clone(&dp_state))));
        let resp = process_request(req, &dp_state, &watchdog, &proc_root).await;
        println!("{}", serde_json::to_string_pretty(&resp)?);
        if let PrivilegedResponse::Error { message } = resp {
            return Err(message.into());
        }
        return Ok(());
    }

    // При штатном старте включаем Boot Lockdown (ip_forward = 0) до подъёма датаплейна
    let _ = apply_sysctl_plan(&proc_root, &plan_boot_lockdown(), false);

    let sock_path = std::env::var("FW_PRIVILEGED_SOCK").map_or_else(
        |_| PathBuf::from("/run/firewall/privileged.sock"),
        PathBuf::from,
    );
    let allowed_uid: u32 = std::env::var("FW_AGENT_UID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| rustix::process::getuid().as_raw());

    run_broker_server(BrokerConfig {
        socket_path: sock_path,
        allowed_uid,
        proc_sys_root: proc_root,
    })
    .await?;

    Ok(())
}
