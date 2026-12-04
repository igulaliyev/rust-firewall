//! Точка входа демона `firewall-agent` (и режима `--telemetry` только в RAM).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use firewall_agent::{
    AgentDaemonState, AgentServerConfig, DataplaneExecutor as _, PolicyOrchestrator,
    UdsBrokerExecutor, current_unix_sec, run_agent_server,
};
use firewall_config::SystemSlot;
use firewall_crypto::{
    DeviceKeyStore, HardwareSecurityModule, NV_INDEX_REVISION_EPOCH, NV_INDEX_REVOCATION_EPOCH,
    Tpm2Endpoint, Tpm2Hsm,
};
use firewall_privileged::resolve_allowed_uids;
use firewall_telemetry::{
    BoundedTelemetryQueue, PrivacyMode, SecurityEvent, SecurityEventRing, sd_notify,
};
use tokio::sync::Mutex;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--telemetry") {
        return run_ram_only_telemetry_mode().await;
    }

    let base_dir = std::env::var("FW_STATE_DIR").unwrap_or_else(|_| "/var/lib/firewall".to_owned());
    let broker_sock = std::env::var("FW_PRIVILEGED_SOCK")
        .unwrap_or_else(|_| "/run/firewall/privileged.sock".to_owned());
    let agent_sock =
        std::env::var("FW_AGENT_SOCK").unwrap_or_else(|_| "/run/firewall/agent.sock".to_owned());
    let sshd_dir =
        std::env::var("FW_SSHD_RUNTIME_DIR").unwrap_or_else(|_| "/run/firewall/sshd".to_owned());

    let slot = detect_active_slot();
    let mut hsm = open_hsm()?;

    let keystore_dir = PathBuf::from(&base_dir).join("keystore");
    let keystore = DeviceKeyStore::load_or_init(&keystore_dir, hsm.as_mut(), current_unix_sec())?;

    let min_rev_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVISION_EPOCH)?;
    let min_ov_epoch = hsm.read_or_init_nv_counter(NV_INDEX_REVOCATION_EPOCH)?;

    let mut executor = UdsBrokerExecutor::new(broker_sock);
    let mut orchestrator = PolicyOrchestrator::new(&base_dir, slot).with_sshd_runtime_dir(sshd_dir);

    // Fail-closed холодное восстановление: если на диске уже есть index.json или pending_commit.json,
    // любая ошибка восстановления обязана активировать Boot Lockdown и завершить запуск ошибкой!
    let slot_dir = orchestrator.store.slot_dir();
    if slot_dir.join("index.json").exists() || slot_dir.join("pending_commit.json").exists() {
        if let Err(err) = orchestrator.bootstrap_from_disk(
            &keystore.device_signer().public_key(),
            min_rev_epoch,
            min_ov_epoch,
            &mut executor,
        ) {
            let _ = executor.enforce_boot_lockdown();
            return Err(format!("fail-closed SafeRecoveryLockdown при старте: {err}").into());
        }
    }

    let state = Arc::new(Mutex::new(AgentDaemonState {
        orchestrator,
        keystore,
        hsm,
        executor,
    }));

    run_agent_server(
        AgentServerConfig {
            socket_path: PathBuf::from(agent_sock),
            allowed_uids: parse_allowed_uids(),
        },
        state,
    )
    .await?;

    Ok(())
}

/// Облегчённый RAM-only режим `--telemetry` (без записи в `/var/lib/firewall` и без Linux capabilities):
/// поднимает lock-free `BoundedTelemetryQueue` и `SecurityEventRing` с `PrivacyMode::Anonymized` (`Crypto-PAn`).
async fn run_ram_only_telemetry_mode() -> Result<(), Box<dyn std::error::Error>> {
    let queue: BoundedTelemetryQueue<SecurityEvent> = BoundedTelemetryQueue::new(4096);
    let mut ring = SecurityEventRing::new(4096, PrivacyMode::Anonymized)?;
    let _ = sd_notify("READY=1");
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tick.tick().await;
        for ev in queue.drain_batch(256) {
            let _ = ring.record(ev);
        }
        let _ = queue.take_dropped_delta();
        let _ = sd_notify("WATCHDOG=1");
    }
}

fn detect_active_slot() -> SystemSlot {
    if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline")
        && cmdline
            .split_whitespace()
            .any(|tok| tok == "fw.slot=b" || tok == "fw.slot=B")
    {
        return SystemSlot::SlotB;
    }
    SystemSlot::SlotA
}

fn open_hsm() -> Result<Box<dyn HardwareSecurityModule + Send>, Box<dyn std::error::Error>> {
    let tpm_dev = std::env::var("FW_TPM_DEVICE").unwrap_or_else(|_| "/dev/tpmrm0".to_owned());
    match Tpm2Hsm::connect(&Tpm2Endpoint::Device(tpm_dev.clone())) {
        Ok(tpm) => Ok(Box::new(tpm)),
        Err(tpm_err) => {
            #[cfg(all(not(feature = "appliance-release"), feature = "dev-mock-hsm"))]
            {
                let _ = tpm_err;
                Ok(Box::new(firewall_crypto::InMemoryHsm::new()))
            }
            #[cfg(not(all(not(feature = "appliance-release"), feature = "dev-mock-hsm")))]
            {
                Err(format!("недоступен аппаратный TPM 2.0 ({tpm_dev}): {tpm_err}").into())
            }
        }
    }
}

fn parse_allowed_uids() -> Vec<u32> {
    if let Ok(raw) = std::env::var("FW_AGENT_ALLOWED_UIDS") {
        let parsed: Vec<u32> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    resolve_allowed_uids(
        &["root", "_fwagent", "_fwapi", "_fwcli"],
        &[0, 940, 941, 943],
    )
}
