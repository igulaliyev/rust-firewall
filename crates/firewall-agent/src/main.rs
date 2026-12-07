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
    Tpm2Endpoint, Tpm2Hsm, parse_pem_or_der_cert_bundle,
};
use firewall_privileged::resolve_allowed_uids;
use firewall_telemetry::{
    BoundedTelemetryQueue, HeavyKeeperTopK, PrivacyMode, SecurityEvent, SecurityEventRing,
    collect_system_health, compute_softirq_percent_delta, parse_telemetry_datagram, sd_notify,
};
use tokio::net::UnixDatagram;
use tokio::sync::Mutex;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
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
    let mut hsm = open_hsm(&base_dir)?;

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
            let _ = orchestrator.write_lockdown_sshd_files();
            let _ = executor.enforce_boot_lockdown();
            let _ = executor.reload_sshd();
            return Err(format!("fail-closed SafeRecoveryLockdown при старте: {err}").into());
        }
    } else {
        // Холодный OOBE-старт без политики на диске: генерируем fail-closed `/run/firewall/sshd/sshd_config`
        // (`SshMode::Disabled`, `DenyUsers *`) и уведомляем брокер остановить `sshd` (best-effort в dev-режиме).
        orchestrator.write_lockdown_sshd_files()?;
        let _ = executor.reload_sshd();
    }

    let state = Arc::new(Mutex::new(AgentDaemonState {
        orchestrator,
        keystore,
        hsm,
        executor,
        last_audit_key_derivation: None,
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
/// принимает события L7/IPS по неблокирующему `UnixDatagram`, агрегирует `HeavyKeeper Top-K`,
/// `SecurityEventRing` (`Crypto-PAn`) и дельту `softirq%`, публикуя `/run/firewall-telemetry/metrics.json`.
async fn run_ram_only_telemetry_mode() -> Result<(), Box<dyn std::error::Error>> {
    let sock_path = std::env::var_os("FW_TELEMETRY_SOCK")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/l7-guard.sock"));
    let metrics_path = std::env::var_os("FW_TELEMETRY_METRICS")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-telemetry/metrics.json"));

    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "запрещено связывать сокет телеметрии поверх симлинка {}",
                sock_path.display()
            )
            .into());
        }
        std::fs::remove_file(&sock_path)?;
    }
    let dgram_sock = UnixDatagram::bind(&sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660))?;
    }

    let queue: BoundedTelemetryQueue<SecurityEvent> = BoundedTelemetryQueue::new(4096);
    let mut ring = SecurityEventRing::new(4096, PrivacyMode::Anonymized)?;
    let mut top_src = HeavyKeeperTopK::new(4, 1024, 32);
    let mut prev_health = collect_system_health(std::path::Path::new("/proc"), 0);
    let mut total_dropped: u64 = 0;
    let mut dgram_buf = vec![0u8; 8192];

    let _ = sd_notify("READY=1");
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            recv_res = dgram_sock.recv(&mut dgram_buf) => {
                if let Ok(n) = recv_res
                    && let Ok(ev) = parse_telemetry_datagram(&dgram_buf[..n])
                {
                    let _ = queue.try_push(ev);
                }
            }
            _ = tick.tick() => {
                for ev in queue.drain_batch(512) {
                    if ring.record(ev).is_ok()
                        && let Some(anon_src) = ring.latest_src_ip()
                    {
                        top_src.observe(&anon_src.to_string(), 1);
                    }
                }
                total_dropped = total_dropped.saturating_add(queue.take_dropped_delta());
                let curr_health = collect_system_health(std::path::Path::new("/proc"), 0);
                let delta_softirq = compute_softirq_percent_delta(
                    &prev_health.per_core_softirq,
                    &curr_health.per_core_softirq,
                );
                prev_health = curr_health.clone();

                let snap_all = ring.snapshot();
                let recent_events: Vec<&SecurityEvent> = snap_all.iter().rev().take(128).collect();
                let metrics = serde_json::json!({
                    "ring_events": ring.len(),
                    "dropped_events_total": total_dropped,
                    "top_sources": top_src.top_items(),
                    "per_core_softirq_delta_x10": delta_softirq,
                    "mem_total_kb": curr_health.mem_total_kb,
                    "mem_available_kb": curr_health.mem_available_kb,
                    "psi_cpu_some_avg10_x100": curr_health.psi_cpu_some_avg10_x100,
                    "psi_mem_some_avg10_x100": curr_health.psi_mem_some_avg10_x100,
                    "flash_write_kb_per_sec": curr_health.flash_write_kb_per_sec,
                    "recent_events": recent_events,
                });
                if let Ok(bytes) = serde_json::to_vec_pretty(&metrics) {
                    let _ = write_metrics_0644_no_symlink(&metrics_path, &bytes);
                }
                let _ = sd_notify("WATCHDOG=1");
            }
        }
    }
    Ok(())
}

fn write_metrics_0644_no_symlink(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    for p in [&tmp, path] {
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("запрещена запись metrics поверх симлинка {}", p.display()),
            ));
        }
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

fn detect_active_slot() -> SystemSlot {
    if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline")
        && cmdline
            .split_whitespace()
            .any(|tok| tok == "fw.slot=b" || tok == "fw.slot=B")
    {
        return SystemSlot::SlotB;
    }
    // Резервное определение слота для Secure Boot Type #2 UKI через переменную systemd-boot LoaderEntrySelected
    const LOADER_ENTRY_SELECTED: &str =
        "/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
    if let Ok(raw) = std::fs::read(LOADER_ENTRY_SELECTED)
        && raw.len() >= 6
    {
        let u16s: Vec<u16> = raw[4..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&ch| ch != 0)
            .collect();
        let entry_name = String::from_utf16_lossy(&u16s);
        if entry_name.to_ascii_lowercase().contains("slot-b") {
            return SystemSlot::SlotB;
        }
    }
    SystemSlot::SlotA
}

fn parse_ek_pin_hex_file(
    path: &std::path::Path,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!("запрещён симлинк/не-файл EK-пина: {}", path.display()).into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!("некорректная длина SHA-256 EK-пина в {}", path.display()).into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("некорректный hex EK-пина в {}", path.display()))?;
    }
    Ok(Some(out))
}

fn persist_ek_pin_0600_no_symlink(
    path: &std::path::Path,
    ek_sha256: [u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("sha256.tmp");
    for p in [&tmp, path] {
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(
                format!("запрещена запись EK-пина поверх симлинка: {}", p.display()).into(),
            );
        }
    }
    let mut hex_str = String::with_capacity(65);
    for b in ek_sha256 {
        use core::fmt::Write as _;
        let _ = write!(hex_str, "{b:02x}");
    }
    hex_str.push('\n');
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(hex_str.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn load_tpm_ek_ca_bundle_no_symlink(
    path: &std::path::Path,
) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "запрещён симлинк/не-файл бандла TPM EK CA: {}",
                    path.display()
                )
                .into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }
    let raw = std::fs::read(path)?;
    let certs = parse_pem_or_der_cert_bundle(&raw)?;
    Ok(certs)
}

fn open_hsm(
    base_dir: &str,
) -> Result<Box<dyn HardwareSecurityModule + Send>, Box<dyn std::error::Error>> {
    let tpm_dev = std::env::var("FW_TPM_DEVICE").unwrap_or_else(|_| "/dev/tpmrm0".to_owned());
    let factory_pin_path = std::env::var_os("FW_TPM_EK_PIN_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/firewall/tpm_ek_sha256"));
    let ek_ca_bundle_path = std::env::var_os("FW_TPM_EK_CA_BUNDLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/firewall/tpm_ek_roots.pem"));
    let state_pin_path = PathBuf::from(base_dir).join("keystore/tpm_ek.sha256");

    let expected_pin = match parse_ek_pin_hex_file(&factory_pin_path)? {
        Some(pin) => Some(pin),
        None => parse_ek_pin_hex_file(&state_pin_path)?,
    };
    let ek_roots = load_tpm_ek_ca_bundle_no_symlink(&ek_ca_bundle_path)?;

    #[cfg(not(feature = "appliance-release"))]
    let allow_unverified_tofu = std::env::var_os("FW_ALLOW_UNVERIFIED_TPM_TOFU").is_some();
    #[cfg(feature = "appliance-release")]
    let allow_unverified_tofu = false;

    let tpm_res = if expected_pin.is_none() && ek_roots.is_empty() && !allow_unverified_tofu {
        Err(firewall_crypto::CryptoError::HsmError(format!(
            "TPM EK TOFU запрещён: отсутствует предпрошитый {} и отсутствуют доверенные Root CA производителей в {}",
            factory_pin_path.display(),
            ek_ca_bundle_path.display()
        )))
    } else {
        Tpm2Hsm::connect_with_ek_trust(
            &Tpm2Endpoint::Device(tpm_dev.clone()),
            expected_pin,
            &ek_roots,
            current_unix_sec(),
        )
    };

    match tpm_res {
        Ok(tpm) => {
            if !state_pin_path.exists() {
                let _ = persist_ek_pin_0600_no_symlink(&state_pin_path, tpm.ek_public_sha256());
            }
            Ok(Box::new(tpm))
        }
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
    #[cfg(not(feature = "appliance-release"))]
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
