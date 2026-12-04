//! Демон `firewall-ti-ingestor` (непривилегированный загрузчик EDL/STIX/MISP/GeoIP/RPZ).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firewall_ti_ingestor::{DomainEntry, HotDomainFilter, SuffixRadixSnapshot, parse_domain_feed};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize)]
struct TiRuntimeConfig {
    #[serde(default)]
    local_domain_feed_files: Vec<PathBuf>,
    #[serde(default)]
    never_block_domains: Vec<String>,
    #[serde(default = "default_refresh_secs")]
    refresh_interval_secs: u64,
}

const fn default_refresh_secs() -> u64 {
    60
}

#[derive(Serialize)]
struct TiStatusSnapshot {
    updated_at_unix: u64,
    active_domains: usize,
    snapshot_path: String,
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn run_ingestion_cycle(
    cfg_path: &Path,
    snapshot_path: &Path,
    status_path: &Path,
    filter: &HotDomainFilter,
) -> u64 {
    let cfg: TiRuntimeConfig = std::fs::read(cfg_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let mut entries: Vec<DomainEntry> = Vec::new();
    for feed_file in &cfg.local_domain_feed_files {
        if let Ok(text) = std::fs::read_to_string(feed_file) {
            let fid = feed_file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local-feed");
            entries.extend(parse_domain_feed(&text, fid, "ti", 200_000));
        }
    }

    if !entries.is_empty() {
        let snap = SuffixRadixSnapshot::compile(&entries, &cfg.never_block_domains);
        let raw = snap.to_bytes();
        let _ = atomic_write(snapshot_path, &raw);
        filter.swap_snapshot(snap);
    } else if let Ok(bytes) = std::fs::read(snapshot_path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        filter.swap_snapshot(snap);
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let status = TiStatusSnapshot {
        updated_at_unix: now_unix,
        active_domains: filter.domain_count(),
        snapshot_path: snapshot_path.display().to_string(),
    };
    if let Ok(status_json) = serde_json::to_vec_pretty(&status) {
        let _ = atomic_write(status_path, &status_json);
    }
    cfg.refresh_interval_secs.clamp(10, 3600)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));
    let status_path = snapshot_path.parent().map_or_else(
        || PathBuf::from("/run/firewall-ti/status.json"),
        |p| p.join("status.json"),
    );
    let cfg_path = std::env::var_os("FIREWALL_TI_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall/ti-config.json"));

    let filter = HotDomainFilter::default();
    let interval_secs = run_ingestion_cycle(&cfg_path, &snapshot_path, &status_path, &filter);
    eprintln!(
        "firewall-ti-ingestor ready (active_domains={}, refresh={}s)",
        filter.domain_count(),
        interval_secs
    );

    let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
    tick.tick().await; // пропускаем мгновенный первый тик
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let _ = run_ingestion_cycle(&cfg_path, &snapshot_path, &status_path, &filter);
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }
    ExitCode::SUCCESS
}
