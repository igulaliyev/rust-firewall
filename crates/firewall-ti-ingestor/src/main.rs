//! Демон `firewall-ti-ingestor` (непривилегированный загрузчик EDL/STIX/MISP/GeoIP/RPZ).

use std::path::PathBuf;

use firewall_ti_ingestor::{HotDomainFilter, SuffixRadixSnapshot};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let snapshot_path = std::env::var_os("FIREWALL_TI_SNAPSHOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/firewall-ti/domains.fwds"));

    let filter = HotDomainFilter::default();
    if let Ok(bytes) = std::fs::read(&snapshot_path)
        && let Some(snap) = SuffixRadixSnapshot::from_bytes(&bytes)
    {
        filter.swap_snapshot(snap);
    }
    eprintln!(
        "firewall-ti-ingestor ready (active_domains={})",
        filter.domain_count()
    );
    let _ = tokio::signal::ctrl_c().await;
}
