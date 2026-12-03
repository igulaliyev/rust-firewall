//! Точка входа демона `firewall-agent`.

use firewall_agent::PolicyOrchestrator;
use firewall_config::SystemSlot;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base_dir = std::env::var("FW_STATE_DIR").unwrap_or_else(|_| "/var/lib/firewall".to_owned());
    let _orch = PolicyOrchestrator::new(base_dir, SystemSlot::SlotA);
    Ok(())
}
