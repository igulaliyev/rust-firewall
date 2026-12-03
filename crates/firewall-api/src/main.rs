//! Точка входа HTTP Control Plane (`firewall-api`).

use std::path::PathBuf;
use std::sync::Arc;

use firewall_agent::{DirectNetlinkExecutor, PolicyOrchestrator};
use firewall_config::SystemSlot;
use firewall_crypto::HybridKeyPair;
use firewall_diag::HeadersOnlyPcapRing;
use firewall_telemetry::AuditRing;
use firewall_update::SlotManager;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use firewall_api::{ApiServerState, AuthManager, SubnetRateLimiter, serve_http};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token_path = PathBuf::from(
        std::env::var("FW_BOOTSTRAP_TOKEN_PATH")
            .unwrap_or_else(|_| "/run/firewall/bootstrap.token".to_owned()),
    );
    let (auth, _token) = AuthManager::initialize_with_bootstrap(Some(&token_path))?;

    let signer = HybridKeyPair::generate()?;
    let hsm = firewall_crypto::Tpm2Hsm::connect(&firewall_crypto::Tpm2Endpoint::Device(
        std::env::var("FW_TPM_DEVICE").unwrap_or_else(|_| "/dev/tpmrm0".to_owned()),
    ))?;

    let state_dir =
        std::env::var("FW_STATE_DIR").unwrap_or_else(|_| "/var/lib/firewall".to_owned());
    let st = Arc::new(Mutex::new(ApiServerState {
        orchestrator: PolicyOrchestrator::new(&state_dir, SystemSlot::SlotA),
        executor: DirectNetlinkExecutor::default(),
        hsm,
        signer,
        auth,
        rate_limiter: SubnetRateLimiter::new(60, 5),
        audit: AuditRing::new(4096, 1, Zeroizing::new([0x22u8; 32]), None),
        pcap_ring: HeadersOnlyPcapRing::new(32 * 1024 * 1024, 900),
        slot_manager: SlotManager::new(&state_dir),
        ui_dist_dir: PathBuf::from("/usr/share/firewall/gateway-ui/dist"),
        bootstrap_token_file: Some(token_path),
        dropped_events_total: 0,
    }));

    let listen = std::env::var("FW_API_LISTEN").unwrap_or_else(|_| "127.0.0.1:8443".to_owned());
    serve_http(&listen, st).await?;
    Ok(())
}
