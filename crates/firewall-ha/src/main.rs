//! Демон `firewall-ha` (Active/Passive кластер без Keepalived/VRRP, `<= 1360 Б` WG/mTLS синхронизация).

use firewall_ha::{HaStateMachine, StandbyExternalConntrackCache};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let node_id = std::env::var("FIREWALL_NODE_ID").unwrap_or_else(|_| "fw-node-a".to_owned());
    let initial_active = std::env::var("FIREWALL_HA_INITIAL_ACTIVE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let sm = HaStateMachine::new(node_id, initial_active, 3);
    let cache = StandbyExternalConntrackCache::default();
    eprintln!(
        "firewall-ha ready (node={} state={:?} standby_ct_entries={})",
        sm.node_id,
        sm.state,
        cache.len()
    );
    let _ = tokio::signal::ctrl_c().await;
}
