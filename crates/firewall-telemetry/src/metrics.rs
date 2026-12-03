//! Рендеринг метрик Prometheus без внешних зависимостей.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryMetricsSnapshot {
    pub active_revision: u64,
    pub dropped_events_total: u64,
    pub audit_entries_total: u64,
    pub revoked_rules_total: u64,
    pub commit_confirm_pending: bool,
    pub nftrace_active: bool,
}

impl TelemetryMetricsSnapshot {
    /// Сериализует метрики в Prometheus exposition text format (`v0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let pending_u8 = u8::from(self.commit_confirm_pending);
        let trace_u8 = u8::from(self.nftrace_active);
        format!(
            "# HELP firewall_active_revision Active confirmed configuration revision id.\n\
             # TYPE firewall_active_revision gauge\n\
             firewall_active_revision {}\n\
             # HELP firewall_telemetry_dropped_events_total Events dropped by non-blocking SPSC telemetry queue.\n\
             # TYPE firewall_telemetry_dropped_events_total counter\n\
             firewall_telemetry_dropped_events_total {}\n\
             # HELP firewall_audit_entries_total Total audit ring entries recorded.\n\
             # TYPE firewall_audit_entries_total counter\n\
             firewall_audit_entries_total {}\n\
             # HELP firewall_revoked_rules_total Total rule generations in @revoked_rule_gens.\n\
             # TYPE firewall_revoked_rules_total gauge\n\
             firewall_revoked_rules_total {}\n\
             # HELP firewall_commit_confirm_pending 1 if commit-confirm window is active.\n\
             # TYPE firewall_commit_confirm_pending gauge\n\
             firewall_commit_confirm_pending {}\n\
             # HELP firewall_nftrace_active 1 if diagnostic nftrace watchdog is armed.\n\
             # TYPE firewall_nftrace_active gauge\n\
             firewall_nftrace_active {}\n",
            self.active_revision,
            self.dropped_events_total,
            self.audit_entries_total,
            self.revoked_rules_total,
            pending_u8,
            trace_u8,
        )
    }
}
