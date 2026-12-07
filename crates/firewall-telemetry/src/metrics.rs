//! Рендеринг метрик Prometheus без внешних зависимостей.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Срез метрик одного сетевого интерфейса для экспорта в Prometheus.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfacePrometheusMetric {
    pub name: String,
    pub carrier_up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryMetricsSnapshot {
    pub active_revision: u64,
    pub dropped_events_total: u64,
    pub audit_entries_total: u64,
    pub revoked_rules_total: u64,
    pub commit_confirm_pending: bool,
    pub nftrace_active: bool,
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub conntrack_entries: u64,
    #[serde(default)]
    pub conntrack_max: u64,
    #[serde(default)]
    pub xdp_attached_interfaces: u64,
    #[serde(default)]
    pub xdp_pass_packets_total: u64,
    #[serde(default)]
    pub xdp_drop_v4_packets_total: u64,
    #[serde(default)]
    pub xdp_drop_v6_packets_total: u64,
    #[serde(default)]
    pub ips_nfq_active: bool,
    #[serde(default)]
    pub ips_nfq_queues: u64,
    #[serde(default)]
    pub interfaces: Vec<InterfacePrometheusMetric>,
}

fn sanitize_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_owned()
    } else {
        out
    }
}

impl TelemetryMetricsSnapshot {
    /// Сериализует метрики в Prometheus exposition text format (`v0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let pending_u8 = u8::from(self.commit_confirm_pending);
        let trace_u8 = u8::from(self.nftrace_active);
        let ips_u8 = u8::from(self.ips_nfq_active);
        let mut out = format!(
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
             firewall_nftrace_active {}\n\
             # HELP firewall_node_uptime_seconds Appliance kernel uptime in seconds.\n\
             # TYPE firewall_node_uptime_seconds gauge\n\
             firewall_node_uptime_seconds {}\n\
             # HELP firewall_conntrack_entries Current active Netfilter conntrack entries.\n\
             # TYPE firewall_conntrack_entries gauge\n\
             firewall_conntrack_entries {}\n\
             # HELP firewall_conntrack_max Configured maximum Netfilter conntrack table capacity.\n\
             # TYPE firewall_conntrack_max gauge\n\
             firewall_conntrack_max {}\n\
             # HELP firewall_xdp_attached_interfaces Number of network interfaces with active XDP program attached.\n\
             # TYPE firewall_xdp_attached_interfaces gauge\n\
             firewall_xdp_attached_interfaces {}\n\
             # HELP firewall_xdp_pass_packets_total Total packets passed by eBPF XDP early filter.\n\
             # TYPE firewall_xdp_pass_packets_total counter\n\
             firewall_xdp_pass_packets_total {}\n\
             # HELP firewall_xdp_drop_v4_packets_total Total IPv4 packets dropped by eBPF XDP early filter.\n\
             # TYPE firewall_xdp_drop_v4_packets_total counter\n\
             firewall_xdp_drop_v4_packets_total {}\n\
             # HELP firewall_xdp_drop_v6_packets_total Total IPv6 packets dropped by eBPF XDP early filter.\n\
             # TYPE firewall_xdp_drop_v6_packets_total counter\n\
             firewall_xdp_drop_v6_packets_total {}\n\
             # HELP firewall_ips_nfq_active 1 if inline L7 IPS NFQUEUE handoff is active.\n\
             # TYPE firewall_ips_nfq_active gauge\n\
             firewall_ips_nfq_active {}\n\
             # HELP firewall_ips_nfq_queues Number of active inline IPS NFQUEUE queues.\n\
             # TYPE firewall_ips_nfq_queues gauge\n\
             firewall_ips_nfq_queues {}\n",
            self.active_revision,
            self.dropped_events_total,
            self.audit_entries_total,
            self.revoked_rules_total,
            pending_u8,
            trace_u8,
            self.uptime_secs,
            self.conntrack_entries,
            self.conntrack_max,
            self.xdp_attached_interfaces,
            self.xdp_pass_packets_total,
            self.xdp_drop_v4_packets_total,
            self.xdp_drop_v6_packets_total,
            ips_u8,
            self.ips_nfq_queues,
        );

        if !self.interfaces.is_empty() {
            let _ = writeln!(
                out,
                "# HELP firewall_interface_carrier_up 1 if network interface link carrier is detected.\n\
                 # TYPE firewall_interface_carrier_up gauge"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_carrier_up{{interface=\"{lbl}\"}} {}",
                    u8::from(iface.carrier_up)
                );
            }

            let _ = writeln!(
                out,
                "# HELP firewall_interface_rx_bytes_total Total bytes received on network interface.\n\
                 # TYPE firewall_interface_rx_bytes_total counter"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_rx_bytes_total{{interface=\"{lbl}\"}} {}",
                    iface.rx_bytes
                );
            }

            let _ = writeln!(
                out,
                "# HELP firewall_interface_tx_bytes_total Total bytes transmitted on network interface.\n\
                 # TYPE firewall_interface_tx_bytes_total counter"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_tx_bytes_total{{interface=\"{lbl}\"}} {}",
                    iface.tx_bytes
                );
            }

            let _ = writeln!(
                out,
                "# HELP firewall_interface_rx_bps Current receive throughput in bits per second.\n\
                 # TYPE firewall_interface_rx_bps gauge"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_rx_bps{{interface=\"{lbl}\"}} {}",
                    iface.rx_bps
                );
            }

            let _ = writeln!(
                out,
                "# HELP firewall_interface_tx_bps Current transmit throughput in bits per second.\n\
                 # TYPE firewall_interface_tx_bps gauge"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_tx_bps{{interface=\"{lbl}\"}} {}",
                    iface.tx_bps
                );
            }

            let _ = writeln!(
                out,
                "# HELP firewall_interface_dropped_total Total RX plus TX dropped packets on network interface.\n\
                 # TYPE firewall_interface_dropped_total counter"
            );
            for iface in &self.interfaces {
                let lbl = sanitize_prom_label(&iface.name);
                let _ = writeln!(
                    out,
                    "firewall_interface_dropped_total{{interface=\"{lbl}\"}} {}",
                    iface.rx_dropped.saturating_add(iface.tx_dropped)
                );
            }
        }

        out
    }
}
