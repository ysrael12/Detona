//! Lock-free Prometheus `/metrics` registry and exposition renderer (Spec 13).

use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of a single WAN gateway's SLA metrics for Prometheus exposition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayMetricSnapshot {
    pub name: String,
    /// `1` = Up, `0.5` = Degraded, `0` = Down.
    pub up_value: f64,
    pub rtt_ms: f64,
    pub loss_pct: f64,
}

/// Aggregated counters & gauges exported by Detona at `GET /metrics`.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    pub packets_accepted: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub packets_rejected: AtomicU64,
    pub conntrack_active: AtomicU64,
    pub dos_drops: AtomicU64,
    pub dpi_blocks: AtomicU64,
    pub events_dropped: AtomicU64,
    pub threat_feed_entries: AtomicU64,
    gateways: RwLock<Vec<GatewayMetricSnapshot>>,
}

impl MetricsRegistry {
    /// Creates a fresh zero-initialized metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the latest WAN gateway SLA snapshots.
    pub fn set_gateways(&self, snapshots: Vec<GatewayMetricSnapshot>) {
        let mut guard = self.gateways.write().expect("gateway metrics lock poisoned");
        *guard = snapshots;
    }

    /// Renders all counters and gauges in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);

        out.push_str("# HELP detona_packets_total Total packets evaluated by action.\n");
        out.push_str("# TYPE detona_packets_total counter\n");
        let _ = writeln!(
            out,
            "detona_packets_total{{action=\"accept\"}} {}",
            self.packets_accepted.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "detona_packets_total{{action=\"drop\"}} {}",
            self.packets_dropped.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "detona_packets_total{{action=\"reject\"}} {}",
            self.packets_rejected.load(Ordering::Relaxed)
        );

        out.push_str("# HELP detona_conntrack_active_sessions Active stateful conntrack sessions.\n");
        out.push_str("# TYPE detona_conntrack_active_sessions gauge\n");
        let _ = writeln!(
            out,
            "detona_conntrack_active_sessions {}",
            self.conntrack_active.load(Ordering::Relaxed)
        );

        out.push_str("# HELP detona_dos_drops_total Packets dropped by DoS / port-scan protection.\n");
        out.push_str("# TYPE detona_dos_drops_total counter\n");
        let _ = writeln!(
            out,
            "detona_dos_drops_total {}",
            self.dos_drops.load(Ordering::Relaxed)
        );

        out.push_str("# HELP detona_dpi_blocks_total Flows blocked by DPI / DNS / SNI / JA3 inspection.\n");
        out.push_str("# TYPE detona_dpi_blocks_total counter\n");
        let _ = writeln!(
            out,
            "detona_dpi_blocks_total {}",
            self.dpi_blocks.load(Ordering::Relaxed)
        );

        out.push_str("# HELP detona_events_dropped_total Telemetry events dropped due to bounded backpressure.\n");
        out.push_str("# TYPE detona_events_dropped_total counter\n");
        let _ = writeln!(
            out,
            "detona_events_dropped_total {}",
            self.events_dropped.load(Ordering::Relaxed)
        );

        out.push_str("# HELP detona_threat_feed_entries Active threat-intelligence IOC entries loaded.\n");
        out.push_str("# TYPE detona_threat_feed_entries gauge\n");
        let _ = writeln!(
            out,
            "detona_threat_feed_entries {}",
            self.threat_feed_entries.load(Ordering::Relaxed)
        );

        let gws = self.gateways.read().expect("gateway metrics lock poisoned");
        if !gws.is_empty() {
            out.push_str("# HELP detona_wan_gateway_up WAN gateway health (1=up, 0.5=degraded, 0=down).\n");
            out.push_str("# TYPE detona_wan_gateway_up gauge\n");
            for gw in gws.iter() {
                let _ = writeln!(
                    out,
                    "detona_wan_gateway_up{{gateway=\"{}\"}} {}",
                    escape_label(&gw.name),
                    gw.up_value
                );
            }

            out.push_str("# HELP detona_wan_gateway_rtt_ms WAN gateway SLA probe RTT in milliseconds.\n");
            out.push_str("# TYPE detona_wan_gateway_rtt_ms gauge\n");
            for gw in gws.iter() {
                let _ = writeln!(
                    out,
                    "detona_wan_gateway_rtt_ms{{gateway=\"{}\"}} {:.2}",
                    escape_label(&gw.name),
                    gw.rtt_ms
                );
            }

            out.push_str("# HELP detona_wan_gateway_loss_pct WAN gateway SLA packet loss percentage.\n");
            out.push_str("# TYPE detona_wan_gateway_loss_pct gauge\n");
            for gw in gws.iter() {
                let _ = writeln!(
                    out,
                    "detona_wan_gateway_loss_pct{{gateway=\"{}\"}} {:.2}",
                    escape_label(&gw.name),
                    gw.loss_pct
                );
            }
        }

        out
    }
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_prometheus_exposition_with_wan_metrics() {
        let reg = MetricsRegistry::new();
        reg.packets_accepted.fetch_add(42, Ordering::Relaxed);
        reg.packets_dropped.fetch_add(7, Ordering::Relaxed);
        reg.dpi_blocks.fetch_add(3, Ordering::Relaxed);
        reg.set_gateways(vec![GatewayMetricSnapshot {
            name: "wan_fiber".to_owned(),
            up_value: 1.0,
            rtt_ms: 11.4,
            loss_pct: 0.0,
        }]);

        let text = reg.render_prometheus();
        assert!(text.contains("detona_packets_total{action=\"accept\"} 42"));
        assert!(text.contains("detona_packets_total{action=\"drop\"} 7"));
        assert!(text.contains("detona_dpi_blocks_total 3"));
        assert!(text.contains("detona_wan_gateway_up{gateway=\"wan_fiber\"} 1"));
        assert!(text.contains("detona_wan_gateway_rtt_ms{gateway=\"wan_fiber\"} 11.40"));
    }
}
