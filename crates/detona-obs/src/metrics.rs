//! Prometheus `/metrics` registry and exposition renderer (Spec 13).
//!
//! A metric exists only once something reports it: "no data" must never be shown as zero.

use detona_backend::CounterSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{Display, Write};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Snapshot of a single WAN gateway's SLA metrics for Prometheus exposition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GatewayMetricSnapshot {
    pub name: String,
    /// `1` = Up, `0.5` = Degraded, `0` = Down.
    pub up_value: f64,
    pub rtt_ms: f64,
    pub loss_pct: f64,
}

/// Packets counted by verdict since the process started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficTotals {
    pub accepted: u64,
    pub dropped: u64,
    pub rejected: u64,
}

impl TrafficTotals {
    fn add(self, other: Self) -> Self {
        Self {
            accepted: self.accepted.saturating_add(other.accepted),
            dropped: self.dropped.saturating_add(other.dropped),
            rejected: self.rejected.saturating_add(other.rejected),
        }
    }
}

/// Result of the last refresh of one threat feed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedStatus {
    /// Networks enforced from this feed.
    pub entries: usize,
    /// When the current entries were downloaded.
    pub updated_unix: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
struct State {
    /// Totals from rulesets that were since replaced, whose kernel counters restarted from zero.
    previous_rulesets: TrafficTotals,
    current_ruleset: Option<TrafficTotals>,
    conntrack_active: Option<u64>,
    banned: Option<usize>,
    events: Option<EventStats>,
    gateways: BTreeMap<String, GatewayMetricSnapshot>,
    feeds: BTreeMap<String, FeedStatus>,
}

#[derive(Debug, Clone, Copy)]
struct EventStats {
    dropped: u64,
    write_failures: u64,
}

/// Aggregated counters & gauges exported by Detona at `GET /metrics`.
#[derive(Debug, Default)]
pub struct MetricsRegistry(RwLock<State>);

impl MetricsRegistry {
    /// Creates a registry with no data.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.0.read().expect("metrics lock poisoned")
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.0.write().expect("metrics lock poisoned")
    }

    /// Records counters read from the kernel, which restart from zero on every apply.
    pub fn observe_counters(&self, sample: &CounterSnapshot) {
        let now = TrafficTotals {
            accepted: sample.accepted,
            dropped: sample.dropped,
            rejected: sample.rejected,
        };
        let mut state = self.write();
        if let Some(last) = state.current_ruleset
            && (now.accepted < last.accepted
                || now.dropped < last.dropped
                || now.rejected < last.rejected)
        {
            state.previous_rulesets = state.previous_rulesets.add(last);
        }
        state.current_ruleset = Some(now);
        state.banned = Some(sample.banned.len());
    }

    /// Returns packet totals, or `None` while no backend reports them.
    #[must_use]
    pub fn traffic(&self) -> Option<TrafficTotals> {
        let state = self.read();
        state
            .current_ruleset
            .map(|now| state.previous_rulesets.add(now))
    }

    /// Records the number of tracked connections, or `None` when it cannot be read.
    pub fn set_conntrack_active(&self, sessions: Option<u64>) {
        self.write().conntrack_active = sessions;
    }

    /// Returns the number of tracked connections, or `None` when unknown.
    #[must_use]
    pub fn conntrack_active(&self) -> Option<u64> {
        self.read().conntrack_active
    }

    /// Records events lost to backpressure and failed attempts to write the event log.
    pub fn set_event_stats(&self, dropped: u64, write_failures: u64) {
        self.write().events = Some(EventStats {
            dropped,
            write_failures,
        });
    }

    /// Records the latest SLA measurement of one gateway.
    pub fn set_gateway(&self, snapshot: GatewayMetricSnapshot) {
        self.write()
            .gateways
            .insert(snapshot.name.clone(), snapshot);
    }

    /// Forgets every gateway, after the routing configuration changed.
    pub fn clear_gateways(&self) {
        self.write().gateways.clear();
    }

    /// Records the outcome of refreshing one threat feed.
    pub fn set_feed(&self, name: &str, status: FeedStatus) {
        self.write().feeds.insert(name.to_owned(), status);
    }

    /// Returns the last refresh outcome of each threat feed that was attempted.
    #[must_use]
    pub fn feeds(&self) -> BTreeMap<String, FeedStatus> {
        self.read().feeds.clone()
    }

    /// Renders all known counters and gauges in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let traffic = self.traffic();
        let state = self.read();
        let mut out = String::with_capacity(1024);

        if let Some(t) = traffic {
            family(
                &mut out,
                "detona_packets_total",
                "counter",
                "Packets that reached a filter verdict, by action.",
                [
                    ("accept", t.accepted),
                    ("drop", t.dropped),
                    ("reject", t.rejected),
                ]
                .map(|(action, n)| (format!("{{action=\"{action}\"}}"), n)),
            );
        }
        if let Some(sessions) = state.conntrack_active {
            family(
                &mut out,
                "detona_conntrack_active_sessions",
                "gauge",
                "Connections tracked by the kernel.",
                [(String::new(), sessions)],
            );
        }
        if let Some(banned) = state.banned {
            family(
                &mut out,
                "detona_dos_bans_active",
                "gauge",
                "Sources blocked by a DoS or port-scan limit.",
                [(String::new(), banned)],
            );
        }
        if let Some(events) = state.events {
            family(
                &mut out,
                "detona_events_dropped_total",
                "counter",
                "Telemetry events dropped due to bounded backpressure.",
                [(String::new(), events.dropped)],
            );
            family(
                &mut out,
                "detona_event_write_failures_total",
                "counter",
                "Failed attempts to write to the event log.",
                [(String::new(), events.write_failures)],
            );
        }
        if !state.feeds.is_empty() {
            family(
                &mut out,
                "detona_threat_feed_entries",
                "gauge",
                "Networks enforced from each threat feed.",
                state
                    .feeds
                    .iter()
                    .map(|(name, feed)| (label("feed", name), feed.entries)),
            );
        }
        if !state.gateways.is_empty() {
            let gateways = || {
                state
                    .gateways
                    .values()
                    .map(|g| (label("gateway", &g.name), g))
            };
            family(
                &mut out,
                "detona_wan_gateway_up",
                "gauge",
                "WAN gateway health (1=up, 0.5=degraded, 0=down).",
                gateways().map(|(l, g)| (l, g.up_value)),
            );
            family(
                &mut out,
                "detona_wan_gateway_rtt_ms",
                "gauge",
                "WAN gateway SLA probe RTT in milliseconds.",
                // A lost probe has no RTT.
                gateways()
                    .filter(|(_, g)| g.loss_pct < 100.0)
                    .map(|(l, g)| (l, format!("{:.2}", g.rtt_ms))),
            );
            family(
                &mut out,
                "detona_wan_gateway_loss_pct",
                "gauge",
                "WAN gateway SLA packet loss percentage.",
                gateways().map(|(l, g)| (l, format!("{:.2}", g.loss_pct))),
            );
        }
        out
    }
}

/// Writes one metric family. `samples` pairs an already rendered label set with a value.
fn family<V: Display>(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    samples: impl IntoIterator<Item = (String, V)>,
) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    for (labels, value) in samples {
        let _ = writeln!(out, "{name}{labels} {value}");
    }
}

fn label(key: &str, value: &str) -> String {
    let value = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("{{{key}=\"{value}\"}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counters(accepted: u64, dropped: u64) -> CounterSnapshot {
        CounterSnapshot {
            accepted,
            dropped,
            ..CounterSnapshot::default()
        }
    }

    #[test]
    fn metrics_without_a_source_are_omitted() {
        assert_eq!(MetricsRegistry::new().render_prometheus(), "");
    }

    #[test]
    fn totals_keep_growing_when_an_apply_resets_kernel_counters() {
        let reg = MetricsRegistry::new();
        reg.observe_counters(&counters(40, 7));
        reg.observe_counters(&counters(42, 7));
        reg.observe_counters(&counters(1, 0));
        let total = reg.traffic().unwrap();
        assert_eq!((total.accepted, total.dropped), (43, 7));
    }

    #[test]
    fn renders_valid_prometheus_exposition() {
        let reg = MetricsRegistry::new();
        reg.observe_counters(&counters(42, 7));
        reg.set_event_stats(0, 2);
        reg.set_feed(
            "a\"b",
            FeedStatus {
                entries: 5,
                ..FeedStatus::default()
            },
        );
        for (name, up_value, loss_pct) in [("fiber", 1.0, 0.0), ("lte", 0.0, 100.0)] {
            reg.set_gateway(GatewayMetricSnapshot {
                name: name.to_owned(),
                up_value,
                rtt_ms: 11.4,
                loss_pct,
            });
        }

        let text = reg.render_prometheus();
        for line in [
            "# TYPE detona_packets_total counter",
            "detona_packets_total{action=\"accept\"} 42",
            "detona_packets_total{action=\"drop\"} 7",
            "detona_event_write_failures_total 2",
            "detona_threat_feed_entries{feed=\"a\\\"b\"} 5",
            "detona_wan_gateway_up{gateway=\"fiber\"} 1",
            "detona_wan_gateway_rtt_ms{gateway=\"fiber\"} 11.40",
            "detona_wan_gateway_up{gateway=\"lte\"} 0",
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line} in\n{text}");
        }
        assert!(!text.contains("rtt_ms{gateway=\"lte\"}"));
        assert!(!text.contains("conntrack"));
    }
}
