//! Prometheus `/metrics` and verdict distribution HTMX component (Spec 13 & 17).

use crate::components::{esc, render_live_region, render_telemetry_bar};
use detona_obs::MetricsRegistry;
use std::sync::atomic::Ordering;

/// Renders the polled metrics fragment served at `GET /ui/metrics/live`.
#[must_use]
pub fn render_metrics_live(metrics: &MetricsRegistry) -> String {
    let rows = [
        ("Accepted", "allow", metrics.packets_accepted.load(Ordering::Relaxed)),
        ("Dropped", "drop", metrics.packets_dropped.load(Ordering::Relaxed)),
        ("Blocked by DPI", "slate", metrics.dpi_blocks.load(Ordering::Relaxed)),
        ("Blocked by DoS or scan rules", "warn", metrics.dos_drops.load(Ordering::Relaxed)),
    ];
    let sum: u64 = rows.iter().map(|(_, _, n)| n).sum();
    let total = sum.max(1);
    let mut bars = String::new();
    for (label, tone, count) in rows {
        // Widen before multiplying: packet counters can exceed u64::MAX / 100 on long-lived hosts.
        let pct = u128::from(count) * 100 / u128::from(total);
        bars.push_str(&format!(
            r#"<div class="bar-row"><span>{label}</span><progress class="metric-bar metric-bar-{tone}" value="{pct}" max="100" aria-label="{label} share"></progress><span class="num">{count}</span><span class="num muted">{pct}%</span></div>"#
        ));
    }
    let note = if sum == 0 {
        r#"<p class="muted">No blocked traffic recorded yet. All counters are at 0.</p>"#
    } else {
        ""
    };

    render_live_region(
        "/ui/metrics/live",
        &format!(
            r#"<div class="card"><h2>Verdict distribution</h2><div class="bar-stack">{bars}</div>{note}</div>
<div class="card"><h2>Prometheus output</h2><p class="muted">Same text served at <code>GET /metrics</code>.</p><pre class="code-box">{prom}</pre></div>"#,
            prom = esc(&metrics.render_prometheus()),
        ),
    )
}

/// Renders the complete Metrics workspace tab.
#[must_use]
pub fn render_metrics_panel(metrics: &MetricsRegistry) -> String {
    format!(
        r#"<section class="panel-stack" data-view="metrics">
  <div class="page-head"><h1>Metrics</h1>{}</div>
  {}
</section>"#,
        render_telemetry_bar("/ui/metrics/live"),
        render_metrics_live(metrics),
    )
}
