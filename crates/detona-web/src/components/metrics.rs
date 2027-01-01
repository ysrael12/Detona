//! Prometheus `/metrics` and verdict distribution HTMX component (Spec 13 & 17).

use crate::components::{esc, render_empty_state, render_live_region, render_telemetry_bar};
use detona_obs::{MetricsRegistry, TrafficTotals};

fn verdict_bars(totals: TrafficTotals) -> String {
    let rows = [
        ("Accepted", "allow", totals.accepted),
        ("Dropped", "drop", totals.dropped),
        ("Rejected", "warn", totals.rejected),
    ];
    // Widened: packet counters can exceed u64::MAX / 100 on long-lived hosts.
    let sum: u128 = rows.iter().map(|(_, _, n)| u128::from(*n)).sum();
    let mut bars = String::new();
    for (label, tone, count) in rows {
        let pct = u128::from(count) * 100 / sum.max(1);
        bars.push_str(&format!(
            r#"<div class="bar-row"><span>{label}</span><progress class="metric-bar metric-bar-{tone}" value="{pct}" max="100" aria-label="{label} share"></progress><span class="num">{count}</span><span class="num muted">{pct}%</span></div>"#
        ));
    }
    let note = if sum == 0 {
        r#"<p class="muted">No packet has reached a rule yet.</p>"#
    } else {
        ""
    };
    format!(r#"<div class="bar-stack">{bars}</div>{note}"#)
}

/// Renders the polled metrics fragment served at `GET /ui/metrics/live`.
#[must_use]
pub fn render_metrics_live(metrics: &MetricsRegistry) -> String {
    let verdicts = metrics.traffic().map_or_else(
        || {
            render_empty_state(
                "metrics",
                "No traffic data",
                "Counters appear when the Detona daemon enforces rules in the kernel.",
                "",
            )
        },
        verdict_bars,
    );
    let exposition = metrics.render_prometheus();
    let exposition = if exposition.is_empty() {
        r#"<p class="muted">Nothing is being measured yet.</p>"#.to_owned()
    } else {
        format!(r#"<pre class="code-box">{}</pre>"#, esc(&exposition))
    };
    render_live_region(
        "/ui/metrics/live",
        &format!(
            r#"<div class="card"><h2>Verdict distribution</h2>{verdicts}</div>
<div class="card"><h2>Prometheus output</h2><p class="muted">Same text served at <code>GET /metrics</code>.</p>{exposition}</div>"#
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
