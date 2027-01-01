//! Overview dashboard HTMX component with pausable KPIs and an SVG perimeter illustration.

use crate::components::network_art::render_edge_architecture_svg;
use crate::components::{
    WORKSPACE_SWAP, config_preview_badge, esc, kpi_card, measured, render_live_region,
    render_telemetry_bar,
};
use detona_core::FirewallConfig;
use detona_obs::MetricsRegistry;

/// Renders the live KPI fragment (polled via `hx-trigger="every 5s"`).
#[must_use]
pub fn render_kpi_grid(
    cfg: &FirewallConfig,
    metrics: &MetricsRegistry,
    feed_count: usize,
) -> String {
    let vpn_total = cfg.vpn.wireguard.len() + cfg.vpn.ipsec.len();
    let enabled = cfg.policies.iter().filter(|p| p.enabled).count();
    let packets = metrics.traffic();

    let traffic = [
        kpi_card(
            "Packets accepted",
            &measured(packets.map(|t| t.accepted)),
            "Since the daemon started",
            "neutral",
        ),
        kpi_card(
            "Packets blocked",
            &measured(packets.map(|t| t.dropped.saturating_add(t.rejected))),
            &packets.map_or_else(
                || "Dropped or rejected".to_owned(),
                |t| format!("{} dropped, {} rejected", t.dropped, t.rejected),
            ),
            "neutral",
        ),
        kpi_card(
            "Active sessions",
            &measured(metrics.conntrack_active()),
            &format!("Limit {}", cfg.conntrack.max_sessions),
            "neutral",
        ),
    ]
    .concat();
    let posture = [
        kpi_card(
            "Security zones",
            &cfg.zones.len().to_string(),
            "Exclusive interface membership",
            "neutral",
        ),
        kpi_card(
            "Enabled policies",
            &format!("{enabled} / {}", cfg.policies.len()),
            &format!("Default action {}", cfg.defaults.action),
            "neutral",
        ),
        kpi_card(
            "VPN tunnels",
            &vpn_total.to_string(),
            &format!(
                "{} WireGuard, {} IPsec",
                cfg.vpn.wireguard.len(),
                cfg.vpn.ipsec.len()
            ),
            "neutral",
        ),
        kpi_card(
            "Threat feeds",
            &feed_count.to_string(),
            "Configured sources",
            "neutral",
        ),
    ]
    .concat();
    let quiet = if packets.is_none() {
        r#"<p class="muted">No traffic data. Counters appear when the Detona daemon enforces rules in the kernel.</p>"#
    } else {
        ""
    };

    render_live_region(
        "/ui/overview/kpis",
        &format!(
            r#"<h2 class="section-title">Traffic</h2><dl class="kpi-grid">{traffic}</dl>{quiet}<h2 class="section-title">Configuration</h2><dl class="kpi-grid">{posture}</dl>"#
        ),
    )
}

/// Renders the full Overview workspace tab.
#[must_use]
pub fn render_overview_panel(
    cfg: &FirewallConfig,
    metrics: &MetricsRegistry,
    feed_count: usize,
) -> String {
    format!(
        r#"<section class="panel-stack" data-view="overview">
  <div class="page-head">
    <div>
      <h1>Overview</h1>
      <p class="muted">Schema v{ver} · Bind policy <code>{bind:?}</code> · Conntrack {ct} · {nat} NAT rules</p>
    </div>
    {telemetry}
  </div>
  {kpis}
  <div class="card">
    <div class="row-between">
      <h2>Perimeter path</h2>
      <div class="btn-group">{preview}<button type="button" class="btn btn-primary" hx-get="/ui/vpn-topology" {WORKSPACE_SWAP}>Open VPN topology</button></div>
    </div>
    {arch_svg}
  </div>
</section>"#,
        ver = cfg.schema_version,
        bind = cfg.web_ui.bind_policy,
        ct = if cfg.conntrack.enabled {
            "enabled"
        } else {
            "disabled"
        },
        nat = cfg.nat.len(),
        telemetry = render_telemetry_bar("/ui/overview/kpis"),
        kpis = render_kpi_grid(cfg, metrics, feed_count),
        preview = config_preview_badge(),
        arch_svg = render_edge_architecture_svg(cfg),
    )
}

/// Renders a compact posture badge line for tests or sub-views.
#[must_use]
pub fn render_posture_summary(cfg: &FirewallConfig) -> String {
    esc(&format!(
        "Default: {} | Zones: {} | Policies: {}",
        cfg.defaults.action,
        cfg.zones.len(),
        cfg.policies.len()
    ))
}
