//! Read-only JSON API. Everything here describes the *active* configuration, never the draft.

use crate::http::{ApiSession, json_response};
use crate::state::WebState;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde::Serialize;
use std::sync::Arc;

pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/overview", get(overview_handler))
        .route("/api/v1/policies", get(policies_handler))
        .route("/api/v1/feeds", get(feeds_handler))
}

async fn health_handler() -> Response {
    json_response(
        StatusCode::OK,
        serde_json::json!({ "status": "ok", "service": "detona-web" }),
    )
}

/// Traffic fields are `null` while no data source reports them.
#[derive(Serialize)]
struct OverviewResponse {
    schema_version: u32,
    simulation: bool,
    zones: usize,
    policies: usize,
    nat_rules: usize,
    vpn_tunnels: usize,
    threat_feeds: usize,
    default_action: String,
    bind_policy: String,
    packets_accepted: Option<u64>,
    packets_dropped: Option<u64>,
    packets_rejected: Option<u64>,
    conntrack_active: Option<u64>,
}

async fn overview_handler(State(state): State<Arc<WebState>>, _: ApiSession) -> Response {
    let cfg = state.active();
    let traffic = state.metrics.traffic();
    json_response(
        StatusCode::OK,
        OverviewResponse {
            schema_version: cfg.schema_version,
            simulation: state.simulation,
            zones: cfg.zones.len(),
            policies: cfg.policies.len(),
            nat_rules: cfg.nat.len(),
            vpn_tunnels: cfg.vpn.wireguard.len() + cfg.vpn.ipsec.len(),
            threat_feeds: state.feeds.read().expect("feeds lock poisoned").len(),
            default_action: cfg.defaults.action.to_string(),
            bind_policy: format!("{:?}", cfg.web_ui.bind_policy),
            packets_accepted: traffic.as_ref().map(|t| t.accepted),
            packets_dropped: traffic.as_ref().map(|t| t.dropped),
            packets_rejected: traffic.as_ref().map(|t| t.rejected),
            conntrack_active: state.metrics.conntrack_active(),
        },
    )
}

async fn policies_handler(State(state): State<Arc<WebState>>, _: ApiSession) -> Response {
    json_response(StatusCode::OK, &state.active().policies)
}

async fn feeds_handler(State(state): State<Arc<WebState>>, _: ApiSession) -> Response {
    json_response(
        StatusCode::OK,
        &*state.feeds.read().expect("feeds lock poisoned"),
    )
}
