//! VPN topology view, node inspector, and its JSON graph.

use crate::components::render_error_banner;
use crate::components::vpn_topology::{
    VpnTopologyGraph, render_node_inspector_card, render_vpn_topology_panel,
};
use crate::http::{ApiSession, Session, html_response, json_response};
use crate::state::WebState;
use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;
use std::sync::Arc;

pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/ui/vpn-topology", get(topology_handler))
        .route("/ui/vpn-topology/node/{id}", get(node_handler))
        .route("/api/v1/vpn/topology", get(topology_json_handler))
}

#[derive(Deserialize)]
struct TopologyQuery {
    node: Option<String>,
}

async fn topology_handler(
    State(state): State<Arc<WebState>>,
    _: Session,
    Query(query): Query<TopologyQuery>,
) -> Response {
    let graph = VpnTopologyGraph::from_config(&state.active());
    html_response(
        StatusCode::OK,
        render_vpn_topology_panel(&graph, query.node.as_deref()),
    )
}

async fn node_handler(
    State(state): State<Arc<WebState>>,
    _: Session,
    AxumPath(node_id): AxumPath<String>,
) -> Response {
    let graph = VpnTopologyGraph::from_config(&state.active());
    match graph.nodes.iter().find(|n| n.id == node_id) {
        Some(node) => html_response(StatusCode::OK, render_node_inspector_card(node)),
        None => html_response(
            StatusCode::NOT_FOUND,
            render_error_banner(
                "node-error",
                "This node is no longer in the topology.",
                &[],
                Some("/ui/vpn-topology"),
            ),
        ),
    }
}

async fn topology_json_handler(State(state): State<Arc<WebState>>, _: ApiSession) -> Response {
    json_response(
        StatusCode::OK,
        VpnTopologyGraph::from_config(&state.active()),
    )
}
