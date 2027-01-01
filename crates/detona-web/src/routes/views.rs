//! Page shell, embedded assets, `/metrics`, and the read-only views.

use crate::components::auth::render_login_card;
use crate::components::feeds::render_feeds_panel;
use crate::components::metrics::{render_metrics_live, render_metrics_panel};
use crate::components::overview::{render_kpi_grid, render_overview_panel};
use crate::components::rbac::render_rbac_panel;
use crate::components::render_page_shell;
use crate::components::search::render_search_results;
use crate::components::vpn_topology::VpnTopologyGraph;
use crate::http::{Session, current_session, html_response, with_security_headers};
use crate::state::{WebState, now_unix};
use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::sync::Arc;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct WebAssets;

pub(crate) fn router() -> Router<Arc<WebState>> {
    Router::new()
        .route("/", get(index_handler))
        .route("/assets/{*path}", get(asset_handler))
        .route("/metrics", get(metrics_handler))
        .route("/ui/overview", get(overview_handler))
        .route("/ui/overview/kpis", get(overview_kpis_handler))
        .route("/ui/feeds", get(feeds_handler))
        .route("/ui/metrics", get(metrics_view_handler))
        .route("/ui/metrics/live", get(metrics_live_handler))
        .route("/ui/search", get(search_handler))
        .route("/ui/rbac", get(rbac_handler))
}

pub(crate) fn overview_html(state: &WebState) -> String {
    let feed_count = state.feeds.read().expect("feeds lock poisoned").len();
    render_overview_panel(&state.active(), &state.metrics, feed_count)
}

async fn index_handler(State(state): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    let session = current_session(&state, &headers);
    let body = if session.is_some() {
        overview_html(&state)
    } else {
        render_login_card(None)
    };
    html_response(
        StatusCode::OK,
        render_page_shell(session.as_ref(), &body, state.simulation),
    )
}

async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
    serve_embedded_asset(path.trim_start_matches('/'))
}

fn serve_embedded_asset(path: &str) -> Response {
    let Some(file) = WebAssets::get(path) else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    let mime = match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    };

    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    with_security_headers(resp)
}

async fn metrics_handler(State(state): State<Arc<WebState>>) -> Response {
    let mut resp = (StatusCode::OK, state.metrics.render_prometheus()).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    with_security_headers(resp)
}

async fn overview_handler(State(state): State<Arc<WebState>>, _: Session) -> Response {
    html_response(StatusCode::OK, overview_html(&state))
}

async fn overview_kpis_handler(State(state): State<Arc<WebState>>, _: Session) -> Response {
    let feed_count = state.feeds.read().expect("feeds lock poisoned").len();
    html_response(
        StatusCode::OK,
        render_kpi_grid(&state.active(), &state.metrics, feed_count),
    )
}

#[derive(Deserialize)]
struct FeedFilterQuery {
    profile: Option<String>,
}

async fn feeds_handler(
    State(state): State<Arc<WebState>>,
    _: Session,
    Query(query): Query<FeedFilterQuery>,
) -> Response {
    let feeds = state.feeds.read().expect("feeds lock poisoned");
    html_response(
        StatusCode::OK,
        render_feeds_panel(&feeds, &state.metrics.feeds(), query.profile.as_deref()),
    )
}

async fn metrics_view_handler(State(state): State<Arc<WebState>>, _: Session) -> Response {
    html_response(StatusCode::OK, render_metrics_panel(&state.metrics))
}

async fn metrics_live_handler(State(state): State<Arc<WebState>>, _: Session) -> Response {
    html_response(StatusCode::OK, render_metrics_live(&state.metrics))
}

async fn rbac_handler(State(state): State<Arc<WebState>>, Session(session): Session) -> Response {
    let users = state.auth.list_users(now_unix());
    html_response(StatusCode::OK, render_rbac_panel(&users, session.role))
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
}

async fn search_handler(
    State(state): State<Arc<WebState>>,
    _: Session,
    Query(query): Query<SearchQuery>,
) -> Response {
    let cfg = state.active();
    let draft = state.draft();
    let feeds = state.feeds.read().expect("feeds lock poisoned");
    html_response(
        StatusCode::OK,
        render_search_results(
            &query.q,
            draft.rules(&cfg.policies),
            &feeds,
            &VpnTopologyGraph::from_config(&cfg),
        ),
    )
}
