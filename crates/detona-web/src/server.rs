//! Axum 0.8 Management API & Embedded Web UI SPA server enforcing VPN-only bind, 2-step MFA, and strict CSP headers (Spec 16 / ADR-0007).

use crate::auth::{AuthError, Authenticator};
use axum::extract::{Path as AxumPath, State};
use axum::http::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use detona_core::{FirewallConfig, UiBindPolicy, WebUiConfig};
use detona_intel::ThreatFeedConfig;
use detona_obs::MetricsRegistry;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use thiserror::Error;

const SESSION_COOKIE_NAME: &str = "detona_session";

#[derive(RustEmbed)]
#[folder = "assets/"]
struct WebAssets;

/// Errors raised when binding or starting the Management Web UI server.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebError {
    /// Attempted to bind an unspecified wildcard address (`0.0.0.0` / `::`) under a restricted policy.
    #[error("insecure bind address `{0}` forbidden by web_ui.bind_policy (ADR-0007)")]
    InsecureBindAddress(IpAddr),

    /// Required VPN management interface IP was not available.
    #[error("no WireGuard management IP available to bind Web UI")]
    MissingVpnManagementIp,
}

/// Resolves allowed socket bind addresses strictly enforcing [`UiBindPolicy`] (ADR-0007).
///
/// # Errors
/// Returns [`WebError::MissingVpnManagementIp`] or [`WebError::InsecureBindAddress`].
pub fn resolve_bind_addrs(
    cfg: &WebUiConfig,
    vpn_mgmt_ip: Option<IpAddr>,
    local_mgmt_ip: Option<IpAddr>,
) -> Result<Vec<SocketAddr>, WebError> {
    let vpn_ip = vpn_mgmt_ip.ok_or(WebError::MissingVpnManagementIp)?;
    if vpn_ip.is_unspecified() {
        return Err(WebError::InsecureBindAddress(vpn_ip));
    }

    let mut addrs = vec![SocketAddr::new(vpn_ip, cfg.port)];
    if cfg.bind_policy == UiBindPolicy::VpnAndMgmt
        && let Some(mgmt_ip) = local_mgmt_ip
    {
        if mgmt_ip.is_unspecified() {
            return Err(WebError::InsecureBindAddress(mgmt_ip));
        }
        if mgmt_ip != vpn_ip {
            addrs.push(SocketAddr::new(mgmt_ip, cfg.port));
        }
    }
    Ok(addrs)
}

/// Shared application state injected into Axum handlers.
pub struct WebState {
    pub auth: Authenticator,
    pub config: RwLock<FirewallConfig>,
    pub metrics: Arc<MetricsRegistry>,
    pub feeds: RwLock<Vec<ThreatFeedConfig>>,
}

impl WebState {
    /// Wraps authenticator and active configuration inside an `Arc` for Axum.
    #[must_use]
    pub fn new(auth: Authenticator, config: FirewallConfig) -> Arc<Self> {
        Self::with_telemetry(auth, config, Arc::new(MetricsRegistry::new()), Vec::new())
    }

    /// Wraps authenticator, configuration, Prometheus metrics, and threat-feed metadata inside an `Arc`.
    #[must_use]
    pub fn with_telemetry(
        auth: Authenticator,
        config: FirewallConfig,
        metrics: Arc<MetricsRegistry>,
        feeds: Vec<ThreatFeedConfig>,
    ) -> Arc<Self> {
        Arc::new(Self {
            auth,
            config: RwLock::new(config),
            metrics,
            feeds: RwLock::new(feeds),
        })
    }
}

/// Builds the Axum router with embedded SPA assets, authentication, MFA, overview/feeds API, and Prometheus `/metrics`.
pub fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/assets/{*path}", get(asset_handler))
        .route("/metrics", get(metrics_handler))
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/auth/login", post(login_handler))
        .route("/api/v1/auth/mfa/verify", post(mfa_verify_handler))
        .route("/api/v1/overview", get(overview_handler))
        .route("/api/v1/policies", get(list_policies_handler))
        .route("/api/v1/feeds", get(list_feeds_handler))
        .with_state(state)
}

/// Serves the Axum router on an already-bound TCP listener.
///
/// # Errors
/// Propagates underlying hyper/tokio I/O errors.
pub async fn serve(listener: tokio::net::TcpListener, state: Arc<WebState>) -> std::io::Result<()> {
    let app = build_router(state);
    axum::serve(listener, app).await
}

async fn index_handler() -> Response {
    serve_embedded_asset("index.html")
}

async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    serve_embedded_asset(clean)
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
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    with_security_headers(resp)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
}

async fn health_handler() -> Response {
    with_security_headers(
        Json(HealthResponse {
            status: "ok",
            service: "detona-web",
        })
        .into_response(),
    )
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login_handler(
    State(state): State<Arc<WebState>>,
    Json(payload): Json<LoginRequest>,
) -> Response {
    let now = now_unix();
    let resp = match state
        .auth
        .login_step1(&payload.username, &payload.password, now)
    {
        Ok(res) => {
            let mut r = (StatusCode::OK, Json(res.clone())).into_response();
            if let Some(session) = res.session {
                attach_session_cookie(&mut r, &session.session_token);
            }
            r
        }
        Err(AuthError::LockedOut) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "account_locked" })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_credentials" })),
        )
            .into_response(),
    };
    with_security_headers(resp)
}

#[derive(Deserialize)]
struct MfaVerifyRequest {
    mfa_challenge_token: String,
    code: String,
}

async fn mfa_verify_handler(
    State(state): State<Arc<WebState>>,
    Json(payload): Json<MfaVerifyRequest>,
) -> Response {
    let now = now_unix();
    let resp = match state
        .auth
        .verify_mfa(&payload.mfa_challenge_token, &payload.code, now)
    {
        Ok(grant) => {
            let mut r = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "authenticated": true,
                    "username": grant.username,
                    "csrf_token": grant.csrf_token,
                })),
            )
                .into_response();
            attach_session_cookie(&mut r, &grant.session_token);
            r
        }
        Err(AuthError::TotpReplay) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "totp_replay" })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_mfa_code" })),
        )
            .into_response(),
    };
    with_security_headers(resp)
}

#[derive(Serialize)]
struct OverviewResponse {
    schema_version: u32,
    zones: usize,
    policies: usize,
    nat_rules: usize,
    vpn_tunnels: usize,
    threat_feeds: usize,
    default_action: String,
    bind_policy: String,
    packets_accepted: u64,
    packets_dropped: u64,
    conntrack_active: u64,
    dos_drops: u64,
    dpi_blocks: u64,
}

async fn overview_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(unauth) = require_auth(&state, &headers) {
        return unauth;
    }

    let cfg = state.config.read().expect("config lock poisoned");
    let feeds_len = state.feeds.read().expect("feeds lock poisoned").len();
    let payload = OverviewResponse {
        schema_version: cfg.schema_version,
        zones: cfg.zones.len(),
        policies: cfg.policies.len(),
        nat_rules: cfg.nat.len(),
        vpn_tunnels: cfg.vpn.wireguard.len(),
        threat_feeds: feeds_len,
        default_action: cfg.defaults.action.to_string(),
        bind_policy: format!("{:?}", cfg.web_ui.bind_policy),
        packets_accepted: state.metrics.packets_accepted.load(Ordering::Relaxed),
        packets_dropped: state.metrics.packets_dropped.load(Ordering::Relaxed),
        conntrack_active: state.metrics.conntrack_active.load(Ordering::Relaxed),
        dos_drops: state.metrics.dos_drops.load(Ordering::Relaxed),
        dpi_blocks: state.metrics.dpi_blocks.load(Ordering::Relaxed),
    };
    with_security_headers((StatusCode::OK, Json(payload)).into_response())
}

async fn list_policies_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(unauth) = require_auth(&state, &headers) {
        return unauth;
    }

    let cfg = state.config.read().expect("config lock poisoned");
    with_security_headers((StatusCode::OK, Json(cfg.policies.clone())).into_response())
}

async fn list_feeds_handler(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(unauth) = require_auth(&state, &headers) {
        return unauth;
    }

    let feeds = state.feeds.read().expect("feeds lock poisoned").clone();
    with_security_headers((StatusCode::OK, Json(feeds)).into_response())
}

fn require_auth(state: &WebState, headers: &HeaderMap) -> Option<Response> {
    let Some(token) = extract_session_cookie(headers) else {
        return Some(with_security_headers(
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "authentication_required" })),
            )
                .into_response(),
        ));
    };
    if state.auth.validate_session(&token, now_unix()).is_none() {
        return Some(with_security_headers(
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "session_expired" })),
            )
                .into_response(),
        ));
    }
    None
}

fn attach_session_cookie(response: &mut Response, token: &str) {
    let cookie = format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; Secure; SameSite=Strict; Path=/");
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(SET_COOKIE, val);
    }
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            return Some(val.to_owned());
        }
    }
    None
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'"),
    );
    resp
}

fn now_unix() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::generate_totp_code;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use detona_core::AuthPolicyConfig;
    use tower::ServiceExt;

    #[test]
    fn bind_policy_forbids_wildcard_0_0_0_0() {
        let cfg = WebUiConfig {
            enabled: true,
            port: 8443,
            bind_policy: UiBindPolicy::VpnOnly,
            ..WebUiConfig::default()
        };
        assert_eq!(
            resolve_bind_addrs(&cfg, Some("0.0.0.0".parse().unwrap()), None).unwrap_err(),
            WebError::InsecureBindAddress("0.0.0.0".parse().unwrap())
        );

        let ok = resolve_bind_addrs(&cfg, Some("10.250.0.1".parse().unwrap()), None).unwrap();
        assert_eq!(ok, vec!["10.250.0.1:8443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn serves_embedded_spa_assets_and_prometheus_metrics() {
        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, None);
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.dpi_blocks.fetch_add(9, Ordering::Relaxed);
        let state = WebState::with_telemetry(
            auth,
            FirewallConfig::built_in_example(),
            metrics,
            Vec::new(),
        );
        let app = build_router(state);

        // Embedded HTML index
        let idx = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(idx.status(), StatusCode::OK);
        assert_eq!(
            idx.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
            "default-src 'self'"
        );
        let html = String::from_utf8(to_bytes(idx.into_body(), 65_536).await.unwrap().to_vec())
            .unwrap();
        assert!(html.contains("Detona Edge Firewall"));

        // Embedded JS asset
        let js = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/app.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js.status(), StatusCode::OK);

        // Prometheus /metrics
        let met = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(met.status(), StatusCode::OK);
        let body = String::from_utf8(to_bytes(met.into_body(), 65_536).await.unwrap().to_vec())
            .unwrap();
        assert!(body.contains("detona_dpi_blocks_total 9"));
    }

    #[tokio::test]
    async fn api_enforces_mfa_before_policies_overview_and_feeds() {
        let now = now_unix();
        let enrolled =
            Authenticator::enroll_admin("admin", "StrongPassw0rd!2026", "Detona", now).unwrap();
        let secret = enrolled.record.totp_secret_base32.clone();
        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, Some(enrolled.record));
        let state = WebState::new(auth, FirewallConfig::built_in_example());
        let app = build_router(state);

        // 1. Unauthenticated /api/v1/policies -> 401 + X-Frame-Options: DENY
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/policies")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");

        // 2. Step 1 login -> returns challenge (no session cookie yet!)
        let resp_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"username":"admin","password":"StrongPassw0rd!2026"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_login.status(), StatusCode::OK);
        assert!(resp_login.headers().get(SET_COOKIE).is_none());
        let body = to_bytes(resp_login.into_body(), 16_384).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let challenge = v["mfa_challenge_token"].as_str().unwrap().to_owned();

        // 3. Step 2 MFA verify -> returns Set-Cookie (HttpOnly; Secure; SameSite=Strict)
        let totp = generate_totp_code(&secret, now_unix()).unwrap();
        let mfa_payload = serde_json::json!({
            "mfa_challenge_token": challenge,
            "code": totp,
        });
        let resp_mfa = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/mfa/verify")
                    .header("content-type", "application/json")
                    .body(Body::from(mfa_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_mfa.status(), StatusCode::OK);
        let cookie_hdr = resp_mfa
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(cookie_hdr.contains("HttpOnly; Secure; SameSite=Strict"));
        let session_pair = cookie_hdr.split(';').next().unwrap().to_owned();

        // 4. Authenticated /api/v1/overview, /api/v1/policies, /api/v1/feeds -> 200 OK
        for uri in ["/api/v1/overview", "/api/v1/policies", "/api/v1/feeds"] {
            let resp_ok = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(COOKIE, &session_pair)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp_ok.status(), StatusCode::OK, "failed on {uri}");
        }
    }
}
