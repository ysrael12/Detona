//! Router assembly, bind policy, and serving over TLS (Spec 16 / ADR-0007).

use crate::routes;
use crate::state::WebState;
use crate::tls::{ClientAddr, TlsListener};
use axum::Router;
use detona_core::{UiBindPolicy, WebUiConfig};
use rustls::ServerConfig;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;

const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Errors raised when binding or starting the Management Web UI server.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebError {
    /// Attempted to bind an unspecified wildcard address (`0.0.0.0` / `::`) under a restricted policy.
    #[error("insecure bind address `{0}` forbidden by web_ui.bind_policy (ADR-0007)")]
    InsecureBindAddress(IpAddr),

    /// Required VPN management interface IP was not available.
    #[error("no WireGuard management IP available to bind Web UI")]
    MissingVpnManagementIp,

    /// Without TLS, browsers refuse the `Secure` session cookie and credentials travel in clear text.
    #[error("binding `{ip}` requires TLS, but the certificate is missing: `{cert_path}`")]
    TlsRequired { ip: IpAddr, cert_path: String },

    /// Certificate or private key could not be used.
    #[error("invalid TLS certificate or key: {0}")]
    Tls(String),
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

/// Builds the Axum router with HTMX components, the JSON API, embedded assets, and `/metrics`.
pub fn build_router(state: Arc<WebState>) -> Router {
    Router::new()
        .merge(routes::views::router())
        .merge(routes::auth::router())
        .merge(routes::policies::router())
        .merge(routes::vpn::router())
        .merge(routes::api::router())
        .with_state(state)
}

/// Serves the console on an already-bound listener until `shutdown` resolves.
///
/// # Errors
/// Propagates underlying hyper/tokio I/O errors.
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    state: Arc<WebState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let service =
        build_router(Arc::clone(&state)).into_make_service_with_connect_info::<ClientAddr>();
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            state.sweep();
        }
    });
    let result = match tls {
        Some(config) => {
            let listener = TlsListener::new(listener, config)?;
            axum::serve(listener, service)
                .with_graceful_shutdown(shutdown)
                .await
        }
        None => {
            axum::serve(listener, service)
                .with_graceful_shutdown(shutdown)
                .await
        }
    };
    sweeper.abort();
    result
}
