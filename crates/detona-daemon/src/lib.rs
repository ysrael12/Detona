//! Detona background supervisor (`detonad`): owns the enforcement backend, Safe Apply, telemetry,
//! threat feeds, WAN failover, traffic shaping, the control socket, and the Web UI (Specs 00, 12, 13, 14, 16).

mod events;
mod feeds;
pub mod ipc;
mod probes;
mod shaper;
mod telemetry;
mod traffic;

pub use events::audit_observer;
pub use feeds::FeedsConfig;
pub use ipc::{IpcRequest, IpcResponse};

use crate::events::EventSink;
use detona_core::{FirewallConfig, TunnelRole};
use detona_obs::EventPipeline;
use detona_web::WebState;
use rustls::ServerConfig;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Time allowed for workers, and then for the event log, to finish on shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Errors raised while starting or supervising `detonad`.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("daemon I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("cannot listen on {addr} for the web UI: {source}")]
    WebBind {
        addr: SocketAddr,
        source: std::io::Error,
    },

    #[error("`{path}` exists and is not a socket; refusing to replace it")]
    NotASocket { path: String },

    #[error("another daemon is already answering on `{path}`")]
    AlreadyRunning { path: String },

    /// A service stopped on its own. The daemon exits so its supervisor restarts everything.
    #[error("the {worker} worker stopped: {reason}")]
    WorkerStopped {
        worker: &'static str,
        reason: String,
    },
}

/// Listener settings of the embedded Web UI.
#[derive(Debug, Clone)]
pub struct WebListen {
    pub addrs: Vec<SocketAddr>,
    pub tls: Option<Arc<ServerConfig>>,
}

/// Runtime parameters for [`DaemonSupervisor`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub hostname: String,
    pub ipc_socket_path: PathBuf,
    pub event_log_path: PathBuf,
    pub syslog_udp_target: Option<SocketAddr>,
    pub web: Option<WebListen>,
    /// Threat feeds to download and enforce, or `None` to download nothing.
    pub feeds: Option<FeedsConfig>,
}

/// Returns the firewall's address inside the first WireGuard tunnel with the `management` role.
#[must_use]
pub fn management_ip(cfg: &FirewallConfig) -> Option<IpAddr> {
    cfg.vpn
        .wireguard
        .iter()
        .find(|t| t.role == TunnelRole::Management)
        .map(|t| t.address.net().addr())
}

/// Background services sharing one [`WebState`], whose controller owns the backend.
pub struct DaemonSupervisor {
    pub config: DaemonConfig,
    pub state: Arc<WebState>,
    pub events: Arc<EventPipeline>,
}

impl DaemonSupervisor {
    /// Bundles the services. `state.control` must already have been started.
    #[must_use]
    pub fn new(config: DaemonConfig, state: Arc<WebState>, events: Arc<EventPipeline>) -> Self {
        Self {
            config,
            state,
            events,
        }
    }

    /// Runs every service until `shutdown` becomes `true` or one of them stops on its own.
    ///
    /// Pending events are written before returning. Confirmed kernel rules are left
    /// active, and rules still awaiting confirmation are undone.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if a socket cannot be opened, or if a worker stops unexpectedly.
    pub async fn run(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), DaemonError> {
        // Every listener opens before any worker starts, so a bad setup fails without side effects.
        let ipc = ipc::bind(&self.config.ipc_socket_path)?;
        let mut web = Vec::new();
        if let Some(listen) = &self.config.web {
            for &addr in &listen.addrs {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|source| DaemonError::WebBind { addr, source })?;
                web.push((listener, listen.tls.clone()));
            }
        }

        // The sink has its own stop signal: it must outlive the workers that emit events.
        let (stop_sink, sink_stopped) = watch::channel(false);
        let mut sink = tokio::spawn(EventSink::new(&self).run(sink_stopped));

        let (stop, stopped) = watch::channel(false);
        let mut workers: JoinSet<(&'static str, Result<(), String>)> = JoinSet::new();
        for (listener, tls) in web {
            let (state, signal) = (Arc::clone(&self.state), stopped.clone());
            workers.spawn(async move {
                let result = detona_web::serve(listener, tls, state, stop_signal(signal)).await;
                ("web UI", result.map_err(|e| e.to_string()))
            });
        }
        workers.spawn(ipc::serve(ipc, Arc::clone(&self), stopped.clone()));
        workers.spawn(telemetry::run(Arc::clone(&self), stopped.clone()));
        workers.spawn(probes::run(Arc::clone(&self), stopped.clone()));
        workers.spawn(traffic::run(Arc::clone(&self), stopped.clone()));
        workers.spawn(shaper::run(Arc::clone(&self), stopped.clone()));
        if let Some(cfg) = self.config.feeds.clone() {
            workers.spawn(feeds::run(cfg, Arc::clone(&self), stopped));
        }

        let result = tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => Ok(()),
            Some(ended) = workers.join_next() => {
                let (worker, reason) = match ended {
                    Ok((worker, Ok(()))) => (worker, "it ended without an error".to_owned()),
                    Ok((worker, Err(reason))) => (worker, reason),
                    Err(err) => ("background", err.to_string()),
                };
                Err(DaemonError::WorkerStopped { worker, reason })
            }
            ended = &mut sink => {
                let reason = ended.map_or_else(|e| e.to_string(), |()| "it ended".to_owned());
                Err(DaemonError::WorkerStopped { worker: "event log", reason })
            }
        };

        let _ = stop.send(true);
        let drained = async { while workers.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, drained).await;
        workers.shutdown().await;
        // Nobody can confirm any more, so unconfirmed rules must not outlive the daemon.
        let state = Arc::clone(&self.state);
        let _ = tokio::task::spawn_blocking(move || state.control.revert("shutdown")).await;
        let _ = stop_sink.send(true);
        if !sink.is_finished()
            && tokio::time::timeout(SHUTDOWN_GRACE, &mut sink)
                .await
                .is_err()
        {
            eprintln!(
                "detonad: gave up writing {} pending events",
                self.events.len()
            );
            sink.abort();
        }
        let _ = std::fs::remove_file(&self.config.ipc_socket_path);
        result
    }
}

/// Resolves once `stop` becomes `true`, or its sender is gone.
async fn stop_signal(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Waits for `delay`. Returns `false` if the daemon is stopping.
async fn pause(stop: &watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        () = stop_signal(stop.clone()) => false,
        () = tokio::time::sleep(delay) => true,
    }
}

#[cfg(test)]
mod tests;
