//! Detona background supervisor daemon (`detonad`) orchestrating IPC Unix Socket, Multi-WAN SLA probes, Event Sink, and Web UI (Specs 00, 12, 13, 14, 16).

use detona_core::{FirewallConfig, WanGateway};
use detona_intel::ThreatFeedConfig;
use detona_net::{GatewayHealthTracker, GatewayStatus, ProbeSample};
use detona_obs::{
    EventPipeline, EventRecord, GatewayMetricSnapshot, JsonlRotatingSink, MetricsRegistry,
    SecurityEvent, Severity, format_syslog_rfc5424,
};
use detona_web::{Authenticator, VpnTopologyGraph, WebState, resolve_bind_addrs, serve as serve_web};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket, UnixListener};
use tokio::sync::watch;

/// Errors raised while starting or supervising `detonad`.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("daemon I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("web UI bind policy error: {0}")]
    Web(#[from] detona_web::WebError),
}

/// Runtime parameters for [`DaemonSupervisor`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub hostname: String,
    pub ipc_socket_path: PathBuf,
    pub event_log_path: PathBuf,
    pub syslog_udp_target: Option<SocketAddr>,
    pub web_bind_ip: Option<IpAddr>,
    pub probe_interval_secs: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            hostname: "detona-edge".to_owned(),
            ipc_socket_path: PathBuf::from("/run/detona/detonad.sock"),
            event_log_path: PathBuf::from("/var/log/detona/events.jsonl"),
            syslog_udp_target: None,
            web_bind_ip: None,
            probe_interval_secs: 10,
        }
    }
}

/// Control-plane IPC request accepted over the Unix domain socket (Spec 00).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Metrics,
    VpnTopology,
}

/// Structured JSON response returned over the Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub data: serde_json::Value,
}

/// Shared daemon supervisor holding active telemetry, SLA state, Web UI state, and graceful shutdown channel.
pub struct DaemonSupervisor {
    pub config: DaemonConfig,
    pub web_state: Arc<WebState>,
    pub events: Arc<EventPipeline>,
    pub gateways: Vec<WanGateway>,
    pub tracker: Arc<Mutex<GatewayHealthTracker>>,
}

impl DaemonSupervisor {
    /// Constructs a new [`DaemonSupervisor`] wiring together config, auth, threat feeds, metrics, and WAN gateways.
    #[must_use]
    pub fn new(
        daemon_cfg: DaemonConfig,
        firewall_cfg: FirewallConfig,
        auth: Authenticator,
        feeds: Vec<ThreatFeedConfig>,
        gateways: Vec<WanGateway>,
    ) -> Self {
        let metrics = Arc::new(MetricsRegistry::new());
        metrics
            .threat_feed_entries
            .store(feeds.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let web_state = WebState::with_telemetry(auth, firewall_cfg, metrics, feeds);
        let tracker = Arc::new(Mutex::new(GatewayHealthTracker::from_gateways(&gateways)));
        Self {
            config: daemon_cfg,
            web_state,
            events: Arc::new(EventPipeline::new(4096)),
            gateways,
            tracker,
        }
    }

    /// Runs all background tasks (IPC Unix socket, event sink, SLA probes, optional Web UI) until `shutdown_rx` signals `true`.
    ///
    /// # Errors
    /// Returns [`DaemonError`] if socket binding fails.
    pub async fn run(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), DaemonError> {
        // 1. Bind IPC Unix Socket (mode 0660)
        prepare_ipc_socket_path(&self.config.ipc_socket_path)?;
        let ipc_listener = UnixListener::bind(&self.config.ipc_socket_path)?;
        let _ = fs::set_permissions(&self.config.ipc_socket_path, fs::Permissions::from_mode(0o660));

        let ipc_sup = Arc::clone(&self);
        let mut ipc_stop = shutdown_rx.clone();
        let ipc_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ipc_stop.changed() => {
                        if *ipc_stop.borrow() { break; }
                    }
                    accepted = ipc_listener.accept() => {
                        if let Ok((stream, _)) = accepted {
                            let sup = Arc::clone(&ipc_sup);
                            tokio::spawn(async move {
                                let _ = handle_ipc_client(stream, &sup).await;
                            });
                        }
                    }
                }
            }
        });

        // 2. Event Sink Worker (JSONL rotation + optional Syslog RFC 5424 UDP)
        let sink_sup = Arc::clone(&self);
        let mut sink_stop = shutdown_rx.clone();
        let sink_task = tokio::spawn(async move {
            let sink = JsonlRotatingSink::new(&sink_sup.config.event_log_path, 10 * 1024 * 1024, 5);
            let udp = match sink_sup.config.syslog_udp_target {
                Some(_) => UdpSocket::bind("0.0.0.0:0").await.ok(),
                None => None,
            };
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = sink_stop.changed() => {
                        if *sink_stop.borrow() { break; }
                    }
                    _ = interval.tick() => {
                        let batch = sink_sup.events.drain(256);
                        for rec in &batch {
                            let _ = sink.write_event(rec);
                            if let (Some(sock), Some(target)) = (&udp, sink_sup.config.syslog_udp_target) {
                                let line = format_syslog_rfc5424(rec);
                                let _ = sock.send_to(line.as_bytes(), target).await;
                            }
                        }
                        sink_sup.web_state.metrics.events_dropped.store(
                            sink_sup.events.dropped_events(),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }
            }
        });

        // 3. Multi-WAN SLA Probe Worker (TCP connect probe with hysteresis)
        let probe_sup = Arc::clone(&self);
        let mut probe_stop = shutdown_rx.clone();
        let probe_task = tokio::spawn(async move {
            let secs = probe_sup.config.probe_interval_secs.max(1);
            let mut interval = tokio::time::interval(Duration::from_secs(secs));
            loop {
                tokio::select! {
                    _ = probe_stop.changed() => {
                        if *probe_stop.borrow() { break; }
                    }
                    _ = interval.tick() => {
                        probe_sup.run_sla_probe_tick().await;
                    }
                }
            }
        });

        // 4. Optional Embedded HTMX + Three.js Web UI Server
        let web_task = if let Some(bind_ip) = self.config.web_bind_ip {
            let cfg_snapshot = self.web_state.config.read().expect("config lock poisoned").web_ui.clone();
            let addrs = resolve_bind_addrs(&cfg_snapshot, Some(bind_ip), None)?;
            let target = addrs[0];
            let listener = tokio::net::TcpListener::bind(target).await?;
            let state = Arc::clone(&self.web_state);
            let mut web_stop = shutdown_rx.clone();
            Some(tokio::spawn(async move {
                tokio::select! {
                    _ = web_stop.changed() => {}
                    _ = serve_web(listener, state) => {}
                }
            }))
        } else {
            None
        };

        // Wait until shutdown requested
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }

        ipc_task.abort();
        sink_task.abort();
        probe_task.abort();
        if let Some(t) = web_task {
            t.abort();
        }
        let _ = fs::remove_file(&self.config.ipc_socket_path);
        Ok(())
    }

    async fn run_sla_probe_tick(&self) {
        if self.gateways.is_empty() {
            return;
        }
        let mut snapshots = Vec::with_capacity(self.gateways.len());
        for gw in &self.gateways {
            let sample = probe_gateway_tcp(gw).await;
            let transition = {
                let mut guard = self.tracker.lock().expect("tracker lock poisoned");
                let tr = guard.record_probe(&gw.name, sample);
                if let Some(st) = guard.state(&gw.name) {
                    let up_val = match st.status {
                        GatewayStatus::Up => 1.0,
                        GatewayStatus::Degraded => 0.5,
                        GatewayStatus::Down => 0.0,
                    };
                    snapshots.push(GatewayMetricSnapshot {
                        name: gw.name.clone(),
                        up_value: up_val,
                        rtt_ms: st.last_rtt_ms,
                        loss_pct: st.last_loss_pct,
                    });
                }
                tr
            };

            if let Some(tr) = transition {
                self.events.emit(EventRecord::now(
                    self.config.hostname.clone(),
                    Severity::Warning,
                    SecurityEvent::GatewayTransition {
                        gateway: tr.gateway,
                        from: format!("{:?}", tr.from),
                        to: format!("{:?}", tr.to),
                        rtt_ms: tr.rtt_ms,
                        loss_pct: tr.packet_loss_pct,
                    },
                ));
            }
        }
        self.web_state.metrics.set_gateways(snapshots);
    }

    /// Evaluates one [`IpcRequest`] synchronously against live daemon state.
    #[must_use]
    pub fn dispatch_ipc(&self, req: &IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::Status => {
                let cfg = self.web_state.config.read().expect("config lock poisoned");
                let feeds = self.web_state.feeds.read().expect("feeds lock poisoned").len();
                IpcResponse {
                    ok: true,
                    data: serde_json::json!({
                        "service": "detonad",
                        "hostname": self.config.hostname,
                        "schema_version": cfg.schema_version,
                        "zones": cfg.zones.len(),
                        "policies": cfg.policies.len(),
                        "wireguard_tunnels": cfg.vpn.wireguard.len(),
                        "ipsec_tunnels": cfg.vpn.ipsec.len(),
                        "threat_feeds": feeds,
                        "buffered_events": self.events.len(),
                    }),
                }
            }
            IpcRequest::Metrics => IpcResponse {
                ok: true,
                data: serde_json::json!({
                    "prometheus": self.web_state.metrics.render_prometheus(),
                }),
            },
            IpcRequest::VpnTopology => {
                let cfg = self.web_state.config.read().expect("config lock poisoned");
                let graph = VpnTopologyGraph::from_config(&cfg);
                IpcResponse {
                    ok: true,
                    data: serde_json::to_value(graph).unwrap_or_default(),
                }
            }
        }
    }
}

async fn probe_gateway_tcp(gw: &WanGateway) -> ProbeSample {
    let Some(&target_ip) = gw.sla.targets.first() else {
        return ProbeSample {
            reachable: false,
            rtt_ms: 0.0,
            packet_loss_pct: 100.0,
        };
    };
    let addr = SocketAddr::new(target_ip, 443);
    let timeout = Duration::from_millis(gw.sla.timeout_ms.max(100));
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => ProbeSample {
            reachable: true,
            rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
            packet_loss_pct: 0.0,
        },
        _ => ProbeSample {
            reachable: false,
            rtt_ms: 0.0,
            packet_loss_pct: 100.0,
        },
    }
}

async fn handle_ipc_client(
    stream: tokio::net::UnixStream,
    sup: &DaemonSupervisor,
) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    if let Some(line) = lines.next_line().await? {
        let resp = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => sup.dispatch_ipc(&req),
            Err(err) => IpcResponse {
                ok: false,
                data: serde_json::json!({ "error": err.to_string() }),
            },
        };
        let mut encoded = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned());
        encoded.push('\n');
        writer.write_all(encoded.as_bytes()).await?;
    }
    Ok(())
}

fn prepare_ipc_socket_path(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_core::AuthPolicyConfig;
    use tokio::net::UnixStream;

    #[tokio::test]
    async fn ipc_unix_socket_serves_status_and_vpn_topology_and_shuts_down_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "detonad-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sock_path = dir.join("detonad.sock");
        let log_path = dir.join("events.jsonl");

        let dcfg = DaemonConfig {
            hostname: "detona-unit".to_owned(),
            ipc_socket_path: sock_path.clone(),
            event_log_path: log_path,
            syslog_udp_target: None,
            web_bind_ip: None,
            probe_interval_secs: 60,
        };
        let fw_cfg = FirewallConfig::from_toml_str(include_str!(
            "../../../configs/detona.edge.example.toml"
        ))
        .unwrap();
        let auth = Authenticator::new(AuthPolicyConfig::default(), 900, 28_800, None);
        let sup = Arc::new(DaemonSupervisor::new(dcfg, fw_cfg, auth, Vec::new(), Vec::new()));

        let (tx, rx) = watch::channel(false);
        let run_sup = Arc::clone(&sup);
        let handle = tokio::spawn(async move { run_sup.run(rx).await });

        // Wait briefly for socket creation
        for _ in 0..20 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(sock_path.exists());

        // Query Status over Unix Socket
        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        client.write_all(b"{\"cmd\":\"status\"}\n").await.unwrap();
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).await.unwrap();
        let resp: IpcResponse = serde_json::from_str(&line).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.data["service"], "detonad");
        assert_eq!(resp.data["ipsec_tunnels"], 1);

        // Query VPN Topology over Unix Socket
        let mut client2 = UnixStream::connect(&sock_path).await.unwrap();
        client2
            .write_all(b"{\"cmd\":\"vpn_topology\"}\n")
            .await
            .unwrap();
        let mut line2 = String::new();
        BufReader::new(client2).read_line(&mut line2).await.unwrap();
        let resp2: IpcResponse = serde_json::from_str(&line2).unwrap();
        assert!(resp2.ok);
        assert!(resp2.data["nodes"].as_array().unwrap().len() >= 3);

        // Graceful shutdown cleans up socket file
        let _ = tx.send(true);
        handle.await.unwrap().unwrap();
        assert!(!sock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
