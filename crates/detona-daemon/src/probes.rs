//! Multi-WAN: probes each gateway through its own uplink and moves traffic away from failed ones.

use crate::{DaemonSupervisor, pause, stop_signal};
use detona_core::{GatewayHealth, RoutingConfig, WanGateway, WanSelection};
use detona_net::{
    GatewayHealthTracker, GatewayStatus, ProbeSample, install_policy_routing, refresh_routes,
    strict_rp_filter,
};
use detona_obs::{EventRecord, GatewayMetricSnapshot, SecurityEvent, Severity};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

const PROBE_PORT: u16 = 443;
/// How often configuration and routes are checked when no gateway changes.
const RECONCILE: Duration = Duration::from_secs(2);

/// What is currently installed in the kernel.
#[derive(Default)]
struct Installed {
    routing: RoutingConfig,
    /// `None` until the selection was written for `routing`.
    selection: Option<WanSelection>,
    routes: bool,
    failing: Option<String>,
}

pub(crate) async fn run(
    sup: Arc<DaemonSupervisor>,
    stop: watch::Receiver<bool>,
) -> (&'static str, Result<(), String>) {
    if sup.state.simulation {
        stop_signal(stop).await;
        return ("WAN", Ok(()));
    }
    // The first pass always runs, to remove routes left by a previous configuration.
    let mut installed = Installed::default();
    let mut health: BTreeMap<String, GatewayHealth> = BTreeMap::new();
    let mut tasks = JoinSet::new();
    let (report, mut reports) = mpsc::unbounded_channel();
    loop {
        let wanted = sup.state.active().routing.clone();
        if wanted != installed.routing {
            tasks.shutdown().await;
            while reports.try_recv().is_ok() {}
            sup.state.metrics.clear_gateways();
            health = wanted
                .gateways
                .iter()
                .map(|g| (g.name.clone(), GatewayHealth::Up { rtt_ms: 0.0 }))
                .collect();
            if wanted.enabled {
                for gateway in &wanted.gateways {
                    let (sup, gateway) = (Arc::clone(&sup), gateway.clone());
                    tasks.spawn(watch_gateway(sup, gateway, report.clone()));
                }
            }
            installed = Installed {
                routing: wanted,
                ..Installed::default()
            };
        }

        let state = Arc::clone(&sup.state);
        let snapshot = health.clone();
        installed = match tokio::task::spawn_blocking(move || {
            installed.reconcile(&state.control, &snapshot);
            installed
        })
        .await
        {
            Ok(installed) => installed,
            Err(err) => return ("WAN", Err(err.to_string())),
        };
        if let Some(Err(err)) = tasks.try_join_next() {
            return ("WAN", Err(err.to_string()));
        }

        tokio::select! {
            running = pause(&stop, RECONCILE) => {
                if !running {
                    tasks.shutdown().await;
                    return ("WAN", Ok(()));
                }
            }
            Some((name, now)) = reports.recv() => {
                health.insert(name, now);
            }
        }
    }
}

impl Installed {
    fn reconcile(
        &mut self,
        control: &detona_obs::SafeApplyController,
        health: &BTreeMap<String, GatewayHealth>,
    ) {
        let result = self.try_reconcile(control, health);
        if let Err(err) = &result
            && self.failing.as_ref() != Some(err)
        {
            eprintln!("detonad: Multi-WAN is not fully active, will keep trying: {err}");
        }
        self.failing = result.err();
    }

    fn try_reconcile(
        &mut self,
        control: &detona_obs::SafeApplyController,
        health: &BTreeMap<String, GatewayHealth>,
    ) -> Result<(), String> {
        if !self.routes {
            install_policy_routing(&self.routing).map_err(|e| e.to_string())?;
            self.routes = true;
        }
        if !self.routing.enabled || self.routing.gateways.is_empty() {
            return Ok(());
        }
        let selection = self
            .routing
            .select(|name| health.get(name).copied().unwrap_or(GatewayHealth::Down));
        if self.selection.as_ref() != Some(&selection) {
            // A new configuration may already be active; its own pass will follow.
            let stale = control
                .active()
                .is_none_or(|active| active.routing != self.routing);
            if !stale {
                control
                    .with_backend(|b| b.sync_wan(&self.routing, &selection))
                    .map_err(|e| e.to_string())?;
                self.selection = Some(selection);
            }
        }
        let missing = refresh_routes(&self.routing);
        let strict = strict_rp_filter(&self.routing);
        if missing.is_empty() && strict.is_empty() {
            return Ok(());
        }
        if missing.is_empty() {
            return Err(format!(
                "replies on {} are dropped by strict reverse path filtering; set net.ipv4.conf.<interface>.rp_filter=2",
                strict.join(", ")
            ));
        }
        Err(format!("no route through {}", missing.join(", ")))
    }
}

async fn watch_gateway(
    sup: Arc<DaemonSupervisor>,
    gateway: WanGateway,
    report: mpsc::UnboundedSender<(String, GatewayHealth)>,
) {
    let mut tracker = GatewayHealthTracker::from_gateways(std::slice::from_ref(&gateway));
    let mut interval = tokio::time::interval(Duration::from_secs(gateway.sla.interval_secs));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_error = None;
    loop {
        interval.tick().await;
        let sample = match probe(&gateway).await {
            Ok(rtt) => {
                last_error = None;
                ProbeSample {
                    reachable: true,
                    rtt_ms: rtt.as_secs_f64() * 1_000.0,
                    packet_loss_pct: 0.0,
                }
            }
            Err(err) => {
                let err = err.to_string();
                if last_error.as_ref() != Some(&err) {
                    eprintln!(
                        "detonad: probe through gateway `{}` failed: {err}",
                        gateway.name
                    );
                    last_error = Some(err);
                }
                ProbeSample {
                    reachable: false,
                    rtt_ms: 0.0,
                    packet_loss_pct: 100.0,
                }
            }
        };
        if let Some(change) = tracker.record_probe(&gateway.name, sample) {
            sup.events.emit(EventRecord::now(
                sup.config.hostname.clone(),
                Severity::Warning,
                SecurityEvent::GatewayTransition {
                    gateway: change.gateway,
                    from: format!("{:?}", change.from),
                    to: format!("{:?}", change.to),
                    rtt_ms: change.rtt_ms,
                    loss_pct: change.packet_loss_pct,
                },
            ));
        }
        if let Some(state) = tracker.state(&gateway.name) {
            let _ = report.send((gateway.name.clone(), state.health()));
            sup.state.metrics.set_gateway(GatewayMetricSnapshot {
                name: gateway.name.clone(),
                up_value: match state.status {
                    GatewayStatus::Up => 1.0,
                    GatewayStatus::Degraded => 0.5,
                    GatewayStatus::Down => 0.0,
                },
                rtt_ms: state.last_rtt_ms,
                loss_pct: state.last_loss_pct,
            });
        }
    }
}

/// Returns the fastest TCP round trip to any SLA target, so one dead target is not an outage.
async fn probe(gateway: &WanGateway) -> io::Result<Duration> {
    let timeout = Duration::from_millis(gateway.sla.timeout_ms);
    let mut attempts = JoinSet::new();
    for &target in &gateway.sla.targets {
        let (interface, mark) = (gateway.interface.clone(), gateway.fwmark);
        attempts.spawn(async move {
            let addr = SocketAddr::new(target, PROBE_PORT);
            tokio::time::timeout(timeout, connect_through(&interface, Some(mark), addr))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        });
    }
    let mut failure = io::Error::from(io::ErrorKind::TimedOut);
    while let Some(attempt) = attempts.join_next().await {
        match attempt.map_err(io::Error::other)? {
            Ok(rtt) => return Ok(rtt),
            Err(err) => failure = err,
        }
    }
    Err(failure)
}

/// Times a TCP handshake through `interface`. The mark selects the gateway's own routing table, so
/// a backup uplink is reachable even while the main default route points elsewhere.
pub(crate) async fn connect_through(
    interface: &str,
    mark: Option<u32>,
    addr: SocketAddr,
) -> io::Result<Duration> {
    let socket = if addr.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }?;
    socket.bind_device(Some(interface.as_bytes()))?;
    if let Some(mark) = mark {
        // SAFETY: the descriptor is open, and the pointer and length describe a live `u32`.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                std::ptr::from_ref(&mark).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let start = Instant::now();
    match socket.connect(addr).await {
        Ok(_) => Ok(start.elapsed()),
        // A reset is an answer: the path works even though the port is closed.
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => Ok(start.elapsed()),
        Err(err) => Err(err),
    }
}
