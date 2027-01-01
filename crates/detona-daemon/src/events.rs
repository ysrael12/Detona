//! Event log worker and the bridge from Safe Apply audit records to events.

use crate::{DaemonSupervisor, stop_signal};
use detona_obs::{
    AuditAction, EventPipeline, EventRecord, JsonlRotatingSink, MetricsRegistry, Observer,
    SecurityEvent, Severity, format_syslog_rfc5424,
};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;

const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const LOG_FILES: usize = 5;
/// Events kept in memory while the log cannot be written; the oldest are dropped beyond this.
const MAX_BACKLOG: usize = 4_096;

/// Returns an observer turning audit records into events. Failed rollbacks are critical.
pub fn audit_observer(events: Arc<EventPipeline>, hostname: String) -> Observer {
    Box::new(move |audit| {
        let severity = match audit.action {
            AuditAction::RollbackFailed => Severity::Critical,
            AuditAction::AutoRollback => Severity::Warning,
            _ => Severity::Notice,
        };
        if severity == Severity::Critical {
            eprintln!(
                "detonad: CRITICAL: could not restore the previous rules, revision {} is still active: {}",
                audit.revision_id,
                audit.detail.as_deref().unwrap_or("unknown error"),
            );
        }
        events.emit(EventRecord::now(
            hostname.clone(),
            severity,
            SecurityEvent::ConfigAudit {
                actor: audit.actor.clone(),
                action: audit.action.as_str().to_owned(),
                revision_id: audit.revision_id.clone(),
                detail: audit.detail.clone(),
            },
        ));
    })
}

/// Writes events to the JSONL log and, optionally, to a syslog collector.
pub(crate) struct EventSink {
    events: Arc<EventPipeline>,
    metrics: Arc<MetricsRegistry>,
    log: JsonlRotatingSink,
    /// Traffic rotates on its own, so a flood cannot push audit records out of the event log.
    traffic_log: JsonlRotatingSink,
    syslog_target: Option<SocketAddr>,
    syslog: Option<UdpSocket>,
    backlog: VecDeque<EventRecord>,
    lost: u64,
    failures: u64,
    failing: bool,
}

impl EventSink {
    pub(crate) fn new(sup: &DaemonSupervisor) -> Self {
        let path = &sup.config.event_log_path;
        let sink = |path| JsonlRotatingSink::new(path, LOG_MAX_BYTES, LOG_FILES);
        Self {
            events: Arc::clone(&sup.events),
            metrics: Arc::clone(&sup.state.metrics),
            log: sink(path.clone()),
            traffic_log: sink(path.with_file_name("traffic.jsonl")),
            syslog_target: sup.config.syslog_udp_target,
            syslog: None,
            backlog: VecDeque::new(),
            lost: 0,
            failures: 0,
            failing: false,
        }
    }

    pub(crate) async fn run(mut self, stop: watch::Receiver<bool>) {
        if let Some(target) = self.syslog_target {
            let any = if target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match UdpSocket::bind(any).await {
                Ok(socket) => self.syslog = Some(socket),
                Err(err) => eprintln!("detonad: syslog disabled: {err}"),
            }
        }
        let mut interval = tokio::time::interval(FLUSH_INTERVAL);
        loop {
            let stopping = tokio::select! {
                () = stop_signal(stop.clone()) => true,
                _ = interval.tick() => false,
            };
            self.flush().await;
            if stopping {
                if !self.backlog.is_empty() {
                    eprintln!(
                        "detonad: {} events could not be written",
                        self.backlog.len()
                    );
                }
                return;
            }
        }
    }

    /// Writes everything buffered. After a failure, the remaining events wait for the next call.
    async fn flush(&mut self) {
        for record in self.events.drain(usize::MAX) {
            // Syslog over UDP has no delivery feedback, so each event is sent exactly once.
            if let (Some(socket), Some(target)) = (&self.syslog, self.syslog_target) {
                let _ = socket
                    .send_to(format_syslog_rfc5424(&record).as_bytes(), target)
                    .await;
            }
            self.backlog.push_back(record);
        }
        while let Some(record) = self.backlog.front() {
            let log = match record.event {
                SecurityEvent::Traffic { .. } | SecurityEvent::TrafficSuppressed { .. } => {
                    &self.traffic_log
                }
                _ => &self.log,
            };
            if let Err(err) = log.write_event(record) {
                self.failures += 1;
                if !self.failing {
                    eprintln!("detonad: cannot write the event log, will keep trying: {err}");
                }
                self.failing = true;
                break;
            }
            self.failing = false;
            self.backlog.pop_front();
        }
        while self.backlog.len() > MAX_BACKLOG {
            self.backlog.pop_front();
            self.lost += 1;
        }
        self.metrics
            .set_event_stats(self.events.dropped_events() + self.lost, self.failures);
    }
}
