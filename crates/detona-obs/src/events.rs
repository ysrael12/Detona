//! Structured Security Events, bounded non-blocking [`EventPipeline`], RFC 5424 Syslog, and JSONL rotating sink (Spec 13).

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Events kept in memory for [`EventPipeline::recent`].
const HISTORY: usize = 1_000;

/// RFC 5424 Syslog severity values (`0..=7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Emergency = 0,
    Alert = 1,
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

/// Structured security/telemetry event emitted by Detona subsystems.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecurityEvent {
    Traffic {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src_port: Option<u16>,
        dst_port: Option<u16>,
        /// `accept`, `drop`, or `reject`.
        action: String,
        rule_id: Option<u32>,
        /// What decided: `id=<rule>`, `default_input`, `threat`, `rpf`, and so on.
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        in_iface: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        out_iface: Option<String>,
        /// Identical packets grouped in this event.
        packets: u64,
    },
    /// Logged packets left out because too many distinct flows arrived at once.
    TrafficSuppressed { packets: u64 },
    DosAlert {
        src_ip: IpAddr,
        reason: String,
        auto_banned: bool,
    },
    DpiAlert {
        src_ip: IpAddr,
        domain: Option<String>,
        ja3: Option<String>,
        category: String,
        action: String,
    },
    GatewayTransition {
        gateway: String,
        from: String,
        to: String,
        rtt_ms: f64,
        loss_pct: f64,
    },
    ConfigAudit {
        actor: String,
        action: String,
        revision_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

/// Timestamped envelope wrapping a [`SecurityEvent`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventRecord {
    pub timestamp: DateTime<Utc>,
    pub hostname: String,
    pub severity: Severity,
    pub event: SecurityEvent,
}

impl EventRecord {
    /// Creates a new timestamped event record.
    #[must_use]
    pub fn now(hostname: impl Into<String>, severity: Severity, event: SecurityEvent) -> Self {
        Self {
            timestamp: Utc::now(),
            hostname: hostname.into(),
            severity,
            event,
        }
    }

    /// Returns a compact message-ID token for RFC 5424 Syslog headers.
    #[must_use]
    pub fn msg_id(&self) -> &'static str {
        match &self.event {
            SecurityEvent::Traffic { .. } | SecurityEvent::TrafficSuppressed { .. } => "TRAFFIC",
            SecurityEvent::DosAlert { .. } => "DOS",
            SecurityEvent::DpiAlert { .. } => "DPI",
            SecurityEvent::GatewayTransition { .. } => "MULTIWAN",
            SecurityEvent::ConfigAudit { .. } => "AUDIT",
        }
    }
}

/// Formats an [`EventRecord`] into an RFC 5424 Syslog message (facility `local0` = 16).
#[must_use]
pub fn format_syslog_rfc5424(record: &EventRecord) -> String {
    const FACILITY_LOCAL0: u8 = 16;
    let pri = FACILITY_LOCAL0 * 8 + (record.severity as u8);
    let ts = record
        .timestamp
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    let host = if record.hostname.trim().is_empty() {
        "-"
    } else {
        record.hostname.as_str()
    };
    let payload = serde_json::to_string(&record.event).unwrap_or_else(|_| "{}".to_owned());
    format!(
        "<{pri}>1 {ts} {host} detona - {} - {payload}",
        record.msg_id()
    )
}

/// Bounded, non-blocking event pipeline that drops the oldest event under backpressure (Spec 13).
///
/// The dataplane NEVER blocks waiting for slow disks or remote SIEM collectors.
pub struct EventPipeline {
    capacity: usize,
    queue: Mutex<VecDeque<EventRecord>>,
    /// The last events, kept after they are drained.
    history: Mutex<VecDeque<EventRecord>>,
    enqueued_total: AtomicU64,
    dropped_events: AtomicU64,
}

impl EventPipeline {
    /// Creates a bounded pipeline holding at most `capacity` buffered events (minimum 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            queue: Mutex::new(VecDeque::with_capacity(cap)),
            history: Mutex::new(VecDeque::new()),
            enqueued_total: AtomicU64::new(0),
            dropped_events: AtomicU64::new(0),
        }
    }

    /// Pushes an event without ever blocking; if full, evicts the oldest event and increments `dropped_events`.
    pub fn emit(&self, record: EventRecord) {
        {
            let mut history = self.history.lock().expect("event history lock poisoned");
            if history.len() >= HISTORY {
                history.pop_front();
            }
            history.push_back(record.clone());
        }
        let mut q = self.queue.lock().expect("event pipeline lock poisoned");
        if q.len() >= self.capacity {
            q.pop_front();
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(record);
        self.enqueued_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Drains up to `max_batch` buffered events in FIFO order.
    pub fn drain(&self, max_batch: usize) -> Vec<EventRecord> {
        let mut q = self.queue.lock().expect("event pipeline lock poisoned");
        let n = max_batch.min(q.len());
        q.drain(..n).collect()
    }

    /// Returns the last `limit` events, oldest first, including those already drained.
    pub fn recent(&self, limit: usize) -> Vec<EventRecord> {
        let history = self.history.lock().expect("event history lock poisoned");
        let skip = history.len().saturating_sub(limit);
        history.iter().skip(skip).cloned().collect()
    }

    /// Number of currently queued events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue
            .lock()
            .expect("event pipeline lock poisoned")
            .len()
    }

    /// Returns `true` if no events are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total events evicted due to backpressure (`detona_events_dropped_total`).
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Total events submitted to the pipeline.
    #[must_use]
    pub fn enqueued_total(&self) -> u64 {
        self.enqueued_total.load(Ordering::Relaxed)
    }
}

/// Size-rotating JSON Lines (`.jsonl`) local log sink (Spec 13).
pub struct JsonlRotatingSink {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
}

impl JsonlRotatingSink {
    /// Creates a rotating JSONL sink writing to `path` and rotating when size >= `max_bytes`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64, max_files: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes: max_bytes.max(256),
            max_files: max_files.max(1),
        }
    }

    /// Appends one serialized JSONL record, rotating archive files if needed.
    ///
    /// # Errors
    /// Returns I/O or serialization errors.
    pub fn write_event(&self, record: &EventRecord) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let line = serde_json::to_string(record).map_err(io::Error::other)?;
        let line_len = (line.len() + 1) as u64;

        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len().saturating_add(line_len) > self.max_bytes
        {
            self.rotate()?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        Ok(())
    }

    fn rotate(&self) -> io::Result<()> {
        for idx in (1..self.max_files).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            if src.exists() {
                fs::rename(&src, &dst)?;
            }
        }
        if self.path.exists() {
            let first = rotated_path(&self.path, 1);
            fs::rename(&self.path, first)?;
        }
        Ok(())
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{index}", base.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(seq: u16) -> EventRecord {
        EventRecord::now(
            "detona-edge-01",
            Severity::Warning,
            SecurityEvent::Traffic {
                src_ip: "192.168.10.20".parse().unwrap(),
                dst_ip: "1.1.1.1".parse().unwrap(),
                protocol: "tcp".to_owned(),
                src_port: None,
                dst_port: Some(seq),
                action: "drop".to_owned(),
                rule_id: Some(10),
                reason: "id=10".to_owned(),
                in_iface: None,
                out_iface: None,
                packets: 1,
            },
        )
    }

    #[test]
    fn bounded_pipeline_drops_oldest_without_blocking() {
        let pipe = EventPipeline::new(3);
        for port in 1..=5 {
            pipe.emit(sample_event(port));
        }

        assert_eq!(pipe.len(), 3);
        assert_eq!(pipe.enqueued_total(), 5);
        assert_eq!(pipe.dropped_events(), 2);

        let drained = pipe.drain(10);
        assert_eq!(drained.len(), 3);
        assert_eq!(pipe.recent(2), drained[1..]);
        if let SecurityEvent::Traffic { dst_port, .. } = &drained[0].event {
            assert_eq!(*dst_port, Some(3));
        } else {
            panic!("unexpected event variant");
        }
    }

    #[test]
    fn syslog_rfc5424_formats_pri_header_and_json_body() {
        let rec = EventRecord::now(
            "gw-edge",
            Severity::Alert,
            SecurityEvent::DosAlert {
                src_ip: "198.51.100.77".parse().unwrap(),
                reason: "vertical_port_scan".to_owned(),
                auto_banned: true,
            },
        );
        let msg = format_syslog_rfc5424(&rec);
        // local0 (16)*8 + Alert (1) = 129
        assert!(msg.starts_with("<129>1 "));
        assert!(msg.contains(" gw-edge detona - DOS - "));
        assert!(msg.contains("\"vertical_port_scan\""));
    }

    #[test]
    fn jsonl_sink_rotates_when_max_bytes_exceeded() {
        let dir = std::env::temp_dir().join(format!(
            "detona-jsonl-rot-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let log_path = dir.join("events.jsonl");
        let sink = JsonlRotatingSink::new(&log_path, 300, 2);

        for i in 1..=6 {
            sink.write_event(&sample_event(i)).unwrap();
        }

        assert!(log_path.exists());
        assert!(rotated_path(&log_path, 1).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
