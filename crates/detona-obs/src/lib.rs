//! Observability, structured security events, Prometheus metrics, revisions, and Safe Apply (Spec 13 / ADR-0005).

pub mod events;
pub mod fsutil;
pub mod metrics;
pub mod revisions;
pub mod safe_apply;
#[cfg(test)]
mod testutil;

pub use events::{
    EventPipeline, EventRecord, JsonlRotatingSink, SecurityEvent, Severity, format_syslog_rfc5424,
};
pub use fsutil::write_atomic;
pub use metrics::{FeedStatus, GatewayMetricSnapshot, MetricsRegistry, TrafficTotals};
pub use revisions::{ObsError, RevisionLock, RevisionManager, RevisionMeta, render_line_diff};
pub use safe_apply::{
    ApplyStatus, AuditAction, ConfigAuditEvent, Observer, SafeApplyController, SafeApplyOptions,
    SafeApplyReceipt, Startup,
};
