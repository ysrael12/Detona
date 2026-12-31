//! Observability, structured security events, Prometheus metrics, revisions, and Safe Apply (Spec 13 / ADR-0005).

pub mod events;
pub mod metrics;
pub mod revisions;
pub mod safe_apply;

pub use events::{
    EventPipeline, EventRecord, JsonlRotatingSink, SecurityEvent, Severity, format_syslog_rfc5424,
};
pub use metrics::{GatewayMetricSnapshot, MetricsRegistry};
pub use revisions::{ObsError, RevisionManager, RevisionMeta, render_line_diff};
pub use safe_apply::{AuditAction, ConfigAuditEvent, SafeApplyController, SafeApplyReceipt};
