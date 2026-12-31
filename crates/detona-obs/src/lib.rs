//! Observability, configuration revisions, diffs, and Dead-Man's Switch Safe Apply (Spec 13 / ADR-0005).

pub mod revisions;
pub mod safe_apply;

pub use revisions::{ObsError, RevisionMeta, RevisionManager, render_line_diff};
pub use safe_apply::{AuditAction, ConfigAuditEvent, SafeApplyController, SafeApplyReceipt};
