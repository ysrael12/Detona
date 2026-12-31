//! Dead-Man's Switch Safe Apply controller protecting against remote lockout (Spec 13 / ADR-0005).

use crate::revisions::{ObsError, RevisionManager};
use chrono::Utc;
use detona_backend::{ApplyReport, EnforcementBackend};
use detona_core::FirewallConfig;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

/// Type of configuration audit event emitted during apply/confirm/rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Apply,
    Confirm,
    AutoRollback,
    ManualRollback,
}

/// Structured audit record for configuration lifecycle transitions (Spec 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditEvent {
    pub ts_unix_ms: u64,
    pub revision_id: String,
    pub action: AuditAction,
    pub actor: String,
}

/// Receipt returned immediately after an atomic `apply_with_confirm` call.
#[derive(Debug, Clone)]
pub struct SafeApplyReceipt {
    pub revision_id: String,
    pub report: ApplyReport,
    pub confirm_timeout: Option<Duration>,
}

struct PendingConfirm {
    revision_id: String,
    confirmed: bool,
}

/// Coordinates atomic backend apply, revision snapshots, and automatic Dead-Man's Switch rollback.
pub struct SafeApplyController<B: EnforcementBackend + 'static> {
    backend: Arc<Mutex<B>>,
    revisions: RevisionManager,
    pending: Arc<(Mutex<Option<PendingConfirm>>, Condvar)>,
    audit_log: Arc<Mutex<Vec<ConfigAuditEvent>>>,
}

impl<B: EnforcementBackend + 'static> SafeApplyController<B> {
    /// Creates a new [`SafeApplyController`] managing `backend` and `revisions`.
    #[must_use]
    pub fn new(backend: B, revisions: RevisionManager) -> Self {
        Self {
            backend: Arc::new(Mutex::new(backend)),
            revisions,
            pending: Arc::new((Mutex::new(None), Condvar::new())),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Applies `toml_content` atomically. When `confirm_timeout` is `Some(dur)`, schedules
    /// automatic `backend.rollback()` unless [`Self::confirm`] is called before `dur` elapses.
    ///
    /// # Errors
    /// Returns [`ObsError`] if validation, revision save, or backend commit fails.
    pub fn apply(
        &self,
        toml_content: &str,
        actor: &str,
        confirm_timeout: Option<Duration>,
    ) -> Result<SafeApplyReceipt, ObsError> {
        let config = FirewallConfig::from_toml_str(toml_content)?;
        let report = {
            let mut guard = self.backend.lock().expect("backend lock poisoned");
            guard.apply(&config)?
        };
        let meta = self.revisions.save_revision(toml_content)?;
        self.record_audit(&meta.id, AuditAction::Apply, actor);

        if let Some(timeout) = confirm_timeout {
            {
                let (lock, cvar) = &*self.pending;
                let mut state = lock.lock().expect("pending lock poisoned");
                *state = Some(PendingConfirm {
                    revision_id: meta.id.clone(),
                    confirmed: false,
                });
                cvar.notify_all();
            }

            let pending_ref = Arc::clone(&self.pending);
            let backend_ref = Arc::clone(&self.backend);
            let audit_ref = Arc::clone(&self.audit_log);
            let rev_id = meta.id.clone();

            thread::spawn(move || {
                let (lock, cvar) = &*pending_ref;
                let guard = lock.lock().expect("pending lock poisoned");
                let (mut guard, _wait_res) = cvar
                    .wait_timeout_while(guard, timeout, |state| {
                        state
                            .as_ref()
                            .is_some_and(|p| p.revision_id == rev_id && !p.confirmed)
                    })
                    .expect("condvar wait failed");

                let should_rollback = guard
                    .as_ref()
                    .is_some_and(|p| p.revision_id == rev_id && !p.confirmed);

                if should_rollback {
                    *guard = None;
                    drop(guard);
                    let mut be = backend_ref.lock().expect("backend lock poisoned");
                    if be.rollback().is_ok() {
                        let ts_unix_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
                        audit_ref
                            .lock()
                            .expect("audit lock poisoned")
                            .push(ConfigAuditEvent {
                                ts_unix_ms,
                                revision_id: rev_id,
                                action: AuditAction::AutoRollback,
                                actor: "dead_mans_switch".to_owned(),
                            });
                    }
                }
            });
        }

        Ok(SafeApplyReceipt {
            revision_id: meta.id,
            report,
            confirm_timeout,
        })
    }

    /// Confirms the currently pending Safe Apply, cancelling the automatic rollback timer.
    pub fn confirm(&self, actor: &str) -> Option<String> {
        let (lock, cvar) = &*self.pending;
        let mut guard = lock.lock().expect("pending lock poisoned");
        let pending = guard.as_mut()?;
        pending.confirmed = true;
        let rev_id = pending.revision_id.clone();
        *guard = None;
        cvar.notify_all();
        drop(guard);

        self.record_audit(&rev_id, AuditAction::Confirm, actor);
        Some(rev_id)
    }

    /// Returns a snapshot of recorded [`ConfigAuditEvent`] entries.
    #[must_use]
    pub fn audit_events(&self) -> Vec<ConfigAuditEvent> {
        self.audit_log.lock().expect("audit lock poisoned").clone()
    }

    /// Executes a read-only inspection closure against the underlying backend.
    pub fn with_backend<R>(&self, f: impl FnOnce(&B) -> R) -> R {
        let guard = self.backend.lock().expect("backend lock poisoned");
        f(&guard)
    }

    fn record_audit(&self, revision_id: &str, action: AuditAction, actor: &str) {
        let ts_unix_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
        self.audit_log
            .lock()
            .expect("audit lock poisoned")
            .push(ConfigAuditEvent {
                ts_unix_ms,
                revision_id: revision_id.to_owned(),
                action,
                actor: actor.to_owned(),
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_backend::DryRunBackend;
    use std::env;

    const CFG_V1: &str = r#"
schema_version = 1
[[policies]]
id = 1
name = "Allow SSH v1"
protocol = "tcp"
destination_port = { start = 22, end = 22 }
action = { type = "accept" }
"#;

    const CFG_V2_BROKEN_SSH: &str = r#"
schema_version = 1
[[policies]]
id = 99
name = "Locked out SSH v2"
protocol = "tcp"
destination_port = { start = 22, end = 22 }
action = { type = "drop" }
"#;

    #[test]
    fn dead_mans_switch_auto_rolls_back_when_unconfirmed() {
        let tmp_dir = env::temp_dir().join(format!(
            "detona-safe-apply-test-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ctrl = SafeApplyController::new(DryRunBackend::new(), RevisionManager::new(&tmp_dir, 5));

        // 1. Apply baseline v1 permanently
        ctrl.apply(CFG_V1, "admin", None).unwrap();

        // 2. Apply v2 with 150ms confirm timeout and DO NOT confirm!
        ctrl.apply(CFG_V2_BROKEN_SSH, "admin", Some(Duration::from_millis(150)))
            .unwrap();
        assert_eq!(
            ctrl.with_backend(|b| b.active_config().unwrap().policies[0].id),
            99
        );

        // 3. Wait past timeout -> auto rollback must restore v1!
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            ctrl.with_backend(|b| b.active_config().unwrap().policies[0].id),
            1
        );
        let events = ctrl.audit_events();
        assert!(
            events.iter().any(|e| e.action == AuditAction::AutoRollback),
            "expected AutoRollback audit event, got: {events:?}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn confirm_cancels_rollback_and_keeps_new_revision() {
        let tmp_dir = env::temp_dir().join(format!(
            "detona-safe-confirm-test-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ctrl = SafeApplyController::new(DryRunBackend::new(), RevisionManager::new(&tmp_dir, 5));

        ctrl.apply(CFG_V1, "admin", None).unwrap();
        ctrl.apply(CFG_V2_BROKEN_SSH, "admin", Some(Duration::from_millis(200)))
            .unwrap();
        assert!(ctrl.confirm("admin").is_some());

        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            ctrl.with_backend(|b| b.active_config().unwrap().policies[0].id),
            99
        );
        let events = ctrl.audit_events();
        assert!(events.iter().any(|e| e.action == AuditAction::Confirm));
        assert!(!events.iter().any(|e| e.action == AuditAction::AutoRollback));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
