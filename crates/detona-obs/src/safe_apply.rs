//! Dead-Man's Switch Safe Apply controller protecting against remote lockout (Spec 13 / ADR-0005).
//!
//! The rollback target is always the last revision *confirmed on disk*, never in-memory state, so it
//! survives restarts and cannot be an unconfirmed configuration.

use crate::fsutil::write_atomic;
use crate::revisions::{ObsError, RevisionLock, RevisionManager};
use chrono::Utc;
use detona_backend::{ApplyReport, EnforcementBackend};
use detona_core::FirewallConfig;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread;
use std::time::{Duration, Instant};

const AUDIT_CAPACITY: usize = 256;
const MAX_ROLLBACK_ATTEMPTS: u32 = 10;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);
const REVERT_WAIT: Duration = Duration::from_secs(10);

/// Type of configuration audit event emitted during apply/confirm/rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Apply,
    Confirm,
    AutoRollback,
    ManualRollback,
    /// The previous configuration could not be restored; unconfirmed rules are still active.
    RollbackFailed,
}

impl AuditAction {
    /// Stable token used in logs and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Confirm => "confirm",
            Self::AutoRollback => "auto_rollback",
            Self::ManualRollback => "manual_rollback",
            Self::RollbackFailed => "rollback_failed",
        }
    }
}

/// Structured audit record for configuration lifecycle transitions (Spec 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditEvent {
    pub ts_unix_ms: u64,
    pub revision_id: String,
    pub action: AuditAction,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Receipt returned immediately after a successful [`SafeApplyController::apply`].
#[derive(Debug, Clone)]
pub struct SafeApplyReceipt {
    pub revision_id: String,
    pub report: ApplyReport,
    pub confirm_timeout: Option<Duration>,
}

/// Externally visible state of the confirmation window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum ApplyStatus {
    Idle,
    Confirming {
        revision_id: String,
        seconds_left: u64,
    },
    RollingBack {
        revision_id: String,
    },
}

/// What [`SafeApplyController::start`] loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    /// First run: the supplied configuration was applied and confirmed.
    Initial,
    /// The last confirmed revision was restored.
    Confirmed {
        /// The supplied configuration has edits that were never applied.
        file_differs: bool,
        /// An apply was left unconfirmed by a crash or power loss, and has been undone.
        recovered: bool,
    },
}

/// Callback receiving audit events.
pub type Observer = Box<dyn Fn(&ConfigAuditEvent) + Send + Sync>;

/// Optional collaborators of a [`SafeApplyController`].
pub struct SafeApplyOptions {
    /// File rewritten with each confirmed configuration.
    pub config_path: Option<PathBuf>,
    /// Receives every audit event as it happens.
    pub observer: Option<Observer>,
    /// Wait before retrying a failed rollback; doubles on each attempt.
    pub retry_delay: Duration,
}

impl Default for SafeApplyOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            observer: None,
            retry_delay: Duration::from_secs(1),
        }
    }
}

enum Phase {
    Idle,
    Confirming {
        revision_id: String,
        deadline: Instant,
        revert_by: Option<String>,
        /// Held so no other process can apply, or undo, while this one waits.
        _lock: RevisionLock,
    },
    RollingBack {
        revision_id: String,
        _lock: RevisionLock,
    },
}

struct Inner {
    backend: Mutex<Box<dyn EnforcementBackend>>,
    revisions: RevisionManager,
    options: SafeApplyOptions,
    phase: Mutex<Phase>,
    changed: Condvar,
    active: RwLock<Option<Arc<FirewallConfig>>>,
    audit: Mutex<VecDeque<ConfigAuditEvent>>,
}

/// Coordinates backend applies, revision snapshots, and automatic Dead-Man's Switch rollback.
pub struct SafeApplyController {
    inner: Arc<Inner>,
}

impl SafeApplyController {
    /// Creates a controller managing `backend` with its history in `revisions`.
    #[must_use]
    pub fn new(
        backend: Box<dyn EnforcementBackend>,
        revisions: RevisionManager,
        options: SafeApplyOptions,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                backend: Mutex::new(backend),
                revisions,
                options,
                phase: Mutex::new(Phase::Idle),
                changed: Condvar::new(),
                active: RwLock::new(None),
                audit: Mutex::new(VecDeque::new()),
            }),
        }
    }

    /// Loads the last confirmed revision, or applies and confirms `initial_toml` on the first run.
    ///
    /// # Errors
    /// Returns [`ObsError`] if another process is mid-apply, or if parsing or the backend fails.
    pub fn start(&self, initial_toml: &str) -> Result<Startup, ObsError> {
        let revisions = &self.inner.revisions;
        let Some(confirmed) = revisions.confirmed()? else {
            log_warnings(&self.apply(initial_toml, "startup", None)?.report);
            return Ok(Startup::Initial);
        };
        let _phase = self.inner.lock_phase();
        let _lock = revisions.try_lock()?;
        let content = revisions.load_content(&confirmed.id)?;
        let config = FirewallConfig::from_toml_str(&content)?;
        log_warnings(&self.inner.backend().apply(&config)?);
        self.inner.set_active(Some(config));
        let interrupted = revisions.pending()?;
        if let Some(id) = &interrupted {
            revisions.clear_pending()?;
            self.inner
                .record(id, AuditAction::AutoRollback, "startup", None);
        }
        Ok(Startup::Confirmed {
            file_differs: content != initial_toml,
            recovered: interrupted.is_some(),
        })
    }

    /// Applies `toml_content` atomically. With `confirm_timeout`, the last confirmed revision returns
    /// unless [`Self::confirm`] is called in time. Without it, the revision is confirmed at once.
    ///
    /// When nothing was ever confirmed, rolling back removes `table inet detona`, which is the state
    /// before the first apply.
    ///
    /// # Errors
    /// Returns [`ObsError::ConfirmationPending`] while another apply awaits confirmation, or an error
    /// if validation, revision storage, or the backend fails. The active rules are unchanged on error.
    pub fn apply(
        &self,
        toml_content: &str,
        actor: &str,
        confirm_timeout: Option<Duration>,
    ) -> Result<SafeApplyReceipt, ObsError> {
        let config = FirewallConfig::from_toml_str(toml_content)?;
        let inner = &self.inner;
        let mut phase = inner.lock_phase();
        if !matches!(*phase, Phase::Idle) {
            return Err(ObsError::ConfirmationPending);
        }
        let lock = inner.revisions.try_lock()?;
        // Everything that can fail on disk happens before the kernel changes.
        if confirm_timeout.is_some() {
            inner.rollback_target()?;
        }
        let meta = inner.revisions.save_revision(toml_content)?;
        let applied = inner
            .revisions
            .mark_pending(&meta.id)
            .and_then(|()| inner.backend().apply(&config).map_err(ObsError::from));
        let report = match applied {
            Ok(report) => report,
            Err(err) => {
                let _ = inner.revisions.clear_pending();
                let _ = inner.revisions.remove(&meta.id);
                return Err(err);
            }
        };
        inner.set_active(Some(config));
        inner.record(&meta.id, AuditAction::Apply, actor, None);

        match confirm_timeout {
            None => {
                if let Err(err) = inner.persist_confirmed(&meta.id) {
                    // Rules that cannot be saved would vanish on the next start: undo them now.
                    match inner.restore_confirmed() {
                        Ok(()) => {
                            let _ = inner.revisions.clear_pending();
                            inner.record(
                                &meta.id,
                                AuditAction::AutoRollback,
                                actor,
                                Some(err.to_string()),
                            );
                        }
                        Err(restore) => inner.record(
                            &meta.id,
                            AuditAction::RollbackFailed,
                            actor,
                            Some(restore.to_string()),
                        ),
                    }
                    return Err(err);
                }
            }
            Some(timeout) => {
                *phase = Phase::Confirming {
                    revision_id: meta.id.clone(),
                    deadline: Instant::now() + timeout,
                    revert_by: None,
                    _lock: lock,
                };
                let inner = Arc::clone(inner);
                thread::spawn(move || inner.guard_confirmation());
            }
        }
        Ok(SafeApplyReceipt {
            revision_id: meta.id,
            report,
            confirm_timeout,
        })
    }

    /// Confirms the pending apply, making it the new rollback target.
    ///
    /// # Errors
    /// Returns [`ObsError::NothingPending`] if there is no open window. If the confirmation cannot be
    /// saved, the window stays open and the automatic rollback still runs.
    pub fn confirm(&self, actor: &str) -> Result<String, ObsError> {
        let mut phase = self.inner.lock_phase();
        let id = match &*phase {
            Phase::Confirming {
                revision_id,
                deadline,
                revert_by: None,
                ..
            } if Instant::now() < *deadline => revision_id.clone(),
            _ => return Err(ObsError::NothingPending),
        };
        self.inner.persist_confirmed(&id)?;
        *phase = Phase::Idle;
        self.inner.changed.notify_all();
        drop(phase);
        self.inner.record(&id, AuditAction::Confirm, actor, None);
        Ok(id)
    }

    /// Ends the confirmation window now and waits for the previous rules to return.
    ///
    /// # Errors
    /// Returns [`ObsError::NothingPending`] if there is no open window, or
    /// [`ObsError::RollbackIncomplete`] if restoring is still being retried.
    pub fn revert(&self, actor: &str) -> Result<(), ObsError> {
        let mut phase = self.inner.lock_phase();
        let Phase::Confirming {
            revert_by,
            revision_id,
            ..
        } = &mut *phase
        else {
            return Err(ObsError::NothingPending);
        };
        *revert_by = Some(actor.to_owned());
        let id = revision_id.clone();
        self.inner.changed.notify_all();
        let (phase, _) = self
            .inner
            .changed
            .wait_timeout_while(phase, REVERT_WAIT, |p| p.revision_id() == Some(id.as_str()))
            .expect("phase lock poisoned");
        let failed = phase.revision_id() == Some(id.as_str())
            || self.inner.revisions.pending()?.as_deref() == Some(id.as_str());
        if failed {
            Err(ObsError::RollbackIncomplete)
        } else {
            Ok(())
        }
    }

    /// Reports whether an apply is awaiting confirmation or being undone.
    #[must_use]
    pub fn status(&self) -> ApplyStatus {
        match &*self.inner.lock_phase() {
            Phase::Idle => ApplyStatus::Idle,
            Phase::Confirming {
                revision_id,
                deadline,
                revert_by: None,
                ..
            } => ApplyStatus::Confirming {
                revision_id: revision_id.clone(),
                seconds_left: deadline.saturating_duration_since(Instant::now()).as_secs(),
            },
            Phase::Confirming { revision_id, .. } | Phase::RollingBack { revision_id, .. } => {
                ApplyStatus::RollingBack {
                    revision_id: revision_id.clone(),
                }
            }
        }
    }

    /// Blocks until no apply is pending, returning the outcome recorded for `revision_id`.
    pub fn wait_outcome(&self, revision_id: &str) -> Option<AuditAction> {
        let phase = self.inner.lock_phase();
        drop(
            self.inner
                .changed
                .wait_while(phase, |p| p.revision_id() == Some(revision_id))
                .expect("phase lock poisoned"),
        );
        self.audit_events()
            .iter()
            .rev()
            .find(|e| e.revision_id == revision_id && e.action != AuditAction::Apply)
            .map(|e| e.action)
    }

    /// Returns the configuration currently enforced by the backend.
    #[must_use]
    pub fn active(&self) -> Option<Arc<FirewallConfig>> {
        self.inner
            .active
            .read()
            .expect("active config lock poisoned")
            .clone()
    }

    /// Returns the most recent audit events, oldest first.
    #[must_use]
    pub fn audit_events(&self) -> Vec<ConfigAuditEvent> {
        self.inner
            .audit
            .lock()
            .expect("audit lock poisoned")
            .iter()
            .cloned()
            .collect()
    }

    /// Returns the revision store.
    #[must_use]
    pub fn revisions(&self) -> &RevisionManager {
        &self.inner.revisions
    }

    /// Runs `f` with exclusive access to the backend, for counters and dynamic sets.
    pub fn with_backend<R>(&self, f: impl FnOnce(&mut dyn EnforcementBackend) -> R) -> R {
        f(self.inner.backend().as_mut())
    }
}

impl Phase {
    fn revision_id(&self) -> Option<&str> {
        match self {
            Self::Idle => None,
            Self::Confirming { revision_id, .. } | Self::RollingBack { revision_id, .. } => {
                Some(revision_id)
            }
        }
    }
}

impl Inner {
    fn lock_phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().expect("phase lock poisoned")
    }

    fn backend(&self) -> MutexGuard<'_, Box<dyn EnforcementBackend>> {
        self.backend.lock().expect("backend lock poisoned")
    }

    fn set_active(&self, config: Option<FirewallConfig>) {
        *self.active.write().expect("active config lock poisoned") = config.map(Arc::new);
    }

    /// Last confirmed configuration, or `None` when nothing was ever confirmed.
    fn rollback_target(&self) -> Result<Option<FirewallConfig>, ObsError> {
        self.revisions
            .confirmed()?
            .map(|meta| {
                Ok(FirewallConfig::from_toml_str(
                    &self.revisions.load_content(&meta.id)?,
                )?)
            })
            .transpose()
    }

    fn persist_confirmed(&self, id: &str) -> Result<(), ObsError> {
        if let Some(path) = &self.options.config_path {
            let content = self.revisions.load_content(id)?;
            // Leaves an identical file alone, including its owner and mode.
            if std::fs::read_to_string(path).ok().as_deref() != Some(content.as_str()) {
                write_atomic(path, content.as_bytes(), 0o640).map_err(|source| ObsError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
            }
        }
        self.revisions.mark_confirmed(id)?;
        self.revisions.clear_pending()
    }

    /// Waits for the confirmation window to close and rolls back unless it was confirmed.
    fn guard_confirmation(&self) {
        let mut phase = self.lock_phase();
        let (id, revert_by) = loop {
            let Phase::Confirming {
                revision_id,
                deadline,
                revert_by,
                ..
            } = &*phase
            else {
                return;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if revert_by.is_some() || left.is_zero() {
                break (revision_id.clone(), revert_by.clone());
            }
            phase = self
                .changed
                .wait_timeout(phase, left)
                .expect("phase lock poisoned")
                .0;
        };
        // Each window has one guard, and no new window can open until this one is closed.
        if let Phase::Confirming {
            revision_id, _lock, ..
        } = std::mem::replace(&mut *phase, Phase::Idle)
        {
            *phase = Phase::RollingBack { revision_id, _lock };
        }
        drop(phase);

        self.roll_back(&id, revert_by.as_deref());
        *self.lock_phase() = Phase::Idle;
        self.changed.notify_all();
    }

    fn roll_back(&self, id: &str, revert_by: Option<&str>) {
        let (action, actor) = match revert_by {
            Some(actor) => (AuditAction::ManualRollback, actor),
            None => (AuditAction::AutoRollback, "dead_mans_switch"),
        };
        let mut delay = self.options.retry_delay;
        for attempt in 1..=MAX_ROLLBACK_ATTEMPTS {
            match self.restore_confirmed() {
                Ok(()) => {
                    let detail = self.revisions.clear_pending().err().map(|e| e.to_string());
                    self.record(id, action, actor, detail);
                    return;
                }
                Err(err) => {
                    let detail = format!("attempt {attempt}/{MAX_ROLLBACK_ATTEMPTS}: {err}");
                    self.record(id, AuditAction::RollbackFailed, actor, Some(detail));
                }
            }
            if attempt < MAX_ROLLBACK_ATTEMPTS {
                thread::sleep(delay);
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }
        // The pending marker stays on disk, so the next start restores the confirmed revision.
    }

    fn restore_confirmed(&self) -> Result<(), ObsError> {
        let target = self.rollback_target()?;
        match &target {
            Some(config) => {
                log_warnings(&self.backend().apply(config)?);
            }
            None => self.backend().teardown()?,
        }
        self.set_active(target);
        Ok(())
    }

    fn record(&self, revision_id: &str, action: AuditAction, actor: &str, detail: Option<String>) {
        let event = ConfigAuditEvent {
            ts_unix_ms: u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0),
            revision_id: revision_id.to_owned(),
            action,
            actor: actor.to_owned(),
            detail,
        };
        if let Some(observer) = &self.options.observer {
            observer(&event);
        }
        let mut audit = self.audit.lock().expect("audit lock poisoned");
        if audit.len() == AUDIT_CAPACITY {
            audit.pop_front();
        }
        audit.push_back(event);
    }
}

/// Startup and rollback have no caller to show warnings to, so they go to the service log.
fn log_warnings(report: &ApplyReport) {
    for warning in &report.warnings {
        eprintln!("WARN: {warning}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use detona_backend::{BackendError, CounterSnapshot, DryRunBackend};
    use detona_core::Action;
    use std::sync::atomic::{AtomicU32, Ordering};

    const WINDOW: Duration = Duration::from_millis(150);

    fn cfg(id: u32) -> String {
        format!(
            "schema_version = 1\n[[policies]]\nid = {id}\nname = \"r{id}\"\ndirection = \"input\"\naction = {{ type = \"accept\" }}\n"
        )
    }

    /// Dry-run backend that fails the next `failures` applies.
    struct Flaky {
        inner: DryRunBackend,
        failures: Arc<AtomicU32>,
    }

    impl EnforcementBackend for Flaky {
        fn name(&self) -> &'static str {
            "flaky"
        }
        fn dry_run_check(&self, config: &FirewallConfig) -> Result<Vec<String>, BackendError> {
            self.inner.dry_run_check(config)
        }
        fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError> {
            let fail = self
                .failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if fail {
                return Err(BackendError::ParseOutput("injected".to_owned()));
            }
            self.inner.apply(config)
        }
        fn read_counters(&self) -> Result<Option<CounterSnapshot>, BackendError> {
            Ok(None)
        }
        fn sync_dynamic_set(&mut self, _: &str, _: &[ipnet::IpNet]) -> Result<(), BackendError> {
            Ok(())
        }
        fn teardown(&mut self) -> Result<(), BackendError> {
            self.inner.teardown()
        }
    }

    fn controller(dir: &TempDir, failures: &Arc<AtomicU32>) -> SafeApplyController {
        SafeApplyController::new(
            Box::new(Flaky {
                inner: DryRunBackend::new(),
                failures: Arc::clone(failures),
            }),
            RevisionManager::new(dir.path().join("revisions"), 5),
            SafeApplyOptions {
                config_path: Some(dir.path().join("detona.toml")),
                retry_delay: Duration::from_millis(5),
                ..SafeApplyOptions::default()
            },
        )
    }

    fn active_rule(ctrl: &SafeApplyController) -> Option<u32> {
        ctrl.active().map(|c| {
            assert_eq!(c.policies[0].action, Action::Accept);
            c.policies[0].id
        })
    }

    #[test]
    fn unconfirmed_apply_returns_to_the_confirmed_revision_across_restarts() {
        let dir = TempDir::new("safe-apply");
        let none = Arc::default();
        controller(&dir, &none)
            .apply(&cfg(1), "admin", None)
            .unwrap();

        // A new process has no in-memory snapshot of revision 1.
        let ctrl = controller(&dir, &none);
        let receipt = ctrl.apply(&cfg(2), "admin", Some(WINDOW)).unwrap();
        assert_eq!(active_rule(&ctrl), Some(2));
        assert!(matches!(ctrl.status(), ApplyStatus::Confirming { .. }));
        assert_eq!(
            ctrl.wait_outcome(&receipt.revision_id),
            Some(AuditAction::AutoRollback)
        );
        assert_eq!(active_rule(&ctrl), Some(1));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("detona.toml")).unwrap(),
            cfg(1)
        );
        assert!(matches!(
            ctrl.confirm("late"),
            Err(ObsError::NothingPending)
        ));
    }

    #[test]
    fn first_apply_rolls_back_to_no_rules() {
        let dir = TempDir::new("safe-first");
        let ctrl = controller(&dir, &Arc::default());
        let receipt = ctrl.apply(&cfg(1), "admin", Some(WINDOW)).unwrap();
        assert_eq!(
            ctrl.wait_outcome(&receipt.revision_id),
            Some(AuditAction::AutoRollback)
        );
        assert_eq!(active_rule(&ctrl), None);
    }

    #[test]
    fn confirm_keeps_the_revision_and_writes_the_config_file() {
        let dir = TempDir::new("safe-confirm");
        let ctrl = controller(&dir, &Arc::default());
        ctrl.apply(&cfg(1), "admin", None).unwrap();
        let receipt = ctrl.apply(&cfg(2), "admin", Some(WINDOW)).unwrap();
        assert_eq!(ctrl.confirm("admin").unwrap(), receipt.revision_id);
        thread::sleep(WINDOW * 2);
        assert_eq!(active_rule(&ctrl), Some(2));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("detona.toml")).unwrap(),
            cfg(2)
        );
        assert_eq!(
            ctrl.revisions().confirmed().unwrap().unwrap().id,
            receipt.revision_id
        );
        assert!(
            !ctrl
                .audit_events()
                .iter()
                .any(|e| e.action == AuditAction::AutoRollback)
        );
    }

    #[test]
    fn second_apply_is_refused_while_confirming_even_from_another_process() {
        let dir = TempDir::new("safe-second");
        let ctrl = controller(&dir, &Arc::default());
        ctrl.apply(&cfg(1), "admin", None).unwrap();
        ctrl.apply(&cfg(2), "admin", Some(Duration::from_secs(60)))
            .unwrap();
        assert!(matches!(
            ctrl.apply(&cfg(3), "a", None),
            Err(ObsError::ConfirmationPending)
        ));
        let other = controller(&dir, &Arc::default());
        assert!(matches!(
            other.apply(&cfg(3), "b", None),
            Err(ObsError::ConfirmationPending)
        ));
        ctrl.revert("admin").unwrap();
        assert_eq!(active_rule(&ctrl), Some(1));
        other.apply(&cfg(3), "b", None).unwrap();
    }

    #[test]
    fn failed_rollback_is_reported_and_retried() {
        let dir = TempDir::new("safe-retry");
        let failures = Arc::<AtomicU32>::default();
        let ctrl = controller(&dir, &failures);
        ctrl.apply(&cfg(1), "admin", None).unwrap();
        let receipt = ctrl.apply(&cfg(2), "admin", Some(WINDOW)).unwrap();
        failures.store(2, Ordering::SeqCst);
        assert_eq!(
            ctrl.wait_outcome(&receipt.revision_id),
            Some(AuditAction::AutoRollback)
        );
        let failed = ctrl
            .audit_events()
            .iter()
            .filter(|e| e.action == AuditAction::RollbackFailed)
            .count();
        assert_eq!(failed, 2);
        assert_eq!(active_rule(&ctrl), Some(1));
    }

    #[test]
    fn backend_failure_leaves_no_trace() {
        let dir = TempDir::new("safe-fail");
        let failures = Arc::<AtomicU32>::default();
        let ctrl = controller(&dir, &failures);
        ctrl.apply(&cfg(1), "admin", None).unwrap();
        failures.store(1, Ordering::SeqCst);
        assert!(ctrl.apply(&cfg(2), "admin", Some(WINDOW)).is_err());
        assert_eq!(ctrl.status(), ApplyStatus::Idle);
        assert_eq!(active_rule(&ctrl), Some(1));
        assert_eq!(ctrl.revisions().list().unwrap().len(), 1);
    }

    #[test]
    fn start_undoes_an_apply_interrupted_by_a_crash() {
        let dir = TempDir::new("safe-crash");
        let none = Arc::default();
        assert_eq!(
            controller(&dir, &none).start(&cfg(1)).unwrap(),
            Startup::Initial
        );
        // Same on-disk state as a process killed inside the confirmation window.
        let revisions = RevisionManager::new(dir.path().join("revisions"), 5);
        let meta = revisions.save_revision(&cfg(2)).unwrap();
        revisions.mark_pending(&meta.id).unwrap();

        let ctrl = controller(&dir, &none);
        assert_eq!(
            ctrl.start(&cfg(3)).unwrap(),
            Startup::Confirmed {
                file_differs: true,
                recovered: true
            }
        );
        assert_eq!(active_rule(&ctrl), Some(1));
        assert_eq!(revisions.pending().unwrap(), None);
    }

    #[test]
    fn permanent_apply_that_cannot_be_saved_is_undone() {
        let dir = TempDir::new("safe-unsaved");
        let ctrl = controller(&dir, &Arc::default());
        ctrl.apply(&cfg(1), "admin", None).unwrap();
        // A directory in place of the config file makes the final write fail.
        std::fs::remove_file(dir.path().join("detona.toml")).unwrap();
        std::fs::create_dir(dir.path().join("detona.toml")).unwrap();
        assert!(ctrl.apply(&cfg(2), "admin", None).is_err());
        assert_eq!(active_rule(&ctrl), Some(1));
        assert_eq!(ctrl.revisions().pending().unwrap(), None);
    }
}
