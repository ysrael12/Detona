//! State shared by every console handler.

use crate::auth::{AuthError, Authenticator};
use crate::policy_draft::{DraftStatus, PolicyDraft};
use crate::throttle::LoginThrottle;
use chrono::Utc;
use detona_core::{FirewallConfig, PolicyRule};
use detona_intel::ThreatFeedConfig;
use detona_obs::{ApplyStatus, MetricsRegistry, ObsError, SafeApplyController, SafeApplyReceipt};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use tokio::sync::Semaphore;

/// Argon2id uses 19 MiB and a full core per hash, so only a few run at once.
const MAX_CONCURRENT_HASHES: usize = 4;

/// Shared application state injected into Axum handlers.
///
/// The active configuration is owned by [`SafeApplyController`]; the console only adds a draft.
pub struct WebState {
    pub auth: Arc<Authenticator>,
    pub control: Arc<SafeApplyController>,
    pub metrics: Arc<MetricsRegistry>,
    pub feeds: RwLock<Vec<ThreatFeedConfig>>,
    /// `true` when the backend never touches the kernel.
    pub simulation: bool,
    draft: Mutex<PolicyDraft>,
    hashing: Semaphore,
    throttle: LoginThrottle,
}

impl WebState {
    /// Bundles the services used by the console.
    #[must_use]
    pub fn new(
        auth: Authenticator,
        control: Arc<SafeApplyController>,
        metrics: Arc<MetricsRegistry>,
        feeds: Vec<ThreatFeedConfig>,
        simulation: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            auth: Arc::new(auth),
            control,
            metrics,
            feeds: RwLock::new(feeds),
            simulation,
            draft: Mutex::new(PolicyDraft::default()),
            hashing: Semaphore::new(MAX_CONCURRENT_HASHES),
            throttle: LoginThrottle::default(),
        })
    }

    /// Returns the configuration currently enforced, or an empty one if nothing is loaded.
    #[must_use]
    pub fn active(&self) -> Arc<FirewallConfig> {
        self.control.active().unwrap_or_else(|| {
            let mut empty = FirewallConfig::built_in_example();
            empty.zones.clear();
            empty.policies.clear();
            Arc::new(empty)
        })
    }

    pub(crate) fn draft(&self) -> MutexGuard<'_, PolicyDraft> {
        self.draft.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn draft_status(&self, draft: &PolicyDraft, active: &[PolicyRule]) -> DraftStatus {
        match self.control.status() {
            ApplyStatus::Confirming { seconds_left, .. } => {
                DraftStatus::Confirming { seconds_left }
            }
            ApplyStatus::RollingBack { .. } => DraftStatus::RollingBack,
            ApplyStatus::Idle => match draft.changes(active) {
                0 => DraftStatus::Clean,
                changes => DraftStatus::Dirty { changes },
            },
        }
    }

    /// Runs a CPU-heavy authentication step off the async runtime, a few at a time.
    pub(crate) async fn authenticate<R: Send + 'static>(
        &self,
        step: impl FnOnce(&Authenticator) -> Result<R, AuthError> + Send + 'static,
    ) -> Result<R, AuthError> {
        let _slot = self
            .hashing
            .acquire()
            .await
            .map_err(|e| AuthError::Crypto(e.to_string()))?;
        let auth = Arc::clone(&self.auth);
        tokio::task::spawn_blocking(move || step(&auth))
            .await
            .map_err(|e| AuthError::Crypto(e.to_string()))?
    }

    /// Runs a controller operation that may wait on the kernel or disk off the async runtime.
    pub(crate) async fn with_control<R: Send + 'static>(
        &self,
        op: impl FnOnce(&SafeApplyController) -> Result<R, ObsError> + Send + 'static,
    ) -> Result<R, ObsError> {
        let control = Arc::clone(&self.control);
        tokio::task::spawn_blocking(move || op(&control))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }

    /// Applies `config`, starting the confirmation window.
    pub(crate) async fn safe_apply(
        &self,
        toml: String,
        actor: String,
    ) -> Result<SafeApplyReceipt, ObsError> {
        self.with_control(move |control| {
            control.apply(&toml, &actor, Some(crate::policy_draft::CONFIRM_WINDOW))
        })
        .await
    }

    pub(crate) fn allow_login(&self, client: Option<IpAddr>) -> bool {
        client.is_none_or(|ip| self.throttle.allow(ip, now_unix()))
    }

    /// Drops expired sessions, MFA challenges, and rate-limit windows.
    pub fn sweep(&self) {
        let now = now_unix();
        self.auth.sweep_expired(now);
        self.throttle.sweep(now);
    }
}

pub(crate) fn now_unix() -> u64 {
    u64::try_from(Utc::now().timestamp()).unwrap_or(0)
}
