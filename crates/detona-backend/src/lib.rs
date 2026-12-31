//! Enforcement backend abstraction: Dry-Run, atomic `nftables` (`table inet detona`), and future NFQUEUE/XDP (Spec 06).

pub mod dry_run;
pub mod nftables;

use detona_core::{ConfigError, FirewallConfig};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub use dry_run::DryRunBackend;
pub use nftables::{NftablesBackend, NftablesCompiler};

/// Errors raised by enforcement backends during check, apply, rollback, or teardown.
#[derive(Debug, Error)]
pub enum BackendError {
    /// Configuration failed semantic validation before reaching the kernel.
    #[error("configuration validation error: {0}")]
    Config(#[from] ConfigError),

    /// No previous snapshot is available to roll back to.
    #[error("no previous configuration snapshot available for rollback")]
    NoRollbackSnapshot,

    /// External kernel tool (`nft`) failed to spawn or returned a non-zero exit code.
    #[error("backend command `{cmd}` failed: {detail}")]
    CommandFailed { cmd: String, detail: String },

    /// Failed parsing backend JSON output (e.g., rule counters).
    #[error("failed to parse backend output: {0}")]
    ParseOutput(String),
}

/// Summary produced after an atomic backend apply operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub backend: String,
    pub rules_installed: usize,
    pub sets_updated: usize,
    pub nat_rules_installed: usize,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}

/// Unified enforcement contract implemented by Dry-Run, `nftables`, and future XDP backends (Spec 06).
pub trait EnforcementBackend: Send + Sync {
    /// Short identifier for this backend (e.g., `"dry-run"`, `"nftables"`).
    fn name(&self) -> &'static str;

    /// Validates syntax and kernel readiness without mutating active state.
    ///
    /// # Errors
    /// Returns [`BackendError`] if validation or dry-run check fails.
    fn dry_run_check(&self, config: &FirewallConfig) -> Result<Vec<String>, BackendError>;

    /// Atomically applies `config`, saving the previous active snapshot for rollback.
    ///
    /// # Errors
    /// Returns [`BackendError`] if validation or atomic commit fails.
    fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError>;

    /// Atomically restores the last previously applied snapshot.
    ///
    /// # Errors
    /// Returns [`BackendError::NoRollbackSnapshot`] or [`BackendError::CommandFailed`].
    fn rollback(&mut self) -> Result<(), BackendError>;

    /// Reads `(packets, bytes)` counters keyed by policy rule ID.
    ///
    /// # Errors
    /// Returns [`BackendError`] if querying the backend fails.
    fn read_counters(&self) -> Result<BTreeMap<u32, (u64, u64)>, BackendError>;

    /// Updates a single dynamic IP/CIDR named set without reloading the entire ruleset.
    ///
    /// # Errors
    /// Returns [`BackendError`] if set synchronization fails.
    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<(), BackendError>;

    /// Removes only the tables/hooks managed by Detona (`table inet detona`).
    ///
    /// # Errors
    /// Returns [`BackendError`] if teardown fails.
    fn teardown(&mut self) -> Result<(), BackendError>;
}
