//! Enforcement backend abstraction: Dry-Run, atomic `nftables` (`table inet detona`), and future NFQUEUE/XDP (Spec 06).

pub mod dry_run;
mod nft_edge;
mod nft_policy;
pub mod nftables;
mod sysctl;

use detona_core::{ConfigError, FirewallConfig, RoutingConfig, WanSelection};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use thiserror::Error;

pub use dry_run::DryRunBackend;
pub use nftables::{
    DYNAMIC_SETS, NFLOG_GROUP, NftablesBackend, NftablesCompiler, parse_log_prefix,
};

/// Errors raised by enforcement backends during check, apply, or teardown.
#[derive(Debug, Error)]
pub enum BackendError {
    /// Configuration failed semantic validation before reaching the kernel.
    #[error("configuration validation error: {0}")]
    Config(#[from] ConfigError),

    /// The configuration is valid but cannot be enforced by this backend without changing its meaning.
    #[error("cannot enforce configuration: {0}")]
    Unsupported(String),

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

/// Counters read back from the active ruleset. Reset to zero whenever a ruleset is applied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterSnapshot {
    /// `(packets, bytes)` keyed by policy rule ID.
    pub rules: BTreeMap<u32, (u64, u64)>,
    /// Packets that reached an accept, drop, or reject verdict in the filter chains.
    pub accepted: u64,
    pub dropped: u64,
    pub rejected: u64,
    /// Sources currently blocked by a DoS or port-scan limit.
    pub banned: BTreeSet<IpAddr>,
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

    /// Atomically replaces the active ruleset with `config`, keeping dynamic set contents.
    ///
    /// Rolling back means applying an earlier configuration: the caller owns the history, so a
    /// restart cannot lose the rollback target.
    ///
    /// # Errors
    /// Returns [`BackendError`] if validation or atomic commit fails.
    fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError>;

    /// Reads traffic counters, or `None` when this backend does not see real traffic.
    ///
    /// # Errors
    /// Returns [`BackendError`] if querying the backend fails.
    fn read_counters(&self) -> Result<Option<CounterSnapshot>, BackendError>;

    /// Replaces the contents of one dynamic IP/CIDR named set without reloading the ruleset.
    ///
    /// # Errors
    /// Returns [`BackendError`] if set synchronization fails.
    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<(), BackendError>;

    /// Sends new WAN flows to the gateways in `selection` without reloading the ruleset.
    ///
    /// The selection also applies to later [`Self::apply`] calls with the same `routing`.
    ///
    /// # Errors
    /// Returns [`BackendError`] if the update fails.
    fn sync_wan(
        &mut self,
        _routing: &RoutingConfig,
        _selection: &WanSelection,
    ) -> Result<(), BackendError> {
        Ok(())
    }

    /// Lifts an automatic ban. Returns `false` if `ip` was not banned.
    ///
    /// # Errors
    /// Returns [`BackendError`] if the update fails.
    fn unban(&mut self, _ip: IpAddr) -> Result<bool, BackendError> {
        Ok(false)
    }

    /// Removes only the tables/hooks managed by Detona (`table inet detona`).
    ///
    /// # Errors
    /// Returns [`BackendError`] if teardown fails.
    fn teardown(&mut self) -> Result<(), BackendError>;
}
