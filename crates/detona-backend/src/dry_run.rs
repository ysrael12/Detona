//! In-memory dry-run backend for safe auditing, testing, and Safe Apply verification.

use crate::{ApplyReport, BackendError, EnforcementBackend};
use detona_core::{Engine, FirewallConfig};
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

/// Enforcement backend that keeps compiled policies and dynamic sets purely in memory.
pub struct DryRunBackend {
    active_config: Option<FirewallConfig>,
    previous_config: Option<FirewallConfig>,
    engine: Option<Engine>,
    dynamic_sets: HashMap<String, Vec<IpNet>>,
}

impl Default for DryRunBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DryRunBackend {
    /// Creates an empty dry-run backend with no active ruleset.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_config: None,
            previous_config: None,
            engine: None,
            dynamic_sets: HashMap::new(),
        }
    }

    /// Borrows the active in-memory [`Engine`], if a config has been applied.
    #[must_use]
    pub fn engine(&self) -> Option<&Engine> {
        self.engine.as_ref()
    }

    /// Borrows the currently active [`FirewallConfig`], if any.
    #[must_use]
    pub fn active_config(&self) -> Option<&FirewallConfig> {
        self.active_config.as_ref()
    }

    /// Returns the entries currently stored in a dynamic set.
    #[must_use]
    pub fn dynamic_set(&self, name: &str) -> Option<&[IpNet]> {
        self.dynamic_sets.get(name).map(Vec::as_slice)
    }
}

impl EnforcementBackend for DryRunBackend {
    fn name(&self) -> &'static str {
        "dry-run"
    }

    fn dry_run_check(&self, config: &FirewallConfig) -> Result<Vec<String>, BackendError> {
        let report = config.validate_with_warnings()?;
        Ok(report.warnings)
    }

    fn apply(&mut self, config: &FirewallConfig) -> Result<ApplyReport, BackendError> {
        let started = Instant::now();
        let report = config.validate_with_warnings()?;
        let new_engine = Engine::try_from_config(config)?;
        let rules_installed = new_engine.active_rule_count();
        let nat_rules_installed = config.nat.iter().filter(|r| r.is_enabled()).count();
        let sets_updated = config.zones.len();

        self.previous_config = self.active_config.replace(config.clone());
        self.engine = Some(new_engine);

        Ok(ApplyReport {
            backend: self.name().to_owned(),
            rules_installed,
            sets_updated,
            nat_rules_installed,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
            warnings: report.warnings,
        })
    }

    fn rollback(&mut self) -> Result<(), BackendError> {
        let prev = self
            .previous_config
            .take()
            .ok_or(BackendError::NoRollbackSnapshot)?;
        let restored_engine = Engine::try_from_config(&prev)?;
        self.active_config = Some(prev);
        self.engine = Some(restored_engine);
        Ok(())
    }

    fn read_counters(&self) -> Result<BTreeMap<u32, (u64, u64)>, BackendError> {
        let Some(engine) = &self.engine else {
            return Ok(BTreeMap::new());
        };
        Ok(engine
            .counters_snapshot()
            .into_iter()
            .map(|(id, snap)| (id, (snap.packets, snap.bytes)))
            .collect())
    }

    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<(), BackendError> {
        self.dynamic_sets
            .insert(set_name.to_owned(), entries.to_vec());
        Ok(())
    }

    fn teardown(&mut self) -> Result<(), BackendError> {
        self.active_config = None;
        self.previous_config = None;
        self.engine = None;
        self.dynamic_sets.clear();
        Ok(())
    }
}
