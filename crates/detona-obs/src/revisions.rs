//! Immutable SHA-256 stamped configuration revisions and unified line diffs (Spec 13).

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors raised during revision storage, lookup, or rollback.
#[derive(Debug, Error)]
pub enum ObsError {
    /// Filesystem I/O failure.
    #[error("revision I/O error at `{path}`")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Requested revision ID does not exist.
    #[error("revision `{0}` not found")]
    RevisionNotFound(String),

    /// No previous revision exists to roll back to.
    #[error("no previous revision available for rollback")]
    NoPreviousRevision,

    /// Underlying enforcement backend error.
    #[error("backend error: {0}")]
    Backend(#[from] detona_backend::BackendError),

    /// Configuration validation or parsing error.
    #[error("config error: {0}")]
    Config(#[from] detona_core::ConfigError),
}

/// Metadata identifying a stored immutable configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionMeta {
    pub id: String,
    pub sha256_short: String,
    pub path: PathBuf,
}

/// Manages versioned TOML configuration snapshots on disk (Spec 13).
#[derive(Debug, Clone)]
pub struct RevisionManager {
    dir: PathBuf,
    max_revisions: usize,
}

impl RevisionManager {
    /// Creates a [`RevisionManager`] backed by `dir`, keeping up to `max_revisions` snapshots.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, max_revisions: usize) -> Self {
        Self {
            dir: dir.into(),
            max_revisions: max_revisions.max(1),
        }
    }

    /// Returns the revisions directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Saves `toml_content` as a new immutable revision, pruning oldest snapshots beyond `max_revisions`.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if writing fails.
    pub fn save_revision(&self, toml_content: &str) -> Result<RevisionMeta, ObsError> {
        fs::create_dir_all(&self.dir).map_err(|source| ObsError::Io {
            path: self.dir.display().to_string(),
            source,
        })?;

        let mut hasher = Sha256::new();
        hasher.update(toml_content.as_bytes());
        let digest = hasher.finalize();
        let sha256_short = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        );
        let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let id = format!("{ts}-{sha256_short}");
        let path = self.dir.join(format!("{id}.toml"));

        fs::write(&path, toml_content).map_err(|source| ObsError::Io {
            path: path.display().to_string(),
            source,
        })?;

        self.prune()?;

        Ok(RevisionMeta {
            id,
            sha256_short,
            path,
        })
    }

    /// Lists all saved revisions sorted newest-first.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if reading the directory fails.
    pub fn list(&self) -> Result<Vec<RevisionMeta>, ObsError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(|source| ObsError::Io {
            path: self.dir.display().to_string(),
            source,
        })? {
            let entry = entry.map_err(|source| ObsError::Io {
                path: self.dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let sha256_short = stem.rsplit('-').next().unwrap_or("").to_owned();
            items.push(RevisionMeta {
                id: stem.to_owned(),
                sha256_short,
                path,
            });
        }
        items.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(items)
    }

    /// Reads the raw TOML content of revision `id`.
    ///
    /// # Errors
    /// Returns [`ObsError::RevisionNotFound`] or [`ObsError::Io`].
    pub fn load_content(&self, id: &str) -> Result<String, ObsError> {
        let path = self.dir.join(format!("{id}.toml"));
        if !path.exists() {
            return Err(ObsError::RevisionNotFound(id.to_owned()));
        }
        fs::read_to_string(&path).map_err(|source| ObsError::Io {
            path: path.display().to_string(),
            source,
        })
    }

    /// Returns the most recently stored revision, if any.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if directory listing fails.
    pub fn latest(&self) -> Result<Option<RevisionMeta>, ObsError> {
        Ok(self.list()?.into_iter().next())
    }

    fn prune(&self) -> Result<(), ObsError> {
        let list = self.list()?;
        for stale in list.into_iter().skip(self.max_revisions) {
            let _ = fs::remove_file(stale.path);
        }
        Ok(())
    }
}

/// Produces a concise human-readable line diff between `old_text` and `new_text`.
#[must_use]
pub fn render_line_diff(old_label: &str, old_text: &str, new_label: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    if old_lines == new_lines {
        return format!("No differences between {old_label} and {new_label}.\n");
    }

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    let max_len = old_lines.len().max(new_lines.len());
    for i in 0..max_len {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(a), Some(b)) => {
                out.push_str(&format!("-{a}\n+{b}\n"));
            }
            (Some(a), None) => out.push_str(&format!("-{a}\n")),
            (None, Some(b)) => out.push_str(&format!("+{b}\n")),
            (None, None) => {}
        }
    }
    out
}
