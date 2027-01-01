//! Immutable SHA-256 stamped configuration revisions and unified line diffs (Spec 13).

use crate::fsutil::write_atomic;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, TryLockError};
use std::io;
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

    /// Another apply, possibly from another process, has not been confirmed or undone yet.
    #[error("another apply is awaiting confirmation; confirm or revert it first")]
    ConfirmationPending,

    /// There is no open confirmation window.
    #[error("no apply is awaiting confirmation")]
    NothingPending,

    /// The previous rules could not be restored yet.
    #[error("the previous rules were not restored yet; the rollback is still being retried")]
    RollbackIncomplete,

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

/// Exclusive claim on a revision directory, released when dropped or when the process dies.
#[derive(Debug)]
pub struct RevisionLock(#[allow(dead_code)] File);

const LOCK_FILE: &str = ".lock";
const CONFIRMED_FILE: &str = "confirmed";
const PENDING_FILE: &str = "pending";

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

        write_atomic(&path, toml_content.as_bytes(), 0o600).map_err(io_error(&path))?;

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
        let path = self.revision_path(id)?;
        fs::read_to_string(&path).map_err(|source| match source.kind() {
            io::ErrorKind::NotFound => ObsError::RevisionNotFound(id.to_owned()),
            _ => io_error(&path)(source),
        })
    }

    /// Deletes revision `id`, used when it could not be applied.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the file cannot be removed.
    pub fn remove(&self, id: &str) -> Result<(), ObsError> {
        remove_if_exists(&self.revision_path(id)?)
    }

    /// Returns the last confirmed revision, which is the rollback target.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the marker cannot be read.
    pub fn confirmed(&self) -> Result<Option<RevisionMeta>, ObsError> {
        self.confirmed_ids()?
            .pop()
            .map(|id| self.meta(id))
            .transpose()
    }

    /// Returns the newest confirmed revision whose content differs from the current one.
    ///
    /// Revisions that were undone never took effect for good, so they are not candidates.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the history cannot be read.
    pub fn previous_confirmed(&self) -> Result<Option<RevisionMeta>, ObsError> {
        let mut ids = self.confirmed_ids()?;
        let Some(current) = ids.pop() else {
            return Ok(None);
        };
        for id in ids.into_iter().rev() {
            let meta = self.meta(id)?;
            if meta.sha256_short != content_hash(&current) && meta.path.exists() {
                return Ok(Some(meta));
            }
        }
        Ok(None)
    }

    /// Confirmed revision IDs, oldest first.
    fn confirmed_ids(&self) -> Result<Vec<String>, ObsError> {
        let history = self.read_marker(CONFIRMED_FILE)?.unwrap_or_default();
        Ok(history.lines().map(str::to_owned).collect())
    }

    fn meta(&self, id: String) -> Result<RevisionMeta, ObsError> {
        Ok(RevisionMeta {
            path: self.revision_path(&id)?,
            sha256_short: content_hash(&id).to_owned(),
            id,
        })
    }

    /// Records `id` as the rollback target.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the marker cannot be written.
    pub fn mark_confirmed(&self, id: &str) -> Result<(), ObsError> {
        let mut ids = self.confirmed_ids()?;
        ids.retain(|old| self.revision_path(old).is_ok_and(|path| path.exists()));
        ids.push(id.to_owned());
        self.write_marker(CONFIRMED_FILE, &ids.join("\n"))
    }

    /// Returns the revision applied but neither confirmed nor undone, if any.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the marker cannot be read.
    pub fn pending(&self) -> Result<Option<String>, ObsError> {
        self.read_marker(PENDING_FILE)
    }

    /// Records that `id` is about to be applied and still needs confirmation.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the marker cannot be written.
    pub fn mark_pending(&self, id: &str) -> Result<(), ObsError> {
        self.write_marker(PENDING_FILE, id)
    }

    /// Clears the pending marker.
    ///
    /// # Errors
    /// Returns [`ObsError::Io`] if the marker cannot be removed.
    pub fn clear_pending(&self) -> Result<(), ObsError> {
        remove_if_exists(&self.dir.join(PENDING_FILE))
    }

    /// Claims the directory for one apply. The kernel releases the claim if the process dies.
    ///
    /// # Errors
    /// Returns [`ObsError::ConfirmationPending`] if another process holds it.
    pub fn try_lock(&self) -> Result<RevisionLock, ObsError> {
        fs::create_dir_all(&self.dir).map_err(io_error(&self.dir))?;
        let path = self.dir.join(LOCK_FILE);
        let file = File::create(&path).map_err(io_error(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(RevisionLock(file)),
            Err(TryLockError::WouldBlock) => Err(ObsError::ConfirmationPending),
            Err(TryLockError::Error(source)) => Err(io_error(&path)(source)),
        }
    }

    fn prune(&self) -> Result<(), ObsError> {
        // Rollback targets must outlive any number of later, unconfirmed revisions.
        let keep = [self.confirmed()?, self.previous_confirmed()?].map(|r| r.map(|r| r.id));
        for stale in self.list()?.into_iter().skip(self.max_revisions) {
            if !keep.iter().flatten().any(|id| *id == stale.id) {
                let _ = fs::remove_file(stale.path);
            }
        }
        Ok(())
    }

    /// Maps an ID to its file, refusing anything that could leave the directory.
    fn revision_path(&self, id: &str) -> Result<PathBuf, ObsError> {
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(ObsError::RevisionNotFound(id.to_owned()));
        }
        Ok(self.dir.join(format!("{id}.toml")))
    }

    fn read_marker(&self, name: &str) -> Result<Option<String>, ObsError> {
        let path = self.dir.join(name);
        match fs::read_to_string(&path) {
            Ok(id) => Ok(Some(id.trim().to_owned())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(io_error(&path)(source)),
        }
    }

    fn write_marker(&self, name: &str, id: &str) -> Result<(), ObsError> {
        let path = self.dir.join(name);
        write_atomic(&path, id.as_bytes(), 0o600).map_err(io_error(&path))
    }
}

/// Content hash embedded at the end of a revision ID.
fn content_hash(id: &str) -> &str {
    id.rsplit('-').next().unwrap_or("")
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> ObsError {
    let path = path.display().to_string();
    move |source| ObsError::Io { path, source }
}

fn remove_if_exists(path: &Path) -> Result<(), ObsError> {
    match fs::remove_file(path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => Err(io_error(path)(source)),
        _ => Ok(()),
    }
}

/// Largest changed region, in line pairs, compared exactly before falling back to a block diff.
const MAX_DIFF_CELLS: usize = 4_000_000;

/// Produces a concise human-readable line diff between `old_text` and `new_text`.
#[must_use]
pub fn render_line_diff(
    old_label: &str,
    old_text: &str,
    new_label: &str,
    new_text: &str,
) -> String {
    let old: Vec<&str> = old_text.lines().collect();
    let new: Vec<&str> = new_text.lines().collect();
    if old == new {
        return format!("No differences between {old_label} and {new_label}.\n");
    }

    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let old = &old[prefix..old.len() - suffix];
    let new = &new[prefix..new.len() - suffix];

    // lcs[i][j]: length of the longest common subsequence of old[i..] and new[j..].
    let width = new.len() + 1;
    let exact = (old.len() + 1).saturating_mul(width) <= MAX_DIFF_CELLS;
    let mut lcs = vec![0u32; if exact { (old.len() + 1) * width } else { 0 }];
    if exact {
        for i in (0..old.len()).rev() {
            for j in (0..new.len()).rev() {
                lcs[i * width + j] = if old[i] == new[j] {
                    lcs[(i + 1) * width + j + 1] + 1
                } else {
                    lcs[(i + 1) * width + j].max(lcs[i * width + j + 1])
                };
            }
        }
    }

    let mut out = format!("--- {old_label}\n+++ {new_label}\n");
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        if exact && i < old.len() && j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if i < old.len()
            && (!exact || j == new.len() || lcs[(i + 1) * width + j] >= lcs[i * width + j + 1])
        {
            out.push_str(&format!("-{}\n", old[i]));
            i += 1;
        } else {
            out.push_str(&format!("+{}\n", new[j]));
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn inserting_a_line_shows_only_that_line() {
        let diff = render_line_diff("a", "1\n2\n3\n4", "b", "1\n2\nnew\n3\n4");
        assert_eq!(diff, "--- a\n+++ b\n+new\n");
        let diff = render_line_diff("a", "1\n2\n3", "b", "1\nX\n3");
        assert_eq!(diff, "--- a\n+++ b\n-2\n+X\n");
    }

    #[test]
    fn pruning_keeps_the_confirmed_revision_and_ids_cannot_escape() {
        let dir = TempDir::new("revisions");
        let mgr = RevisionManager::new(dir.path(), 2);
        let first = mgr.save_revision("a = 1").unwrap();
        mgr.mark_confirmed(&first.id).unwrap();
        for n in 0..4 {
            std::thread::sleep(std::time::Duration::from_millis(2));
            mgr.save_revision(&format!("b = {n}")).unwrap();
        }
        assert_eq!(mgr.load_content(&first.id).unwrap(), "a = 1");
        assert_eq!(mgr.list().unwrap().len(), 3);
        for bad in ["../secret", "", "a/b"] {
            assert!(matches!(
                mgr.load_content(bad),
                Err(ObsError::RevisionNotFound(_))
            ));
        }
    }

    #[test]
    fn previous_confirmed_skips_undone_and_identical_revisions() {
        let dir = TempDir::new("history");
        let mgr = RevisionManager::new(dir.path(), 2);
        let save = |content: &str, confirm: bool| {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let id = mgr.save_revision(content).unwrap().id;
            if confirm {
                mgr.mark_confirmed(&id).unwrap();
            }
            id
        };
        let first = save("a = 1", true);
        assert_eq!(mgr.previous_confirmed().unwrap(), None);
        save("b = 1", true);
        let last = save("b = 1", true);
        for n in 0..4 {
            save(&format!("undone = {n}"), false);
        }
        assert_eq!(mgr.confirmed().unwrap().unwrap().id, last);
        assert_eq!(mgr.previous_confirmed().unwrap().unwrap().id, first);
        assert_eq!(mgr.load_content(&first).unwrap(), "a = 1");
    }
}
