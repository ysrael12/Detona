//! Unapplied policy edits, kept apart from the active configuration.
//!
//! The confirmation window and rollback belong to `SafeApplyController`; this only holds edits.

use detona_core::PolicyRule;
use std::time::Duration;

/// Time an operator has to confirm before policies revert automatically.
pub const CONFIRM_WINDOW: Duration = Duration::from_secs(60);

/// Externally visible state of the policy editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftStatus {
    /// There are no unapplied edits.
    Clean,
    /// Edits exist and have not been applied.
    Dirty { changes: usize },
    /// The edits are active and awaiting confirmation.
    Confirming { seconds_left: u64 },
    /// The previous rules are being restored.
    RollingBack,
}

#[derive(Debug)]
struct Edit {
    /// Active rules when editing began, used to notice changes made elsewhere.
    base: Vec<PolicyRule>,
    rules: Vec<PolicyRule>,
}

/// Edited copy of the policy list. Survives a rollback, so rejected work is not lost.
#[derive(Debug, Default)]
pub struct PolicyDraft(Option<Edit>);

impl PolicyDraft {
    /// Returns the edited rules, or the active ones when nothing was edited.
    #[must_use]
    pub fn rules<'a>(&'a self, active: &'a [PolicyRule]) -> &'a [PolicyRule] {
        self.0.as_ref().map_or(active, |edit| &edit.rules)
    }

    /// Runs `change` on the draft, starting one from `active` if needed.
    pub fn edit<R>(
        &mut self,
        active: &[PolicyRule],
        change: impl FnOnce(&mut Vec<PolicyRule>) -> R,
    ) -> R {
        // An applied draft equals the active rules, so the next edit starts a new one.
        let edit = match self.0.take() {
            Some(edit) if edit.rules != active => edit,
            _ => Edit {
                base: active.to_vec(),
                rules: active.to_vec(),
            },
        };
        change(&mut self.0.insert(edit).rules)
    }

    /// Number of rules added, removed, or modified relative to `active`, at least 1 if reordered.
    #[must_use]
    pub fn changes(&self, active: &[PolicyRule]) -> usize {
        let rules = self.rules(active);
        if rules == active {
            return 0;
        }
        let find = |list: &[PolicyRule], id: u32| list.iter().find(|r| r.id == id).cloned();
        let edited = rules
            .iter()
            .filter(|r| find(active, r.id).as_ref() != Some(*r))
            .count();
        let removed = active
            .iter()
            .filter(|r| find(rules, r.id).is_none())
            .count();
        (edited + removed).max(1)
    }

    /// `true` if the active rules changed elsewhere after this draft began.
    #[must_use]
    pub fn is_stale(&self, active: &[PolicyRule]) -> bool {
        self.0
            .as_ref()
            .is_some_and(|edit| edit.base != active && edit.rules != active)
    }

    /// Drops the edits. Returns `false` when there were none.
    pub fn discard(&mut self) -> bool {
        self.0.take().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detona_core::Action;

    fn rule(id: u32) -> PolicyRule {
        PolicyRule::minimal(id, "r", Action::Accept)
    }

    #[test]
    fn counts_changes_and_survives_apply_and_rollback() {
        let mut draft = PolicyDraft::default();
        let before = vec![rule(1), rule(2)];
        assert_eq!(draft.changes(&before), 0);
        draft.edit(&before, |rules| {
            rules.remove(0);
            rules[0].enabled = false;
            rules.push(rule(3));
        });
        assert_eq!(draft.changes(&before), 3);

        let applied = draft.rules(&before).to_vec();
        assert_eq!(
            draft.changes(&applied),
            0,
            "applied edits are no longer pending"
        );
        assert!(!draft.is_stale(&applied));
        assert_eq!(
            draft.changes(&before),
            3,
            "after a rollback they are pending again"
        );

        draft.edit(&applied, |rules| rules.push(rule(4)));
        assert_eq!(
            draft.changes(&applied),
            1,
            "a new draft starts from the applied rules"
        );
        assert!(draft.is_stale(&before));
        assert!(draft.discard() && !draft.discard());
    }

    #[test]
    fn reordering_counts_as_a_change() {
        let mut draft = PolicyDraft::default();
        let active = vec![rule(1), rule(2)];
        draft.edit(&active, |rules| rules.swap(0, 1));
        assert_eq!(draft.changes(&active), 1);
    }
}
