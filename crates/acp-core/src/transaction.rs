//! Auditable transaction journal, readback categorization, and drift-safe undo planner (F011-F013).

use crate::{AppKey, PolicyChange};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransactionStatus {
    Planned,
    Confirmed,
    Executing,
    Completed,
    Partial,
    Failed,
    Interrupted,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeOutcome {
    Pending,
    Verified,
    Partial,
    Failed,
    Skipped,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RollbackStatus {
    NotAttempted,
    RolledBackVerified,
    SkippedDrift,
    SkippedUnknownOriginal,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalItem {
    pub id: i64,
    pub plan_id: String,
    pub key: AppKey,
    pub field: String,
    pub before: String,
    pub intended: String,
    pub actual: Option<String>,
    pub outcome: ChangeOutcome,
    pub error_code: Option<String>,
    pub rollback_status: RollbackStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionJournal {
    pub plan_id: String,
    pub scope_label: String,
    pub status: TransactionStatus,
    pub created_at_ms: i64,
    pub approved_at_ms: Option<i64>,
    pub completed_at_ms: Option<i64>,
    pub system_inclusion_approved: bool,
    pub items: Vec<JournalItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoCandidate {
    pub item_id: i64,
    pub key: AppKey,
    pub field: String,
    pub restore_to: String,
    pub expected_current: String,
    pub observed_current: Option<String>,
    pub external_drift: bool,
    pub can_restore: bool,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoPlan {
    pub plan_id: String,
    pub candidates: Vec<UndoCandidate>,
    pub has_external_drift: bool,
}

/// Evaluates readback after a write and classifies Verified / Partial / Failed / Unknown.
pub fn categorize_readback(intended: &str, observed: Option<&str>, exec_ok: bool) -> ChangeOutcome {
    if !exec_ok {
        return match observed {
            Some(v) if v == intended => ChangeOutcome::Verified,
            Some(_) => ChangeOutcome::Failed,
            None => ChangeOutcome::Unknown,
        };
    }
    match observed {
        Some(v) if v == intended => ChangeOutcome::Verified,
        Some(_) => ChangeOutcome::Partial,
        None => ChangeOutcome::Unknown,
    }
}

/// Builds a reverse-order Undo plan from a journal, checking for external drift.
/// Never blindly resets; only fields changed by the app with known `before` state are restored.
pub fn build_undo_plan(
    journal: &TransactionJournal,
    current_states: &HashMap<(AppKey, String), String>,
    allow_overwrite_on_drift: bool,
) -> UndoPlan {
    let mut candidates = Vec::new();
    let mut any_drift = false;

    for item in journal.items.iter().rev() {
        if !matches!(item.outcome, ChangeOutcome::Verified | ChangeOutcome::Partial) {
            continue;
        }
        let expected = item
            .actual
            .clone()
            .unwrap_or_else(|| item.intended.clone());
        let observed = current_states
            .get(&(item.key.clone(), item.field.clone()))
            .cloned();

        let original_known = !item.before.is_empty() && item.before != "KEEP";
        let drift = match observed.as_deref() {
            Some(obs) => obs != expected,
            None => true,
        };
        if drift {
            any_drift = true;
        }

        let (can_restore, skip_reason) = if !original_known {
            (false, Some("Original state unknown; cannot safely restore".to_string()))
        } else if drift && !allow_overwrite_on_drift {
            (
                false,
                Some("State changed externally since apply; confirm overwrite to restore".to_string()),
            )
        } else {
            (true, None)
        };

        candidates.push(UndoCandidate {
            item_id: item.id,
            key: item.key.clone(),
            field: item.field.clone(),
            restore_to: item.before.clone(),
            expected_current: expected,
            observed_current: observed,
            external_drift: drift,
            can_restore,
            skip_reason,
        });
    }

    UndoPlan {
        plan_id: journal.plan_id.clone(),
        candidates,
        has_external_drift: any_drift,
    }
}

pub fn new_journal_items(plan_id: &str, changes: &[PolicyChange]) -> Vec<JournalItem> {
    changes
        .iter()
        .enumerate()
        .map(|(idx, c)| JournalItem {
            id: (idx as i64) + 1,
            plan_id: plan_id.to_string(),
            key: c.key.clone(),
            field: c.field.clone(),
            before: c.before.clone(),
            intended: c.after.clone(),
            actual: None,
            outcome: ChangeOutcome::Pending,
            error_code: None,
            rollback_status: RollbackStatus::NotAttempted,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pkg: &str) -> AppKey {
        AppKey {
            user_id: 0,
            package_name: pkg.to_string(),
            signing_digest: "sig".to_string(),
        }
    }

    #[test]
    fn readback_categorizes_honestly() {
        assert_eq!(categorize_readback("RESTRICTED", Some("RESTRICTED"), true), ChangeOutcome::Verified);
        assert_eq!(categorize_readback("RESTRICTED", Some("SMART"), true), ChangeOutcome::Partial);
        assert_eq!(categorize_readback("RESTRICTED", Some("SMART"), false), ChangeOutcome::Failed);
        assert_eq!(categorize_readback("RESTRICTED", None, true), ChangeOutcome::Unknown);
    }

    #[test]
    fn undo_detects_external_drift_and_reverses_order() {
        let k1 = key("com.a");
        let k2 = key("com.b");
        let journal = TransactionJournal {
            plan_id: "p1".to_string(),
            scope_label: "2 apps".to_string(),
            status: TransactionStatus::Completed,
            created_at_ms: 100,
            approved_at_ms: Some(101),
            completed_at_ms: Some(102),
            system_inclusion_approved: false,
            items: vec![
                JournalItem {
                    id: 1,
                    plan_id: "p1".to_string(),
                    key: k1.clone(),
                    field: "background".to_string(),
                    before: "SMART".to_string(),
                    intended: "RESTRICTED".to_string(),
                    actual: Some("RESTRICTED".to_string()),
                    outcome: ChangeOutcome::Verified,
                    error_code: None,
                    rollback_status: RollbackStatus::NotAttempted,
                },
                JournalItem {
                    id: 2,
                    plan_id: "p1".to_string(),
                    key: k2.clone(),
                    field: "background".to_string(),
                    before: "ALLOW".to_string(),
                    intended: "RESTRICTED".to_string(),
                    actual: Some("RESTRICTED".to_string()),
                    outcome: ChangeOutcome::Verified,
                    error_code: None,
                    rollback_status: RollbackStatus::NotAttempted,
                },
            ],
        };

        let mut current = HashMap::new();
        current.insert((k1.clone(), "background".to_string()), "RESTRICTED".to_string());
        // External drift on k2 (user changed it in Settings to SMART)
        current.insert((k2.clone(), "background".to_string()), "SMART".to_string());

        let undo_blocked = build_undo_plan(&journal, &current, false);
        assert!(undo_blocked.has_external_drift);
        assert_eq!(undo_blocked.candidates[0].key, k2); // reversed order
        assert!(!undo_blocked.candidates[0].can_restore);
        assert!(undo_blocked.candidates[1].can_restore);

        let undo_forced = build_undo_plan(&journal, &current, true);
        assert!(undo_forced.candidates[0].can_restore);
    }
}
