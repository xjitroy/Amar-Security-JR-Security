//! Faithful Rust port of `06-Starter/PolicyPlanner.kt` and `PolicyPlannerTest.kt`,
//! extended with shared-UID disclosure and system inclusion accounting.

use crate::{
    AppKey, AppState, BgMode, CapabilityStatus, DesiredPolicy, NtMode, PolicyChange,
    PolicyExclusion, PolicyPlan, SystemClass,
};
use std::collections::{HashMap, HashSet};

pub struct PolicyPlanner;

impl PolicyPlanner {
    pub fn preview(
        states: &[AppState],
        desired: &HashMap<AppKey, DesiredPolicy>,
        current_user: i32,
    ) -> PolicyPlan {
        let mut changes = Vec::new();
        let mut exclusions = Vec::new();
        let mut seen = HashSet::new();
        let mut system_targets = HashSet::new();

        for s in states {
            if !seen.insert(s.key.clone()) {
                continue;
            }
            let Some(d) = desired.get(&s.key) else {
                continue;
            };

            Self::evaluate_field(
                s,
                "background",
                s.bg.map(|b| b.as_str()),
                d.bg.as_str(),
                s.bg_capability,
                current_user,
                &mut changes,
                &mut exclusions,
                &mut system_targets,
            );
            Self::evaluate_field(
                s,
                "notification",
                s.nt.map(|n| n.as_str()),
                d.nt.as_str(),
                s.nt_capability,
                current_user,
                &mut changes,
                &mut exclusions,
                &mut system_targets,
            );
        }

        let system_targets_count = system_targets.len();
        PolicyPlan {
            changes,
            exclusions,
            requires_system_inclusion_confirm: system_targets_count > 0,
            system_targets_count,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_field(
        s: &AppState,
        field_name: &str,
        before: Option<&'static str>,
        after: &'static str,
        capability: CapabilityStatus,
        current_user: i32,
        changes: &mut Vec<PolicyChange>,
        exclusions: &mut Vec<PolicyExclusion>,
        system_targets: &mut HashSet<AppKey>,
    ) {
        if after == "KEEP" {
            return;
        }

        let reason: Option<String> = if s.key.user_id != current_user {
            Some("Wrong Android user".to_string())
        } else if s.hard_protected
            || matches!(s.system_class, SystemClass::Critical | SystemClass::Essential)
        {
            Some("Protected target".to_string())
        } else if !s.scope_verified {
            if s.shared_uid_peers.is_empty() {
                Some("Unverified dependency or shared UID scope".to_string())
            } else {
                Some(format!(
                    "Unverified shared UID scope affecting: {}",
                    s.shared_uid_peers.join(", ")
                ))
            }
        } else if s.system_class == SystemClass::Unknown {
            Some("System app needs review".to_string())
        } else if s.system_class == SystemClass::ReviewedNonessential
            && !s.system_inclusion_approved
        {
            Some("System app inclusion not approved".to_string())
        } else if capability != CapabilityStatus::Supported {
            Some("Capability not verified".to_string())
        } else if before.is_none() || before == Some("KEEP") {
            Some("Original state unavailable".to_string())
        } else {
            None
        };

        if let Some(reason) = reason {
            exclusions.push(PolicyExclusion {
                key: s.key.clone(),
                field: field_name.to_string(),
                reason,
            });
            return;
        }

        let before_str = before.expect("checked above");
        if before_str != after {
            let mut warnings = Vec::new();
            if !s.shared_uid_peers.is_empty() {
                warnings.push(format!(
                    "Shared UID affects: {}",
                    s.shared_uid_peers.join(", ")
                ));
            }
            if s.key.package_name == "com.facebook.orca" && after == "RESTRICTED" {
                warnings.push(
                    "Notification delivery may be delayed or fail; test and allow Smart Control fallback.".to_string(),
                );
            }
            if s.system_class == SystemClass::ReviewedNonessential {
                system_targets.insert(s.key.clone());
            }
            changes.push(PolicyChange {
                key: s.key.clone(),
                field: field_name.to_string(),
                before: before_str.to_string(),
                after: after.to_string(),
                warnings,
            });
        }
    }

    /// Package rules are suggestions, not authoritative identity checks.
    pub fn suggested(package_name: &str, approved_non_essential: bool) -> DesiredPolicy {
        match package_name {
            "com.whatsapp"
            | "com.whatsapp.w4b"
            | "org.thoughtcrime.securesms"
            | "com.google.android.apps.messaging" => DesiredPolicy {
                bg: BgMode::Allow,
                nt: NtMode::On,
            },
            "com.facebook.orca" => DesiredPolicy {
                bg: BgMode::Restricted,
                nt: NtMode::On,
            },
            "org.telegram.messenger" => DesiredPolicy {
                bg: BgMode::Smart,
                nt: NtMode::On,
            },
            _ => {
                if approved_non_essential {
                    DesiredPolicy {
                        bg: BgMode::Restricted,
                        nt: NtMode::Keep,
                    }
                } else {
                    DesiredPolicy::default()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_key(pkg: &str) -> AppKey {
        AppKey {
            user_id: 0,
            package_name: pkg.to_string(),
            signing_digest: "fixture".to_string(),
        }
    }

    fn base_state(key: AppKey) -> AppState {
        AppState {
            key,
            bg: Some(BgMode::Smart),
            nt: Some(NtMode::Off),
            hard_protected: false,
            bg_capability: CapabilityStatus::Supported,
            nt_capability: CapabilityStatus::Supported,
            system_class: SystemClass::User,
            system_inclusion_approved: false,
            scope_verified: true,
            shared_uid_peers: vec![],
        }
    }

    #[test]
    fn starter_smoke_tests_port() {
        let k = fixture_key("com.facebook.orca");
        let state = base_state(k.clone());
        let mut target = HashMap::new();
        target.insert(k.clone(), PolicyPlanner::suggested(&k.package_name, true));

        // 1. Messenger changes both background and notification
        let plan = PolicyPlanner::preview(&[state.clone()], &target, 0);
        assert_eq!(plan.changes.len(), 2);

        // 2. Hard protected blocks all changes
        let mut protected = state.clone();
        protected.hard_protected = true;
        assert!(PolicyPlanner::preview(&[protected], &target, 0)
            .changes
            .is_empty());

        // 3. Wrong Android user excludes both fields
        assert_eq!(
            PolicyPlanner::preview(&[state.clone()], &target, 10)
                .exclusions
                .len(),
            2
        );

        // 4. Untested capability allows only supported field (notification)
        let mut untested_bg = state.clone();
        untested_bg.bg_capability = CapabilityStatus::Untested;
        assert_eq!(
            PolicyPlanner::preview(&[untested_bg], &target, 0)
                .changes
                .len(),
            1
        );

        // 5. Unavailable original state excludes background
        let mut missing_bg = state.clone();
        missing_bg.bg = None;
        assert_eq!(
            PolicyPlanner::preview(&[missing_bg], &target, 0)
                .exclusions
                .len(),
            1
        );

        // 6. Suggested defaults
        assert_eq!(
            PolicyPlanner::suggested("unknown", false),
            DesiredPolicy::default()
        );
        assert_eq!(
            PolicyPlanner::suggested("com.whatsapp", false),
            DesiredPolicy {
                bg: BgMode::Allow,
                nt: NtMode::On
            }
        );

        // 7. Approved non-essential system app allowed for background only
        let mut sys = state.clone();
        sys.system_class = SystemClass::ReviewedNonessential;
        sys.system_inclusion_approved = true;
        let mut bg_only = HashMap::new();
        bg_only.insert(
            k.clone(),
            DesiredPolicy {
                bg: BgMode::Restricted,
                nt: NtMode::Keep,
            },
        );
        let sys_plan = PolicyPlanner::preview(&[sys.clone()], &bg_only, 0);
        assert_eq!(sys_plan.changes.len(), 1);
        assert_eq!(sys_plan.changes[0].field, "background");
        assert!(sys_plan.requires_system_inclusion_confirm);
        assert_eq!(sys_plan.system_targets_count, 1);

        // 8. Blocked variants for system apps / scope / capability
        let blocked_cases = vec![
            AppState {
                system_inclusion_approved: false,
                ..sys.clone()
            },
            AppState {
                system_class: SystemClass::Unknown,
                ..sys.clone()
            },
            AppState {
                system_class: SystemClass::Critical,
                ..sys.clone()
            },
            AppState {
                system_class: SystemClass::Essential,
                ..sys.clone()
            },
            AppState {
                scope_verified: false,
                ..sys.clone()
            },
            AppState {
                bg_capability: CapabilityStatus::Unsupported,
                ..sys.clone()
            },
        ];
        for blocked in blocked_cases {
            assert!(PolicyPlanner::preview(&[blocked], &bg_only, 0)
                .changes
                .is_empty());
        }
    }

    #[test]
    fn deduplicates_identical_app_keys_and_discloses_shared_uid() {
        let k = fixture_key("com.example.shared");
        let mut state = base_state(k.clone());
        state.scope_verified = false;
        state.shared_uid_peers = vec!["com.example.peer".to_string()];

        let mut target = HashMap::new();
        target.insert(
            k,
            DesiredPolicy {
                bg: BgMode::Restricted,
                nt: NtMode::Keep,
            },
        );

        let plan = PolicyPlanner::preview(&[state.clone(), state], &target, 0);
        assert_eq!(plan.exclusions.len(), 1);
        assert!(plan.exclusions[0].reason.contains("com.example.peer"));
    }
}
