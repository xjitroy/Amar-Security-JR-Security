//! Smart Power Saver policy planner (POLICIES.json v2 rules), adaptive local learning,
//! and idle drain comparison (F026-F041, F182).

use acp_core::planner::PolicyPlanner;
use acp_core::{
    AppKey, AppState, BgMode, DesiredPolicy, NtMode, PolicyPlan, SystemClass,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PowerProfileId {
    Balanced,
    Intelligent,
    Maximum,
    Custom,
    Night,
    Gaming,
    Work,
    Emergency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AppCategory {
    MessagingProtected,
    MessengerException,
    UnusedGames,
    Shopping,
    Social,
    Banking,
    CriticalSystem,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerCandidateInput {
    pub state: AppState,
    pub category: AppCategory,
    pub usage_sessions_7d: u32,
    pub last_used_hours_ago: f32,
    pub estimated_bg_mah_24h: Option<f32>,
    pub custom_desired: Option<DesiredPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerProfileConfig {
    pub id: PowerProfileId,
    pub name: String,
    pub include_reviewed_nonessential_system: bool,
    pub preserve_notifications: bool,
    pub thermal_caution_tenths_c: i32,
    pub low_battery_pct: u8,
}

impl PowerProfileConfig {
    pub fn preset(id: PowerProfileId) -> Self {
        let name = format!("{:?}", id);
        Self {
            id,
            name,
            include_reviewed_nonessential_system: false,
            preserve_notifications: true,
            thermal_caution_tenths_c: 410, // 41.0 C
            low_battery_pct: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerSuggestion {
    pub key: AppKey,
    pub recommended_bg: BgMode,
    pub recommended_nt: NtMode,
    pub reason: String,
    pub confidence: String,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerSaverPlanResult {
    pub profile: PowerProfileId,
    pub policy_plan: PolicyPlan,
    pub suggestions: Vec<PowerSuggestion>,
    pub protected_packages: Vec<String>,
    pub messenger_warning: Option<String>,
}

/// Evaluates Smart Power Saver rules following `POLICIES.json` precedence:
/// hardSafetyProtection > explicitUserOverride > approvedPackageRule > approvedCategoryRule > review.
pub fn plan_power_saver(
    profile: &PowerProfileConfig,
    candidates: &[PowerCandidateInput],
    current_user: i32,
    is_charging: bool,
    temp_tenths_c: Option<i32>,
    battery_pct: Option<u8>,
) -> PowerSaverPlanResult {
    let mut states = Vec::with_capacity(candidates.len());
    let mut desired = HashMap::new();
    let mut suggestions = Vec::new();
    let mut protected_packages = Vec::new();
    let mut messenger_warning = None;

    let thermal_high = temp_tenths_c.map(|t| t >= profile.thermal_caution_tenths_c).unwrap_or(false);
    let battery_low = battery_pct.map(|b| b <= profile.low_battery_pct).unwrap_or(false);

    for item in candidates {
        let mut s = item.state.clone();
        if s.system_class == SystemClass::ReviewedNonessential
            && profile.include_reviewed_nonessential_system
        {
            s.system_inclusion_approved = true;
        }
        let pkg = s.key.package_name.as_str();

        // 1. Hard safety protection (Critical/Essential/user hardProtected)
        if s.hard_protected
            || matches!(s.system_class, SystemClass::Critical | SystemClass::Essential)
        {
            protected_packages.push(pkg.to_string());
            states.push(s);
            continue;
        }

        // 2. Custom explicit user override
        if profile.id == PowerProfileId::Custom {
            if let Some(custom) = item.custom_desired {
                desired.insert(s.key.clone(), custom);
                states.push(s);
                continue;
            }
        }

        // 3. Approved package rules (POLICIES.json v2)
        let (target_bg, target_nt, reason, warning) = match pkg {
            "com.whatsapp"
            | "com.whatsapp.w4b"
            | "org.thoughtcrime.securesms"
            | "com.google.android.apps.messaging" => {
                protected_packages.push(pkg.to_string());
                (
                    BgMode::Allow,
                    NtMode::On,
                    "Essential messaging rule (POLICIES.json): background allowed + notifications on"
                        .to_string(),
                    None,
                )
            }
            "com.facebook.orca" => {
                let warn = "Notification delivery may be delayed or fail; test and allow Smart Control fallback.".to_string();
                messenger_warning = Some(warn.clone());
                let nt = if profile.preserve_notifications {
                    NtMode::On
                } else {
                    NtMode::On
                };
                (
                    BgMode::Restricted,
                    nt,
                    "Messenger exception: background Restricted + notifications ON".to_string(),
                    Some(warn),
                )
            }
            "org.telegram.messenger" => (
                BgMode::Smart,
                NtMode::On,
                "Telegram rule: Smart Control + notifications ON".to_string(),
                None,
            ),
            _ => derive_category_or_profile_rule(
                profile,
                &s,
                item,
                is_charging,
                thermal_high,
                battery_low,
            ),
        };

        let effective_nt = if profile.preserve_notifications && pkg != "com.facebook.orca" && !matches!(pkg, "com.whatsapp" | "com.whatsapp.w4b" | "org.thoughtcrime.securesms" | "com.google.android.apps.messaging" | "org.telegram.messenger") {
            NtMode::Keep
        } else {
            target_nt
        };

        if target_bg != BgMode::Keep || effective_nt != NtMode::Keep {
            desired.insert(
                s.key.clone(),
                DesiredPolicy {
                    bg: target_bg,
                    nt: effective_nt,
                },
            );
            suggestions.push(PowerSuggestion {
                key: s.key.clone(),
                recommended_bg: target_bg,
                recommended_nt: effective_nt,
                reason,
                confidence: if item.estimated_bg_mah_24h.is_some() {
                    "Observed usage + drain".to_string()
                } else {
                    "Rule + usage frequency".to_string()
                },
                warning,
            });
        }
        states.push(s);
    }

    let policy_plan = PolicyPlanner::preview(&states, &desired, current_user);

    PowerSaverPlanResult {
        profile: profile.id,
        policy_plan,
        suggestions,
        protected_packages,
        messenger_warning,
    }
}

fn derive_category_or_profile_rule(
    profile: &PowerProfileConfig,
    state: &AppState,
    item: &PowerCandidateInput,
    is_charging: bool,
    thermal_high: bool,
    battery_low: bool,
) -> (BgMode, NtMode, String, Option<String>) {
    if state.system_class == SystemClass::Unknown {
        return (
            BgMode::Keep,
            NtMode::Keep,
            "Unknown system app: review-only".to_string(),
            None,
        );
    }
    if state.system_class == SystemClass::ReviewedNonessential {
        let bg = if state.system_inclusion_approved {
            match profile.id {
                PowerProfileId::Balanced => BgMode::Smart,
                _ => BgMode::Restricted,
            }
        } else {
            BgMode::Keep
        };
        return (
            bg,
            NtMode::Keep,
            "Reviewed non-essential system app (notifications preserved)".to_string(),
            None,
        );
    }

    // Charging relaxation unless thermal warning is active
    if is_charging && !thermal_high && profile.id == PowerProfileId::Balanced {
        return (
            BgMode::Smart,
            NtMode::Keep,
            "Charging mode: Balanced Smart Control".to_string(),
            None,
        );
    }

    if thermal_high || battery_low || matches!(profile.id, PowerProfileId::Maximum | PowerProfileId::Emergency | PowerProfileId::Night) {
        let reason = if thermal_high {
            "Thermal protection: restrict non-essential background".to_string()
        } else if battery_low || profile.id == PowerProfileId::Emergency {
            "Low battery emergency: restrict non-essential background".to_string()
        } else {
            format!("{:?} profile: deep sleep restriction", profile.id)
        };
        return (BgMode::Restricted, NtMode::Keep, reason, None);
    }

    match item.category {
        AppCategory::UnusedGames | AppCategory::Shopping | AppCategory::Social => (
            if profile.id == PowerProfileId::Balanced {
                BgMode::Smart
            } else {
                BgMode::Restricted
            },
            NtMode::Keep,
            format!("Category suggestion ({:?})", item.category),
            None,
        ),
        AppCategory::Banking => (
            BgMode::Smart,
            NtMode::Keep,
            "Banking app: keep Smart Control".to_string(),
            None,
        ),
        _ => {
            // Adaptive local learning: rarely used + high idle drain => suggest Restrict
            let high_drain = item.estimated_bg_mah_24h.unwrap_or(0.0) >= 25.0;
            let rarely_used = item.usage_sessions_7d <= 2 && item.last_used_hours_ago >= 48.0;
            if (high_drain || rarely_used) && profile.id != PowerProfileId::Balanced {
                (
                    BgMode::Restricted,
                    NtMode::Keep,
                    "Adaptive usage learning: low recent use or elevated standby drain".to_string(),
                    None,
                )
            } else {
                (
                    BgMode::Smart,
                    NtMode::Keep,
                    "Default Smart Control".to_string(),
                    None,
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleWindowSample {
    pub label: String,
    pub duration_hours: f32,
    pub battery_drop_pct: f32,
    pub screen_on_minutes: f32,
    pub signal_quality: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdleComparison {
    pub baseline_pct_per_hr: f32,
    pub current_pct_per_hr: f32,
    pub delta_pct_per_hr: f32,
    pub comparability_warning: Option<String>,
}

/// Compares baseline vs post-policy idle drain while flagging mismatched screen/signal conditions (F039, T18).
pub fn compare_idle_windows(baseline: &IdleWindowSample, current: &IdleWindowSample) -> IdleComparison {
    let base_rate = if baseline.duration_hours > 0.0 {
        baseline.battery_drop_pct / baseline.duration_hours
    } else {
        0.0
    };
    let curr_rate = if current.duration_hours > 0.0 {
        current.battery_drop_pct / current.duration_hours
    } else {
        0.0
    };

    let mut warnings = Vec::new();
    if (baseline.screen_on_minutes - current.screen_on_minutes).abs() > 5.0 {
        warnings.push("Screen-on time differs by >5 min; comparison uncertain".to_string());
    }
    if baseline.signal_quality != current.signal_quality {
        warnings.push("Cellular/Wi-Fi signal condition differs".to_string());
    }
    if baseline.duration_hours < 2.0 || current.duration_hours < 2.0 {
        warnings.push("Window shorter than 2h; idle estimate noisy".to_string());
    }

    IdleComparison {
        baseline_pct_per_hr: base_rate,
        current_pct_per_hr: curr_rate,
        delta_pct_per_hr: curr_rate - base_rate,
        comparability_warning: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acp_core::CapabilityStatus;

    fn mk_candidate(pkg: &str, cat: AppCategory, sys: SystemClass, hard_prot: bool) -> PowerCandidateInput {
        PowerCandidateInput {
            state: AppState {
                key: AppKey {
                    user_id: 0,
                    package_name: pkg.to_string(),
                    signing_digest: "sig".to_string(),
                },
                bg: Some(BgMode::Smart),
                nt: Some(NtMode::Off),
                hard_protected: hard_prot,
                bg_capability: CapabilityStatus::Supported,
                nt_capability: CapabilityStatus::Supported,
                system_class: sys,
                system_inclusion_approved: false,
                scope_verified: true,
                shared_uid_peers: vec![],
            },
            category: cat,
            usage_sessions_7d: 1,
            last_used_hours_ago: 72.0,
            estimated_bg_mah_24h: Some(40.0),
            custom_desired: None,
        }
    }

    #[test]
    fn whatsapp_protected_and_messenger_restricted_with_notifications_on() {
        let candidates = vec![
            mk_candidate("com.whatsapp", AppCategory::MessagingProtected, SystemClass::Essential, true),
            mk_candidate("com.facebook.orca", AppCategory::MessengerException, SystemClass::User, false),
            mk_candidate("com.vivo.browser", AppCategory::Unknown, SystemClass::ReviewedNonessential, false),
            mk_candidate("com.oem.unknown", AppCategory::Unknown, SystemClass::Unknown, false),
        ];

        // Without system inclusion approval
        let cfg = PowerProfileConfig::preset(PowerProfileId::Intelligent);
        let res = plan_power_saver(&cfg, &candidates, 0, false, Some(330), Some(60));
        assert!(res.protected_packages.contains(&"com.whatsapp".to_string()));
        assert!(res.messenger_warning.is_some());
        // Only Messenger should change when system inclusion is disabled
        let pkgs: Vec<&str> = res.policy_plan.changes.iter().map(|c| c.key.package_name.as_str()).collect();
        assert!(pkgs.contains(&"com.facebook.orca"));
        assert!(!pkgs.contains(&"com.vivo.browser"));
        assert!(!pkgs.contains(&"com.oem.unknown"));
        assert!(!pkgs.contains(&"com.whatsapp"));

        // With explicit system inclusion approval, com.vivo.browser enters background change only (nt kept)
        let mut cfg_sys = cfg.clone();
        cfg_sys.include_reviewed_nonessential_system = true;
        let res_sys = plan_power_saver(&cfg_sys, &candidates, 0, false, Some(330), Some(60));
        let sys_changes: Vec<_> = res_sys
            .policy_plan
            .changes
            .iter()
            .filter(|c| c.key.package_name == "com.vivo.browser")
            .collect();
        assert_eq!(sys_changes.len(), 1);
        assert_eq!(sys_changes[0].field, "background");
        assert_eq!(sys_changes[0].after, "RESTRICTED");
    }

    #[test]
    fn idle_comparison_flags_mismatched_conditions() {
        let base = IdleWindowSample {
            label: "Before".into(),
            duration_hours: 8.0,
            battery_drop_pct: 12.0,
            screen_on_minutes: 2.0,
            signal_quality: "Good".into(),
        };
        let curr = IdleWindowSample {
            label: "After".into(),
            duration_hours: 8.0,
            battery_drop_pct: 6.0,
            screen_on_minutes: 15.0,
            signal_quality: "Poor".into(),
        };
        let cmp = compare_idle_windows(&base, &curr);
        assert!(cmp.delta_pct_per_hr < 0.0);
        assert!(cmp.comparability_warning.is_some());
    }
}
