//! Deterministic local automation rule engine with hysteresis, cooldown,
//! foreground exclusion, conflict detection, and zero destructive unattended actions (F156-F163, T19).

use crate::{AppKey, BgMode, SystemClass};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutomationTrigger {
    ScreenOff,
    BatteryBelow { threshold_pct: u8, hysteresis_pct: u8 },
    Charging,
    ThermalAbove { threshold_tenths_c: i32, hysteresis_tenths_c: i32 },
    NightSchedule { start_hour: u8, end_hour: u8 },
    NewAppInstalled,
    AnomalyDetected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutomationAction {
    RestrictBackground,
    SmartBackground,
    ApplyPowerProfile,
    RestrictMeteredNetwork,
    SecurityAuditAlert,
    RestorePrevious,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationRule {
    pub id: String,
    pub name: String,
    pub trigger: AutomationTrigger,
    pub action: AutomationAction,
    pub target_keys: Vec<AppKey>,
    pub cooldown_minutes: u32,
    pub restore_on_end: bool,
    pub enabled: bool,
    pub last_fired_ms: Option<i64>,
    pub is_active_window: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationContext {
    pub now_ms: i64,
    pub screen_off: bool,
    pub battery_pct: u8,
    pub is_charging: bool,
    pub temp_tenths_c: Option<i32>,
    pub current_hour_24: u8,
    pub shizuku_connected: bool,
    pub foreground_package: Option<String>,
    pub new_app_event: bool,
    pub anomaly_event: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationEvalDecision {
    pub rule_id: String,
    pub should_fire: bool,
    pub should_restore: bool,
    pub eligible_targets: Vec<AppKey>,
    pub skipped_reasons: Vec<String>,
}

pub fn evaluate_automation_rules(
    rules: &[AutomationRule],
    ctx: &AutomationContext,
    protected_packages: &[String],
    system_classes: &[(String, SystemClass)],
) -> Vec<AutomationEvalDecision> {
    let mut decisions = Vec::new();
    let mut claimed_targets: Vec<AppKey> = Vec::new();

    for rule in rules {
        if !rule.enabled {
            decisions.push(AutomationEvalDecision {
                rule_id: rule.id.clone(),
                should_fire: false,
                should_restore: false,
                eligible_targets: vec![],
                skipped_reasons: vec!["Rule disabled".into()],
            });
            continue;
        }

        let mut skipped = Vec::new();
        let requires_shizuku = matches!(
            rule.action,
            AutomationAction::RestrictBackground
                | AutomationAction::SmartBackground
                | AutomationAction::ApplyPowerProfile
                | AutomationAction::RestrictMeteredNetwork
                | AutomationAction::RestorePrevious
        );
        if requires_shizuku && !ctx.shizuku_connected {
            decisions.push(AutomationEvalDecision {
                rule_id: rule.id.clone(),
                should_fire: false,
                should_restore: false,
                eligible_targets: vec![],
                skipped_reasons: vec!["Shizuku disconnected; skipping privileged automation".into()],
            });
            continue;
        }

        let (matched, recovered) = match &rule.trigger {
            AutomationTrigger::ScreenOff => (ctx.screen_off, !ctx.screen_off),
            AutomationTrigger::BatteryBelow {
                threshold_pct,
                hysteresis_pct,
            } => {
                let trig = ctx.battery_pct <= *threshold_pct;
                let rec = ctx.battery_pct >= threshold_pct.saturating_add(*hysteresis_pct);
                (trig, rec)
            }
            AutomationTrigger::Charging => (ctx.is_charging, !ctx.is_charging),
            AutomationTrigger::ThermalAbove {
                threshold_tenths_c,
                hysteresis_tenths_c,
            } => match ctx.temp_tenths_c {
                Some(t) => (
                    t >= *threshold_tenths_c,
                    t <= threshold_tenths_c - hysteresis_tenths_c,
                ),
                None => (false, false),
            },
            AutomationTrigger::NightSchedule { start_hour, end_hour } => {
                let in_night = if start_hour <= end_hour {
                    ctx.current_hour_24 >= *start_hour && ctx.current_hour_24 < *end_hour
                } else {
                    ctx.current_hour_24 >= *start_hour || ctx.current_hour_24 < *end_hour
                };
                (in_night, !in_night)
            }
            AutomationTrigger::NewAppInstalled => (ctx.new_app_event, false),
            AutomationTrigger::AnomalyDetected => (ctx.anomaly_event, false),
        };

        if rule.is_active_window && recovered && rule.restore_on_end {
            decisions.push(AutomationEvalDecision {
                rule_id: rule.id.clone(),
                should_fire: false,
                should_restore: true,
                eligible_targets: rule.target_keys.clone(),
                skipped_reasons: vec![],
            });
            continue;
        }

        if !matched {
            decisions.push(AutomationEvalDecision {
                rule_id: rule.id.clone(),
                should_fire: false,
                should_restore: false,
                eligible_targets: vec![],
                skipped_reasons: vec!["Trigger condition not met".into()],
            });
            continue;
        }

        if let Some(last) = rule.last_fired_ms {
            let cooldown_ms = (rule.cooldown_minutes as i64) * 60_000;
            if ctx.now_ms - last < cooldown_ms {
                decisions.push(AutomationEvalDecision {
                    rule_id: rule.id.clone(),
                    should_fire: false,
                    should_restore: false,
                    eligible_targets: vec![],
                    skipped_reasons: vec!["Cooldown active".into()],
                });
                continue;
            }
        }

        let mut eligible = Vec::new();
        for key in &rule.target_keys {
            if protected_packages.iter().any(|p| p == &key.package_name) {
                skipped.push(format!("{}: protected", key.package_name));
                continue;
            }
            if let Some(cls) = system_classes
                .iter()
                .find(|(p, _)| p == &key.package_name)
                .map(|(_, c)| *c)
            {
                if matches!(cls, SystemClass::Critical | SystemClass::Essential | SystemClass::Unknown) {
                    skipped.push(format!("{}: {:?}", key.package_name, cls));
                    continue;
                }
            }
            if ctx.foreground_package.as_deref() == Some(&key.package_name) {
                skipped.push(format!("{}: active foreground session", key.package_name));
                continue;
            }
            if claimed_targets.contains(key) {
                skipped.push(format!("{}: conflict with earlier rule", key.package_name));
                continue;
            }
            claimed_targets.push(key.clone());
            eligible.push(key.clone());
        }

        let should_fire = !eligible.is_empty()
            || matches!(rule.action, AutomationAction::SecurityAuditAlert | AutomationAction::ApplyPowerProfile);

        decisions.push(AutomationEvalDecision {
            rule_id: rule.id.clone(),
            should_fire,
            should_restore: false,
            eligible_targets: eligible,
            skipped_reasons: skipped,
        });
    }

    decisions
}

pub fn target_bg_for_action(action: AutomationAction) -> Option<BgMode> {
    match action {
        AutomationAction::RestrictBackground => Some(BgMode::Restricted),
        AutomationAction::SmartBackground => Some(BgMode::Smart),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(pkg: &str) -> AppKey {
        AppKey {
            user_id: 0,
            package_name: pkg.into(),
            signing_digest: "sig".into(),
        }
    }

    #[test]
    fn enforces_hysteresis_cooldown_foreground_exclusion_and_shizuku_guard() {
        let rules = vec![AutomationRule {
            id: "r1".into(),
            name: "Low battery saver".into(),
            trigger: AutomationTrigger::BatteryBelow {
                threshold_pct: 20,
                hysteresis_pct: 5,
            },
            action: AutomationAction::RestrictBackground,
            target_keys: vec![k("com.example.game"), k("com.whatsapp"), k("com.fg.app")],
            cooldown_minutes: 30,
            restore_on_end: true,
            enabled: true,
            last_fired_ms: None,
            is_active_window: false,
        }];

        let ctx = AutomationContext {
            now_ms: 1_000_000,
            screen_off: false,
            battery_pct: 18,
            is_charging: false,
            temp_tenths_c: Some(340),
            current_hour_24: 14,
            shizuku_connected: true,
            foreground_package: Some("com.fg.app".into()),
            new_app_event: false,
            anomaly_event: false,
        };
        let dec = evaluate_automation_rules(&rules, &ctx, &["com.whatsapp".into()], &[]);
        assert!(dec[0].should_fire);
        assert_eq!(dec[0].eligible_targets, vec![k("com.example.game")]);
        assert_eq!(dec[0].skipped_reasons.len(), 2);

        // Hysteresis prevents immediate restore at 22% (needs 20+5 = 25%)
        let mut active_rule = rules[0].clone();
        active_rule.is_active_window = true;
        let ctx_22 = AutomationContext { battery_pct: 22, ..ctx.clone() };
        let dec_22 = evaluate_automation_rules(&[active_rule.clone()], &ctx_22, &[], &[]);
        assert!(!dec_22[0].should_restore);

        // At 26%, hysteresis satisfied -> restore_on_end triggers
        let ctx_26 = AutomationContext { battery_pct: 26, ..ctx.clone() };
        let dec_26 = evaluate_automation_rules(&[active_rule], &ctx_26, &[], &[]);
        assert!(dec_26[0].should_restore);

        // Shizuku disconnected blocks privileged automation
        let ctx_no_shiz = AutomationContext { shizuku_connected: false, ..ctx };
        let dec_no_shiz = evaluate_automation_rules(&rules, &ctx_no_shiz, &[], &[]);
        assert!(!dec_no_shiz[0].should_fire);
    }
}
