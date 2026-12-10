//! Battery/power diagnostics parser and Smart Power Saver policy engine.

pub mod dumpsys;
pub mod saver;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use saver::{
    compare_idle_windows, plan_power_saver, AppCategory, IdleComparison, IdleWindowSample,
    PowerCandidateInput, PowerProfileConfig, PowerProfileId, PowerSaverPlanResult, PowerSuggestion,
};

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum PowerError {
    #[error("parse error: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatterySnapshot {
    pub level_pct: Option<u8>,
    pub temperature_tenths_c: Option<i32>,
    pub voltage_mv: Option<i32>,
    pub current_ua: Option<i32>,
    pub cycle_count: Option<u32>,
    pub health_label: Option<String>,
    pub is_charging: bool,
    pub source: String,
    pub observed_at_ms: i64,
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn battery_snapshot_keeps_unsupported_fields_none() {
        let snap = BatterySnapshot {
            level_pct: Some(78),
            temperature_tenths_c: Some(324),
            voltage_mv: Some(4128),
            current_ua: None,
            cycle_count: None,
            health_label: None,
            is_charging: false,
            source: "BatteryManager".to_string(),
            observed_at_ms: 1_700_000_000_000,
        };
        assert!(snap.cycle_count.is_none());
        assert_eq!(crate_version(), "0.1.0");
    }
}
