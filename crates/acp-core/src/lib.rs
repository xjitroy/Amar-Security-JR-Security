//! Core domain models, policy planning, capability model, protection classification,
//! inventory filtering, and transaction workflow for App Control Pro.

pub mod automation;
pub mod inventory;
pub mod permissions;
pub mod planner;
pub mod protection;
pub mod transaction;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid package name: {0}")]
    InvalidPackage(String),
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid transaction state: {0}")]
    InvalidTransactionState(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BgMode {
    Keep,
    Allow,
    Smart,
    Restricted,
}

impl Default for BgMode {
    fn default() -> Self {
        Self::Keep
    }
}

impl BgMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "KEEP",
            Self::Allow => "ALLOW",
            Self::Smart => "SMART",
            Self::Restricted => "RESTRICTED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NtMode {
    Keep,
    On,
    Off,
}

impl Default for NtMode {
    fn default() -> Self {
        Self::Keep
    }
}

impl NtMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "KEEP",
            Self::On => "ON",
            Self::Off => "OFF",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CapabilityStatus {
    Supported,
    Partial,
    Unsupported,
    Untested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SystemOrigin {
    User,
    System,
    UpdatedSystem,
}

impl Default for SystemOrigin {
    fn default() -> Self {
        Self::User
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SystemClass {
    User,
    Critical,
    Essential,
    ReviewedNonessential,
    Unknown,
}

impl Default for SystemClass {
    fn default() -> Self {
        Self::User
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppKey {
    pub user_id: i32,
    pub package_name: String,
    pub signing_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    pub key: AppKey,
    pub bg: Option<BgMode>,
    pub nt: Option<NtMode>,
    pub hard_protected: bool,
    pub bg_capability: CapabilityStatus,
    pub nt_capability: CapabilityStatus,
    #[serde(default)]
    pub system_class: SystemClass,
    #[serde(default)]
    pub system_inclusion_approved: bool,
    #[serde(default = "default_true")]
    pub scope_verified: bool,
    #[serde(default)]
    pub shared_uid_peers: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DesiredPolicy {
    #[serde(default)]
    pub bg: BgMode,
    #[serde(default)]
    pub nt: NtMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    pub key: AppKey,
    pub field: String,
    pub before: String,
    pub after: String,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyExclusion {
    pub key: AppKey,
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPlan {
    pub changes: Vec<PolicyChange>,
    pub exclusions: Vec<PolicyExclusion>,
    #[serde(default)]
    pub requires_system_inclusion_confirm: bool,
    #[serde(default)]
    pub system_targets_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRecord {
    pub device_fingerprint: String,
    pub api_level: i32,
    pub user_id: i32,
    pub backend: String,
    pub operation: String,
    pub status: CapabilityStatus,
    pub reason: String,
    pub evidence_time_ms: i64,
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_types_roundtrip_json() {
        let key = AppKey {
            user_id: 0,
            package_name: "com.example.app".to_string(),
            signing_digest: "abc123".to_string(),
        };
        let state = AppState {
            key,
            bg: Some(BgMode::Smart),
            nt: Some(NtMode::On),
            hard_protected: false,
            bg_capability: CapabilityStatus::Supported,
            nt_capability: CapabilityStatus::Supported,
            system_class: SystemClass::User,
            system_inclusion_approved: false,
            scope_verified: true,
            shared_uid_peers: vec![],
        };
        let json = serde_json::to_string(&state).expect("serialize");
        let parsed: AppState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, state);
        assert_eq!(crate_version(), "0.1.0");
    }
}
