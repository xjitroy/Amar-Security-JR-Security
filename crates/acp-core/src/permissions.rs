//! Runtime permission taxonomy, Fake Mode planning, and destructive app-manager guards (F059-F099).

use crate::{AppKey, SystemClass};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionCategory {
    Camera,
    Microphone,
    Contacts,
    Location,
    BackgroundLocation,
    CallLogs,
    Sms,
    Phone,
    Calendar,
    PhotosVideos,
    MusicAudio,
    NearbyDevices,
    PhysicalActivity,
    BodySensors,
    StorageLegacy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionEntry {
    pub permission: String,
    pub category: Option<PermissionCategory>,
    pub app_op_name: Option<String>,
    pub is_declared: bool,
    pub is_granted: bool,
    pub is_runtime: bool,
    pub is_fixed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PermissionWriteAction {
    Grant,
    Revoke,
    FakeMode, // Grant runtime permission + set AppOp ignore
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionWritePlan {
    pub allowed: bool,
    pub reason: Option<String>,
    pub requires_grant_and_appop_ignore: bool,
}

pub fn classify_permission_category(perm: &str) -> (Option<PermissionCategory>, Option<&'static str>) {
    match perm {
        "android.permission.CAMERA" => (Some(PermissionCategory::Camera), Some("CAMERA")),
        "android.permission.RECORD_AUDIO" => (Some(PermissionCategory::Microphone), Some("RECORD_AUDIO")),
        "android.permission.READ_CONTACTS" | "android.permission.WRITE_CONTACTS" => {
            (Some(PermissionCategory::Contacts), Some("READ_CONTACTS"))
        }
        "android.permission.ACCESS_FINE_LOCATION" | "android.permission.ACCESS_COARSE_LOCATION" => {
            (Some(PermissionCategory::Location), Some("COARSE_LOCATION"))
        }
        "android.permission.ACCESS_BACKGROUND_LOCATION" => (
            Some(PermissionCategory::BackgroundLocation),
            Some("FINE_LOCATION"),
        ),
        "android.permission.READ_CALL_LOG" | "android.permission.WRITE_CALL_LOG" => {
            (Some(PermissionCategory::CallLogs), Some("READ_CALL_LOG"))
        }
        "android.permission.READ_SMS" | "android.permission.RECEIVE_SMS" | "android.permission.SEND_SMS" => {
            (Some(PermissionCategory::Sms), Some("READ_SMS"))
        }
        "android.permission.READ_PHONE_STATE" | "android.permission.CALL_PHONE" => {
            (Some(PermissionCategory::Phone), Some("READ_PHONE_STATE"))
        }
        "android.permission.READ_CALENDAR" | "android.permission.WRITE_CALENDAR" => {
            (Some(PermissionCategory::Calendar), Some("READ_CALENDAR"))
        }
        "android.permission.READ_MEDIA_IMAGES" | "android.permission.READ_MEDIA_VIDEO" => {
            (Some(PermissionCategory::PhotosVideos), Some("READ_MEDIA_IMAGES"))
        }
        "android.permission.READ_MEDIA_AUDIO" => {
            (Some(PermissionCategory::MusicAudio), Some("READ_MEDIA_AUDIO"))
        }
        "android.permission.BLUETOOTH_CONNECT"
        | "android.permission.BLUETOOTH_SCAN"
        | "android.permission.NEARBY_WIFI_DEVICES" => {
            (Some(PermissionCategory::NearbyDevices), Some("BLUETOOTH_SCAN"))
        }
        "android.permission.ACTIVITY_RECOGNITION" => {
            (Some(PermissionCategory::PhysicalActivity), Some("ACTIVITY_RECOGNITION"))
        }
        "android.permission.BODY_SENSORS" => {
            (Some(PermissionCategory::BodySensors), Some("BODY_SENSORS"))
        }
        "android.permission.READ_EXTERNAL_STORAGE" | "android.permission.WRITE_EXTERNAL_STORAGE" => {
            (Some(PermissionCategory::StorageLegacy), Some("READ_EXTERNAL_STORAGE"))
        }
        _ => (None, None),
    }
}

pub fn evaluate_permission_action(
    hard_protected: bool,
    system_class: SystemClass,
    entry: &PermissionEntry,
    action: PermissionWriteAction,
) -> PermissionWritePlan {
    if hard_protected || matches!(system_class, SystemClass::Critical | SystemClass::Essential) {
        return PermissionWritePlan {
            allowed: false,
            reason: Some("Protected app: runtime permissions cannot be modified".to_string()),
            requires_grant_and_appop_ignore: false,
        };
    }
    if !entry.is_declared || !entry.is_runtime {
        return PermissionWritePlan {
            allowed: false,
            reason: Some("Permission is not a declared changeable runtime permission".to_string()),
            requires_grant_and_appop_ignore: false,
        };
    }
    if entry.is_fixed {
        return PermissionWritePlan {
            allowed: false,
            reason: Some("System or policy fixed permission; cannot be modified".to_string()),
            requires_grant_and_appop_ignore: false,
        };
    }
    if action == PermissionWriteAction::FakeMode && entry.app_op_name.is_none() {
        return PermissionWritePlan {
            allowed: false,
            reason: Some("Fake mode requires a mapped AppOp operation".to_string()),
            requires_grant_and_appop_ignore: false,
        };
    }
    PermissionWritePlan {
        allowed: true,
        reason: None,
        requires_grant_and_appop_ignore: action == PermissionWriteAction::FakeMode,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AppManagerAction {
    ForceStop,
    DisableUser,
    Enable,
    UninstallUser,
    InstallExistingUser,
    ClearData,
    ClearCacheOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestructiveActionCheck {
    pub key: AppKey,
    pub action: AppManagerAction,
    pub allowed: bool,
    pub is_destructive: bool,
    pub requires_separate_confirmation: bool,
    pub confirmation_phrase: Option<String>,
    pub block_reason: Option<String>,
}

pub fn check_app_manager_action(
    key: AppKey,
    action: AppManagerAction,
    hard_protected: bool,
    system_class: SystemClass,
    is_system_app: bool,
) -> DestructiveActionCheck {
    if action == AppManagerAction::ClearCacheOnly {
        return DestructiveActionCheck {
            key,
            action,
            allowed: false,
            is_destructive: false,
            requires_separate_confirmation: false,
            confirmation_phrase: None,
            block_reason: Some(
                "Cache-only clearing for third-party apps is unsupported without root on Android 11+; never simulates with Clear Data".to_string(),
            ),
        };
    }

    if hard_protected || matches!(system_class, SystemClass::Critical | SystemClass::Essential | SystemClass::Unknown) {
        return DestructiveActionCheck {
            key,
            action,
            allowed: false,
            is_destructive: false,
            requires_separate_confirmation: false,
            confirmation_phrase: None,
            block_reason: Some("Protected or unreviewed system target cannot be stopped/disabled/uninstalled/cleared".to_string()),
        };
    }

    let (is_destructive, phrase) = match action {
        AppManagerAction::UninstallUser => (
            true,
            Some(if is_system_app {
                "Uninstall for current user (system APK remains on partition; private data deleted)"
            } else {
                "Uninstall app for current user (cannot restore private app data)"
            }
            .to_string()),
        ),
        AppManagerAction::ClearData => (
            true,
            Some("Permanently clear all app data (irreversible; no undo)".to_string()),
        ),
        AppManagerAction::DisableUser => (
            true,
            Some("Disable app for current user (restorable via Enable)".to_string()),
        ),
        AppManagerAction::ForceStop => (
            false,
            Some("Force-stop process (notifications and alarms stop until relaunch)".to_string()),
        ),
        AppManagerAction::Enable | AppManagerAction::InstallExistingUser => (false, None),
        AppManagerAction::ClearCacheOnly => unreachable!(),
    };

    DestructiveActionCheck {
        key,
        action,
        allowed: true,
        is_destructive,
        requires_separate_confirmation: is_destructive,
        confirmation_phrase: phrase,
        block_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_mode_requires_changeable_runtime_perm_and_mapped_appop() {
        let cam = PermissionEntry {
            permission: "android.permission.CAMERA".into(),
            category: Some(PermissionCategory::Camera),
            app_op_name: Some("CAMERA".into()),
            is_declared: true,
            is_granted: false,
            is_runtime: true,
            is_fixed: false,
        };
        let plan = evaluate_permission_action(false, SystemClass::User, &cam, PermissionWriteAction::FakeMode);
        assert!(plan.allowed);
        assert!(plan.requires_grant_and_appop_ignore);

        let fixed = PermissionEntry { is_fixed: true, ..cam };
        assert!(!evaluate_permission_action(false, SystemClass::User, &fixed, PermissionWriteAction::Revoke).allowed);
    }

    #[test]
    fn cache_only_clear_is_honestly_unsupported_and_clear_data_requires_separate_confirm() {
        let key = AppKey { user_id: 0, package_name: "com.example.app".into(), signing_digest: "s".into() };
        let cache = check_app_manager_action(key.clone(), AppManagerAction::ClearCacheOnly, false, SystemClass::User, false);
        assert!(!cache.allowed);

        let clear = check_app_manager_action(key, AppManagerAction::ClearData, false, SystemClass::User, false);
        assert!(clear.allowed);
        assert!(clear.is_destructive);
        assert!(clear.requires_separate_confirmation);
    }
}
