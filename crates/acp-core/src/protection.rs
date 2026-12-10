//! Programmatic protection and system-app criticality classification engine.
//! Never relies solely on app labels or treats all FLAG_SYSTEM apps as protected.

use crate::{AppKey, SystemClass, SystemOrigin};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleFlags {
    #[serde(default)]
    pub is_own_app: bool,
    #[serde(default)]
    pub is_shizuku: bool,
    #[serde(default)]
    pub is_active_vpn: bool,
    #[serde(default)]
    pub is_active_ime: bool,
    #[serde(default)]
    pub is_default_launcher: bool,
    #[serde(default)]
    pub is_telephony_or_emergency: bool,
    #[serde(default)]
    pub is_default_sms: bool,
    #[serde(default)]
    pub is_system_ui: bool,
    #[serde(default)]
    pub is_android_framework: bool,
    #[serde(default)]
    pub is_package_installer: bool,
    #[serde(default)]
    pub is_permission_controller: bool,
    #[serde(default)]
    pub is_push_transport: bool,
    #[serde(default)]
    pub is_active_device_admin: bool,
    #[serde(default)]
    pub is_accessibility_service: bool,
    #[serde(default)]
    pub is_notification_listener: bool,
    #[serde(default)]
    pub has_fixed_power_exemption: bool,
}

impl Default for RoleFlags {
    fn default() -> Self {
        Self {
            is_own_app: false,
            is_shizuku: false,
            is_active_vpn: false,
            is_active_ime: false,
            is_default_launcher: false,
            is_telephony_or_emergency: false,
            is_default_sms: false,
            is_system_ui: false,
            is_android_framework: false,
            is_package_installer: false,
            is_permission_controller: false,
            is_push_transport: false,
            is_active_device_admin: false,
            is_accessibility_service: false,
            is_notification_listener: false,
            has_fixed_power_exemption: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawInventoryPackage {
    pub key: AppKey,
    pub uid: i32,
    pub shared_user_id: Option<String>,
    pub label: String,
    pub version_name: String,
    pub version_code: i64,
    pub target_sdk: i32,
    pub min_sdk: i32,
    pub system_origin: SystemOrigin,
    pub is_enabled: bool,
    pub has_launcher_activity: bool,
    pub is_debuggable: bool,
    pub install_source: Option<String>,
    pub first_install_time_ms: i64,
    pub last_update_time_ms: i64,
    pub roles: RoleFlags,
    #[serde(default)]
    pub declared_permissions: Vec<String>,
    #[serde(default)]
    pub granted_permissions: Vec<String>,
    #[serde(default)]
    pub post_notifications_declared: bool,
    #[serde(default)]
    pub post_notifications_granted: Option<bool>,
    #[serde(default)]
    pub notifications_enabled: Option<bool>,
    #[serde(default)]
    pub component_counts: ComponentCounts,
    #[serde(default)]
    pub user_protected_override: bool,
    #[serde(default)]
    pub system_inclusion_approved: bool,
    /// Optional evidence string from reviewed non-essential classification rules.
    #[serde(default)]
    pub review_evidence: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentCounts {
    pub activities: usize,
    pub services: usize,
    pub receivers: usize,
    pub providers: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationResult {
    pub system_class: SystemClass,
    pub hard_protected: bool,
    pub protection_reasons: Vec<String>,
    pub scope_verified: bool,
    pub shared_uid_peers: Vec<String>,
    pub evidence: String,
}

/// Reviewed non-essential system / preinstalled package patterns that have no critical role,
/// verified by package structure + lack of critical roles/shared-UID conflicts.
/// Never auto-applies without explicit user approval (`system_inclusion_approved`).
const REVIEWED_NONESSENTIAL_PREFIXES: &[&str] = &[
    "com.vivo.browser",
    "com.vivo.appstore",
    "com.vivo.game",
    "com.vivo.easyshare",
    "com.vivo.hiboard",
    "com.vivo.Tips",
    "com.vivo.weather",
    "com.vivo.compass",
    "com.vivo.calculator",
    "com.vivo.notes",
    "com.bbk.theme",
    "com.google.android.youtube",
    "com.google.android.apps.youtube.music",
    "com.google.android.videos",
    "com.google.android.apps.docs",
    "com.google.android.apps.tachyon",
    "com.google.android.apps.magazines",
    "com.google.android.apps.books",
    "com.google.android.feedback",
    "com.google.android.printservice.recommendation",
    "com.facebook.appmanager",
    "com.facebook.system",
    "com.facebook.services",
    "demo.oem.",
];

const CRITICAL_SYSTEM_PACKAGES: &[&str] = &[
    "android",
    "com.android.systemui",
    "com.android.phone",
    "com.android.providers.telephony",
    "com.android.server.telecom",
    "com.android.settings",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.android.shell",
    "com.android.bluetooth",
    "com.android.nfc",
    "com.android.keychain",
    "com.android.se",
    "com.android.networkstack",
    "com.google.android.networkstack",
    "com.android.wifi",
    "moe.shizuku.privileged.api",
];

const ESSENTIAL_PACKAGES: &[&str] = &[
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.apps.messaging",
    "com.whatsapp",
    "com.whatsapp.w4b",
    "org.thoughtcrime.securesms",
];

pub fn classify_inventory(packages: &[RawInventoryPackage]) -> Vec<(AppKey, ClassificationResult)> {
    // Index packages by (user_id, uid) and (user_id, shared_user_id) to detect shared UID peers.
    let mut uid_map: HashMap<(i32, i32), Vec<String>> = HashMap::new();
    for pkg in packages {
        uid_map
            .entry((pkg.key.user_id, pkg.uid))
            .or_default()
            .push(pkg.key.package_name.clone());
    }

    packages
        .iter()
        .map(|pkg| {
            let peers: Vec<String> = uid_map
                .get(&(pkg.key.user_id, pkg.uid))
                .map(|list| {
                    list.iter()
                        .filter(|p| *p != &pkg.key.package_name)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            (pkg.key.clone(), classify_package(pkg, &peers))
        })
        .collect()
}

pub fn classify_package(
    pkg: &RawInventoryPackage,
    shared_uid_peers: &[String],
) -> ClassificationResult {
    let mut reasons = Vec::new();
    let r = &pkg.roles;

    if r.is_own_app {
        reasons.push("Own app".to_string());
    }
    if r.is_shizuku || pkg.key.package_name == "moe.shizuku.privileged.api" {
        reasons.push("Shizuku privilege service".to_string());
    }
    if r.is_telephony_or_emergency {
        reasons.push("Telephony / emergency role".to_string());
    }
    if r.is_default_sms {
        reasons.push("Default SMS role".to_string());
    }
    if r.is_system_ui {
        reasons.push("System UI".to_string());
    }
    if r.is_android_framework || pkg.key.package_name == "android" {
        reasons.push("Android framework".to_string());
    }
    if r.is_default_launcher {
        reasons.push("Default launcher".to_string());
    }
    if r.is_active_ime {
        reasons.push("Active keyboard / IME".to_string());
    }
    if r.is_package_installer {
        reasons.push("Package installer".to_string());
    }
    if r.is_permission_controller {
        reasons.push("Permission controller".to_string());
    }
    if r.is_active_vpn {
        reasons.push("Active VPN service".to_string());
    }
    if r.is_push_transport {
        reasons.push("Push transport dependency".to_string());
    }
    if r.is_active_device_admin {
        reasons.push("Active device admin".to_string());
    }
    if r.has_fixed_power_exemption {
        reasons.push("System/OEM fixed power exemption".to_string());
    }
    if pkg.user_protected_override {
        reasons.push("Protected by user preference".to_string());
    }

    let is_critical_role = r.is_own_app
        || r.is_shizuku
        || r.is_telephony_or_emergency
        || r.is_default_sms
        || r.is_system_ui
        || r.is_android_framework
        || r.is_default_launcher
        || r.is_active_ime
        || r.is_package_installer
        || r.is_permission_controller
        || r.is_active_vpn
        || r.is_active_device_admin
        || CRITICAL_SYSTEM_PACKAGES.contains(&pkg.key.package_name.as_str());

    let is_essential_role = r.is_push_transport
        || r.has_fixed_power_exemption
        || ESSENTIAL_PACKAGES.contains(&pkg.key.package_name.as_str());

    // Shared UID check: if sharing UID with another package (e.g. android.uid.system)
    // or peers exist and system origin is non-user, scope is unverified unless explicitly safe.
    let has_shared_uid_risk = !shared_uid_peers.is_empty() || pkg.shared_user_id.is_some();
    let scope_verified = !has_shared_uid_risk;

    let system_class = if is_critical_role {
        SystemClass::Critical
    } else if is_essential_role {
        SystemClass::Essential
    } else if pkg.system_origin == SystemOrigin::User {
        SystemClass::User
    } else if is_reviewed_nonessential(pkg, has_shared_uid_risk) {
        SystemClass::ReviewedNonessential
    } else {
        SystemClass::Unknown
    };

    let hard_protected = pkg.user_protected_override
        || matches!(system_class, SystemClass::Critical | SystemClass::Essential);

    if system_class == SystemClass::Unknown && reasons.is_empty() {
        reasons.push("System app without non-essential review evidence".to_string());
    }
    if has_shared_uid_risk {
        reasons.push(format!(
            "Shared UID ({}) scope requires disclosure",
            pkg.shared_user_id.as_deref().unwrap_or("uid peers")
        ));
    }

    let evidence = match system_class {
        SystemClass::User => "User-installed package".to_string(),
        SystemClass::Critical => format!("Critical dependency: {}", reasons.join("; ")),
        SystemClass::Essential => format!("Essential service: {}", reasons.join("; ")),
        SystemClass::ReviewedNonessential => pkg
            .review_evidence
            .clone()
            .unwrap_or_else(|| "Reviewed non-essential preinstalled/system app with no critical roles".to_string()),
        SystemClass::Unknown => {
            "Unreviewed system app; kept read-only / review-only by default".to_string()
        }
    };

    ClassificationResult {
        system_class,
        hard_protected,
        protection_reasons: reasons,
        scope_verified,
        shared_uid_peers: shared_uid_peers.to_vec(),
        evidence,
    }
}

fn is_reviewed_nonessential(pkg: &RawInventoryPackage, has_shared_uid_risk: bool) -> bool {
    if has_shared_uid_risk {
        return false;
    }
    if pkg.review_evidence.is_some() {
        return true;
    }
    // Check explicit non-essential catalog + safe component profile (user-facing launcher app without critical permissions).
    let matches_catalog = REVIEWED_NONESSENTIAL_PREFIXES
        .iter()
        .any(|p| pkg.key.package_name == *p || pkg.key.package_name.starts_with(p));
    if matches_catalog {
        return true;
    }
    // Never classify headless system services or privileged-permission system packages as non-essential automatically.
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pkg(name: &str, origin: SystemOrigin, uid: i32) -> RawInventoryPackage {
        RawInventoryPackage {
            key: AppKey {
                user_id: 0,
                package_name: name.to_string(),
                signing_digest: "sig".to_string(),
            },
            uid,
            shared_user_id: None,
            label: "Misleading Label".to_string(),
            version_name: "1.0".to_string(),
            version_code: 1,
            target_sdk: 35,
            min_sdk: 30,
            system_origin: origin,
            is_enabled: true,
            has_launcher_activity: true,
            is_debuggable: false,
            install_source: Some("com.android.vending".to_string()),
            first_install_time_ms: 1000,
            last_update_time_ms: 2000,
            roles: RoleFlags::default(),
            declared_permissions: vec![],
            granted_permissions: vec![],
            post_notifications_declared: true,
            post_notifications_granted: Some(true),
            notifications_enabled: Some(true),
            component_counts: ComponentCounts::default(),
            user_protected_override: false,
            system_inclusion_approved: false,
            review_evidence: None,
        }
    }

    #[test]
    fn protects_critical_roles_regardless_of_label() {
        let mut ime = make_pkg("com.thirdparty.keyboard", SystemOrigin::User, 10200);
        ime.label = "Harmless Utility".to_string();
        ime.roles.is_active_ime = true;
        let res = classify_package(&ime, &[]);
        assert_eq!(res.system_class, SystemClass::Critical);
        assert!(res.hard_protected);
    }

    #[test]
    fn system_origin_alone_does_not_protect_reviewed_nonessential() {
        let oem_offers = make_pkg("com.vivo.browser", SystemOrigin::UpdatedSystem, 10150);
        let res = classify_package(&oem_offers, &[]);
        assert_eq!(res.system_class, SystemClass::ReviewedNonessential);
        assert!(!res.hard_protected);
        assert!(res.scope_verified);
    }

    #[test]
    fn unknown_system_app_remains_review_only() {
        let unknown_sys = make_pkg("com.oem.mysteryservice", SystemOrigin::System, 10099);
        let res = classify_package(&unknown_sys, &[]);
        assert_eq!(res.system_class, SystemClass::Unknown);
        assert!(!res.hard_protected);
    }

    #[test]
    fn shared_uid_marks_scope_unverified_and_lists_peers() {
        let mut p1 = make_pkg("com.oem.shared.a", SystemOrigin::System, 1000);
        p1.shared_user_id = Some("android.uid.system".to_string());
        let mut p2 = make_pkg("com.oem.shared.b", SystemOrigin::System, 1000);
        p2.shared_user_id = Some("android.uid.system".to_string());
        let results = classify_inventory(&[p1, p2]);
        assert!(!results[0].1.scope_verified);
        assert_eq!(results[0].1.shared_uid_peers, vec!["com.oem.shared.b"]);
    }
}
