//! Inventory filtering, search, sorting, and explicit-scope bulk selection (F001-F005, F183).

use crate::{AppKey, BgMode, CapabilityStatus, NtMode, SystemClass, SystemOrigin};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AppFilterMode {
    All,
    User,
    System,
    NonEssentialSystem,
    Disabled,
    Hidden,
}

impl Default for AppFilterMode {
    fn default() -> Self {
        Self::All
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AppSortMode {
    NameAsc,
    NameDesc,
    LastUpdatedDesc,
    SystemClass,
}

impl Default for AppSortMode {
    fn default() -> Self {
        Self::NameAsc
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInventoryView {
    pub key: AppKey,
    pub uid: i32,
    pub label: String,
    pub version_name: String,
    pub version_code: i64,
    pub target_sdk: i32,
    pub system_origin: SystemOrigin,
    pub system_class: SystemClass,
    pub hard_protected: bool,
    pub protection_reasons: Vec<String>,
    pub scope_verified: bool,
    pub shared_uid_peers: Vec<String>,
    pub system_inclusion_approved: bool,
    pub is_enabled: bool,
    pub has_launcher_activity: bool,
    pub bg_mode: Option<BgMode>,
    pub nt_mode: Option<NtMode>,
    pub bg_capability: CapabilityStatus,
    pub nt_capability: CapabilityStatus,
    pub last_update_time_ms: i64,
    pub install_source: Option<String>,
    pub evidence: String,
}

impl AppInventoryView {
    pub fn is_eligible_for_bg(&self, allow_system_inclusion: bool) -> bool {
        if self.hard_protected
            || matches!(
                self.system_class,
                SystemClass::Critical | SystemClass::Essential | SystemClass::Unknown
            )
            || !self.scope_verified
            || self.bg_capability != CapabilityStatus::Supported
        {
            return false;
        }
        if self.system_class == SystemClass::ReviewedNonessential {
            return allow_system_inclusion || self.system_inclusion_approved;
        }
        true
    }

    pub fn is_eligible_for_nt(&self, allow_system_inclusion: bool) -> bool {
        if self.hard_protected
            || matches!(
                self.system_class,
                SystemClass::Critical | SystemClass::Essential | SystemClass::Unknown
            )
            || !self.scope_verified
            || self.nt_capability != CapabilityStatus::Supported
        {
            return false;
        }
        if self.system_class == SystemClass::ReviewedNonessential {
            return allow_system_inclusion || self.system_inclusion_approved;
        }
        true
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InventoryQuery {
    pub user_id: Option<i32>,
    pub filter: AppFilterMode,
    pub search: String,
    pub sort: AppSortMode,
}

pub fn query_inventory(items: &[AppInventoryView], q: &InventoryQuery) -> Vec<AppInventoryView> {
    let needle = q.search.trim().to_lowercase();
    let mut filtered: Vec<AppInventoryView> = items
        .iter()
        .filter(|app| {
            if let Some(uid) = q.user_id {
                if app.key.user_id != uid {
                    return false;
                }
            }
            let passes_filter = match q.filter {
                AppFilterMode::All => true,
                AppFilterMode::User => app.system_origin == SystemOrigin::User,
                AppFilterMode::System => {
                    matches!(
                        app.system_origin,
                        SystemOrigin::System | SystemOrigin::UpdatedSystem
                    )
                }
                AppFilterMode::NonEssentialSystem => {
                    matches!(
                        app.system_origin,
                        SystemOrigin::System | SystemOrigin::UpdatedSystem
                    ) && app.system_class == SystemClass::ReviewedNonessential
                }
                AppFilterMode::Disabled => !app.is_enabled,
                AppFilterMode::Hidden => !app.has_launcher_activity,
            };
            if !passes_filter {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            app.label.to_lowercase().contains(&needle)
                || app.key.package_name.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect();

    match q.sort {
        AppSortMode::NameAsc => filtered.sort_by(|a, b| {
            a.label
                .to_lowercase()
                .cmp(&b.label.to_lowercase())
                .then_with(|| a.key.package_name.cmp(&b.key.package_name))
        }),
        AppSortMode::NameDesc => filtered.sort_by(|a, b| {
            b.label
                .to_lowercase()
                .cmp(&a.label.to_lowercase())
                .then_with(|| b.key.package_name.cmp(&a.key.package_name))
        }),
        AppSortMode::LastUpdatedDesc => {
            filtered.sort_by(|a, b| b.last_update_time_ms.cmp(&a.last_update_time_ms))
        }
        AppSortMode::SystemClass => filtered.sort_by(|a, b| {
            format!("{:?}", a.system_class)
                .cmp(&format!("{:?}", b.system_class))
                .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
        }),
    }

    filtered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(pkg: &str, label: &str, origin: SystemOrigin, class: SystemClass, enabled: bool, launcher: bool) -> AppInventoryView {
        AppInventoryView {
            key: AppKey {
                user_id: 0,
                package_name: pkg.to_string(),
                signing_digest: "sig".to_string(),
            },
            uid: 10100,
            label: label.to_string(),
            version_name: "1.0".to_string(),
            version_code: 1,
            target_sdk: 35,
            system_origin: origin,
            system_class: class,
            hard_protected: matches!(class, SystemClass::Critical | SystemClass::Essential),
            protection_reasons: vec![],
            scope_verified: true,
            shared_uid_peers: vec![],
            system_inclusion_approved: false,
            is_enabled: enabled,
            has_launcher_activity: launcher,
            bg_mode: Some(BgMode::Smart),
            nt_mode: Some(NtMode::On),
            bg_capability: CapabilityStatus::Supported,
            nt_capability: CapabilityStatus::Supported,
            last_update_time_ms: 1000,
            install_source: None,
            evidence: String::new(),
        }
    }

    #[test]
    fn filters_user_system_nonessential_disabled_hidden_and_search() {
        let items = vec![
            item("com.user.a", "Alpha", SystemOrigin::User, SystemClass::User, true, true),
            item("com.sys.non", "OEM Browser", SystemOrigin::UpdatedSystem, SystemClass::ReviewedNonessential, true, true),
            item("com.sys.unk", "Mystery", SystemOrigin::System, SystemClass::Unknown, false, false),
        ];

        assert_eq!(query_inventory(&items, &InventoryQuery { filter: AppFilterMode::User, ..Default::default() }).len(), 1);
        assert_eq!(query_inventory(&items, &InventoryQuery { filter: AppFilterMode::System, ..Default::default() }).len(), 2);
        assert_eq!(query_inventory(&items, &InventoryQuery { filter: AppFilterMode::NonEssentialSystem, ..Default::default() }).len(), 1);
        assert_eq!(query_inventory(&items, &InventoryQuery { filter: AppFilterMode::Disabled, ..Default::default() }).len(), 1);
        assert_eq!(query_inventory(&items, &InventoryQuery { filter: AppFilterMode::Hidden, ..Default::default() }).len(), 1);
        assert_eq!(query_inventory(&items, &InventoryQuery { search: "browser".to_string(), ..Default::default() }).len(), 1);
    }
}
