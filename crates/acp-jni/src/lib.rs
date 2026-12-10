//! Coarse-grained JNI bridge for App Control Pro.
//! Wraps every boundary call in `catch_unwind` so Rust panics never unwind across FFI.

use acp_backup::{
    diff_snapshots, export_redacted_bundle, verify_and_import_bundle, ConfigSnapshot,
    SnapshotAppPolicy,
};
use acp_core::automation::{
    evaluate_automation_rules, AutomationContext, AutomationRule,
};
use acp_core::inventory::{query_inventory, AppInventoryView, InventoryQuery};
use acp_core::permissions::{
    check_app_manager_action, classify_permission_category, evaluate_permission_action,
    AppManagerAction, PermissionEntry, PermissionWriteAction,
};
use acp_core::planner::PolicyPlanner;
use acp_core::protection::{classify_inventory, RawInventoryPackage};
use acp_core::transaction::{
    build_undo_plan, categorize_readback, new_journal_items, ChangeOutcome, RollbackStatus,
    TransactionJournal, TransactionStatus,
};
use acp_core::{
    AppKey, AppState, BgMode, CapabilityRecord, CapabilityStatus, DesiredPolicy, NtMode,
    PolicyChange,
};
use acp_db::AcpDatabase;
use acp_geoip::GeoIpDb;
use acp_offline::{OfflineEngine, ScanTarget};
use acp_net::engine::{start_vpn_engine, LookupUidFn, ProtectSocketFn, VpnEngineHandle, VpnRuntimeStats};
use acp_net::firewall::DestinationPolicy;
use acp_net::{AttributionConfidence, EgressConfig, FirewallRule};
use acp_power::dumpsys::{
    parse_alarm_counts, parse_batterystats_estimates, parse_jobscheduler_counts,
    parse_meminfo_rss_kb, AppPowerSample, PowerDiagnosticsReport,
};
use acp_power::{
    compare_idle_windows, plan_power_saver, IdleWindowSample, PowerCandidateInput,
    PowerProfileConfig,
};
use acp_security::apk::{inspect_apk_file, ApkSplitInfo};
use acp_security::scanner::{
    run_security_scan, validate_threat_list_bundle, DeviceSecurityInput, SecurityScanAppInput,
    SecurityScanReport, ThreatListBundle,
};
use acp_shell::batch3::{
    build_clear_data_op, build_force_stop_op, build_install_existing_op,
    build_permission_grant_op, build_set_data_saver_whitelist_op, build_set_enabled_op,
    build_set_netpolicy_metered_op, build_uninstall_user_op, parse_all_appops,
};
use acp_shell::ops::{
    build_background_mode_ops, build_notification_ops, probe_deviceidle_whitelist, read_appops,
    read_standby_bucket, set_appop_mode,
};
use acp_shell::parser::derive_bg_state;
use acp_shell::ShellCommandSpec;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, OnceLock};

static DB_PATH: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static VPN_HANDLE: OnceLock<Mutex<Option<Arc<VpnEngineHandle>>>> = OnceLock::new();
static GEOIP_DB: OnceLock<Mutex<Option<Arc<GeoIpDb>>>> = OnceLock::new();
static OFFLINE_ENGINE: OnceLock<Mutex<Option<Arc<OfflineEngine>>>> = OnceLock::new();

fn offline_store() -> &'static Mutex<Option<Arc<OfflineEngine>>> {
    OFFLINE_ENGINE.get_or_init(|| Mutex::new(None))
}

fn geoip_store() -> &'static Mutex<Option<Arc<GeoIpDb>>> {
    GEOIP_DB.get_or_init(|| Mutex::new(None))
}

fn vpn_handle_store() -> &'static Mutex<Option<Arc<VpnEngineHandle>>> {
    VPN_HANDLE.get_or_init(|| Mutex::new(None))
}

fn db_path_store() -> &'static Mutex<Option<String>> {
    DB_PATH.get_or_init(|| Mutex::new(None))
}

fn open_db() -> Result<AcpDatabase, String> {
    let guard = db_path_store().lock().map_err(|e| e.to_string())?;
    match guard.as_deref() {
        Some(":memory:") | None => AcpDatabase::open_in_memory().map_err(|e| e.to_string()),
        Some(path) => AcpDatabase::open_path(path).map_err(|e| e.to_string()),
    }
}

#[derive(Debug, Serialize)]
pub struct CrateVersions {
    pub core: &'static str,
    pub shell: &'static str,
    pub db: &'static str,
    pub net: &'static str,
    pub security: &'static str,
    pub power: &'static str,
    pub backup: &'static str,
    pub geoip: &'static str,
    pub offline: &'static str,
    pub jni: &'static str,
}

#[derive(Debug, Serialize)]
pub struct JniEnvelope<T: Serialize> {
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

fn ok_json<T: Serialize>(data: T) -> String {
    serde_json::to_string(&JniEnvelope {
        ok: true,
        data: Some(data),
        error: None,
    })
    .unwrap_or_else(|e| err_json(e.to_string()))
}

fn err_json(msg: impl Into<String>) -> String {
    serde_json::to_string(&JniEnvelope::<serde_json::Value> {
        ok: false,
        data: None,
        error: Some(msg.into()),
    })
    .unwrap_or_else(|_| r#"{"ok":false,"data":null,"error":"serialization error"}"#.to_string())
}

pub fn smoke_test_payload() -> String {
    let db_ok = AcpDatabase::open_in_memory()
        .and_then(|db| db.schema_version())
        .is_ok();
    if db_ok {
        ok_json(CrateVersions {
            core: acp_core::crate_version(),
            shell: acp_shell::crate_version(),
            db: acp_db::crate_version(),
            net: acp_net::crate_version(),
            security: acp_security::crate_version(),
            power: acp_power::crate_version(),
            backup: acp_backup::crate_version(),
            geoip: acp_geoip::crate_version(),
            offline: acp_offline::crate_version(),
            jni: env!("CARGO_PKG_VERSION"),
        })
    } else {
        err_json("SQLite in-memory initialization failed")
    }
}

pub fn init_db_core(db_path: &str) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        {
            let mut guard = db_path_store().lock().map_err(|e| e.to_string())?;
            *guard = Some(db_path.to_string());
        }
        let db = open_db()?;
        let interrupted = db.mark_interrupted_journals().map_err(|e| e.to_string())?;
        let version = db.schema_version().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "schemaVersion": version,
            "interruptedJournals": interrupted
        }))
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct ObservedAppStates {
    pub package_name: String,
    pub bg: Option<BgMode>,
    pub nt: Option<NtMode>,
    pub bg_capability: CapabilityStatus,
    pub nt_capability: CapabilityStatus,
}

#[derive(Debug, Deserialize)]
pub struct ClassifyInventoryRequest {
    pub user_id: i32,
    pub now_ms: i64,
    pub packages: Vec<RawInventoryPackage>,
    #[serde(default)]
    pub observed_states: Vec<ObservedAppStates>,
}

pub fn classify_and_store_inventory_core(json: &str) -> String {
    let result = (|| -> Result<Vec<AppInventoryView>, String> {
        let req: ClassifyInventoryRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut db = open_db()?;
        let obs_map: HashMap<String, &ObservedAppStates> = req
            .observed_states
            .iter()
            .map(|o| (o.package_name.clone(), o))
            .collect();

        // Merge stored user overrides before classification
        let mut enriched = req.packages;
        for pkg in &mut enriched {
            if let Ok((user_prot, sys_approved)) = db.get_user_override(&pkg.key) {
                pkg.user_protected_override = pkg.user_protected_override || user_prot;
                pkg.system_inclusion_approved = pkg.system_inclusion_approved || sys_approved;
            }
        }

        let classified = classify_inventory(&enriched);
        let mut views = Vec::with_capacity(enriched.len());
        for (pkg, (_key, cls)) in enriched.into_iter().zip(classified.into_iter()) {
            let obs = obs_map.get(&pkg.key.package_name);
            let fallback_nt = if let Some(enabled) = pkg.notifications_enabled {
                if let Some(granted) = pkg.post_notifications_granted {
                    Some(if enabled && granted { NtMode::On } else { NtMode::Off })
                } else {
                    Some(if enabled { NtMode::On } else { NtMode::Off })
                }
            } else {
                None
            };
            let fallback_nt_cap = if pkg.post_notifications_declared {
                CapabilityStatus::Supported
            } else {
                CapabilityStatus::Unsupported
            };

            views.push(AppInventoryView {
                key: pkg.key,
                uid: pkg.uid,
                label: pkg.label,
                version_name: pkg.version_name,
                version_code: pkg.version_code,
                target_sdk: pkg.target_sdk,
                system_origin: pkg.system_origin,
                system_class: cls.system_class,
                hard_protected: cls.hard_protected,
                protection_reasons: cls.protection_reasons,
                scope_verified: cls.scope_verified,
                shared_uid_peers: cls.shared_uid_peers,
                system_inclusion_approved: pkg.system_inclusion_approved,
                is_enabled: pkg.is_enabled,
                has_launcher_activity: pkg.has_launcher_activity,
                bg_mode: obs.and_then(|o| o.bg),
                nt_mode: obs.and_then(|o| o.nt).or(fallback_nt),
                bg_capability: obs
                    .map(|o| o.bg_capability)
                    .unwrap_or(CapabilityStatus::Untested),
                nt_capability: obs.map(|o| o.nt_capability).unwrap_or(fallback_nt_cap),
                last_update_time_ms: pkg.last_update_time_ms,
                install_source: pkg.install_source,
                evidence: cls.evidence,
            });
        }

        db.replace_inventory(req.user_id, &views, req.now_ms)
            .map_err(|e| e.to_string())?;
        Ok(views)
    })();

    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn query_inventory_core(json: &str) -> String {
    let result = (|| -> Result<Vec<AppInventoryView>, String> {
        let q: InventoryQuery = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        let items = db
            .load_inventory(q.user_id.unwrap_or(0))
            .map_err(|e| e.to_string())?;
        Ok(query_inventory(&items, &q))
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct DesiredEntry {
    pub key: AppKey,
    pub desired: DesiredPolicy,
}

#[derive(Debug, Deserialize)]
pub struct PlanPolicyRequest {
    pub current_user: i32,
    pub states: Vec<AppState>,
    pub desired: Vec<DesiredEntry>,
}

pub fn plan_policy_core(json: &str) -> String {
    let result = (|| -> Result<acp_core::PolicyPlan, String> {
        let req: PlanPolicyRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let desired_map: HashMap<AppKey, DesiredPolicy> =
            req.desired.into_iter().map(|d| (d.key, d.desired)).collect();
        Ok(PolicyPlanner::preview(
            &req.states,
            &desired_map,
            req.current_user,
        ))
    })();
    match result {
        Ok(plan) => ok_json(plan),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct BeginTransactionRequest {
    pub plan_id: String,
    pub scope_label: String,
    pub created_at_ms: i64,
    pub approved_at_ms: i64,
    pub system_inclusion_approved: bool,
    pub changes: Vec<PolicyChange>,
}

pub fn begin_transaction_core(json: &str) -> String {
    let result = (|| -> Result<TransactionJournal, String> {
        let req: BeginTransactionRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut db = open_db()?;
        let items = new_journal_items(&req.plan_id, &req.changes);
        let journal = TransactionJournal {
            plan_id: req.plan_id,
            scope_label: req.scope_label,
            status: TransactionStatus::Executing,
            created_at_ms: req.created_at_ms,
            approved_at_ms: Some(req.approved_at_ms),
            completed_at_ms: None,
            system_inclusion_approved: req.system_inclusion_approved,
            items,
        };
        db.insert_journal(&journal).map_err(|e| e.to_string())?;
        Ok(journal)
    })();
    match result {
        Ok(j) => ok_json(j),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BuildShellOpRequest {
    ProbeCapabilities {
        user_id: i32,
        sample_package: String,
    },
    ReadBgState {
        package_name: String,
        user_id: i32,
    },
    ApplyBgMode {
        package_name: String,
        user_id: i32,
        target: BgMode,
    },
    ApplyNtMode {
        package_name: String,
        user_id: i32,
        target: NtMode,
        sdk_int: i32,
        post_notifications_declared: bool,
    },
}

pub fn build_shell_op_core(json: &str) -> String {
    let result = (|| -> Result<Vec<ShellCommandSpec>, String> {
        let req: BuildShellOpRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        match req {
            BuildShellOpRequest::ProbeCapabilities {
                user_id,
                sample_package,
            } => Ok(vec![
                probe_deviceidle_whitelist(),
                read_appops(&sample_package, user_id).map_err(|e| e.to_string())?,
                read_standby_bucket(&sample_package, user_id).map_err(|e| e.to_string())?,
            ]),
            BuildShellOpRequest::ReadBgState {
                package_name,
                user_id,
            } => Ok(vec![
                read_appops(&package_name, user_id).map_err(|e| e.to_string())?,
                probe_deviceidle_whitelist(),
                read_standby_bucket(&package_name, user_id).map_err(|e| e.to_string())?,
            ]),
            BuildShellOpRequest::ApplyBgMode {
                package_name,
                user_id,
                target,
            } => build_background_mode_ops(&package_name, user_id, target)
                .map_err(|e| e.to_string()),
            BuildShellOpRequest::ApplyNtMode {
                package_name,
                user_id,
                target,
                sdk_int,
                post_notifications_declared,
            } => build_notification_ops(
                &package_name,
                user_id,
                target,
                sdk_int,
                post_notifications_declared,
            )
            .map_err(|e| e.to_string()),
        }
    })();
    match result {
        Ok(specs) => ok_json(specs),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct ParseBgReadbackRequest {
    pub package_name: String,
    pub appops_stdout: Option<String>,
    pub whitelist_stdout: Option<String>,
    pub bucket_stdout: Option<String>,
}

pub fn parse_bg_readback_core(json: &str) -> String {
    let result = (|| -> Result<acp_shell::parser::ParsedBgState, String> {
        let req: ParseBgReadbackRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        Ok(derive_bg_state(
            req.appops_stdout.as_deref(),
            req.whitelist_stdout.as_deref(),
            req.bucket_stdout.as_deref(),
            &req.package_name,
        ))
    })();
    match result {
        Ok(parsed) => ok_json(parsed),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct RecordItemRequest {
    pub plan_id: String,
    pub key: AppKey,
    pub field: String,
    pub intended: String,
    pub observed: Option<String>,
    pub exec_ok: bool,
    pub error_code: Option<String>,
    pub rollback_status: Option<RollbackStatus>,
}

pub fn record_transaction_item_core(json: &str) -> String {
    let result = (|| -> Result<ChangeOutcome, String> {
        let req: RecordItemRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let outcome = categorize_readback(&req.intended, req.observed.as_deref(), req.exec_ok);
        let db = open_db()?;
        db.update_journal_item(
            &req.plan_id,
            &req.key,
            &req.field,
            req.observed.as_deref(),
            outcome,
            req.error_code.as_deref(),
            req.rollback_status,
        )
        .map_err(|e| e.to_string())?;
        Ok(outcome)
    })();
    match result {
        Ok(o) => ok_json(o),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct FinishTransactionRequest {
    pub plan_id: String,
    pub status: TransactionStatus,
    pub completed_at_ms: i64,
}

pub fn finish_transaction_core(json: &str) -> String {
    let result = (|| -> Result<(), String> {
        let req: FinishTransactionRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        db.finish_journal(&req.plan_id, req.status, req.completed_at_ms)
            .map_err(|e| e.to_string())
    })();
    match result {
        Ok(()) => ok_json(true),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct CurrentFieldState {
    pub key: AppKey,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct PlanUndoRequest {
    pub plan_id: String,
    pub current_states: Vec<CurrentFieldState>,
    pub allow_overwrite_on_drift: bool,
}

pub fn plan_undo_core(json: &str) -> String {
    let result = (|| -> Result<acp_core::transaction::UndoPlan, String> {
        let req: PlanUndoRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        let journal = db
            .load_journal(&req.plan_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("journal not found: {}", req.plan_id))?;
        let current_map: HashMap<(AppKey, String), String> = req
            .current_states
            .into_iter()
            .map(|c| ((c.key, c.field), c.value))
            .collect();
        Ok(build_undo_plan(
            &journal,
            &current_map,
            req.allow_overwrite_on_drift,
        ))
    })();
    match result {
        Ok(plan) => ok_json(plan),
        Err(e) => err_json(e),
    }
}

pub fn list_journals_core(limit: usize) -> String {
    let result = (|| -> Result<Vec<TransactionJournal>, String> {
        let db = open_db()?;
        db.list_journals(limit).map_err(|e| e.to_string())
    })();
    match result {
        Ok(list) => ok_json(list),
        Err(e) => err_json(e),
    }
}

pub fn save_capabilities_core(json: &str) -> String {
    let result = (|| -> Result<usize, String> {
        let caps: Vec<CapabilityRecord> =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let count = caps.len();
        let mut db = open_db()?;
        db.save_capabilities(&caps).map_err(|e| e.to_string())?;
        Ok(count)
    })();
    match result {
        Ok(n) => ok_json(n),
        Err(e) => err_json(e),
    }
}

pub fn get_capabilities_core(device_fingerprint: &str, user_id: i32) -> String {
    let result = (|| -> Result<Vec<CapabilityRecord>, String> {
        let db = open_db()?;
        db.load_capabilities(device_fingerprint, user_id)
            .map_err(|e| e.to_string())
    })();
    match result {
        Ok(caps) => ok_json(caps),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct SetUserOverrideRequest {
    pub key: AppKey,
    pub user_protected: bool,
    pub system_inclusion_approved: bool,
    pub now_ms: i64,
}

pub fn set_user_override_core(json: &str) -> String {
    let result = (|| -> Result<bool, String> {
        let req: SetUserOverrideRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        db.upsert_user_override(
            &req.key,
            req.user_protected,
            req.system_inclusion_approved,
            req.now_ms,
        )
        .map_err(|e| e.to_string())?;
        Ok(true)
    })();
    match result {
        Ok(b) => ok_json(b),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct PlanPowerSaverRequest {
    pub profile: PowerProfileConfig,
    pub candidates: Vec<PowerCandidateInput>,
    pub current_user: i32,
    pub is_charging: bool,
    pub temp_tenths_c: Option<i32>,
    pub battery_pct: Option<u8>,
}

pub fn plan_power_saver_core(json: &str) -> String {
    let result = (|| -> Result<acp_power::PowerSaverPlanResult, String> {
        let req: PlanPowerSaverRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        Ok(plan_power_saver(
            &req.profile,
            &req.candidates,
            req.current_user,
            req.is_charging,
            req.temp_tenths_c,
            req.battery_pct,
        ))
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct ParsePowerDiagnosticsRequest {
    pub batterystats_stdout: Option<String>,
    pub jobscheduler_stdout: Option<String>,
    pub alarm_stdout: Option<String>,
    pub meminfo_stdout: Option<String>,
    pub uid_to_package: Vec<(i32, String)>,
    pub observed_at_ms: i64,
}

pub fn parse_power_diagnostics_core(json: &str) -> String {
    let result = (|| -> Result<PowerDiagnosticsReport, String> {
        let req: ParsePowerDiagnosticsRequest =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mah_map = req
            .batterystats_stdout
            .as_deref()
            .map(parse_batterystats_estimates)
            .unwrap_or_default();
        let jobs_map = req
            .jobscheduler_stdout
            .as_deref()
            .map(parse_jobscheduler_counts)
            .unwrap_or_default();
        let alarms_map = req
            .alarm_stdout
            .as_deref()
            .map(parse_alarm_counts)
            .unwrap_or_default();
        let mem_map = req
            .meminfo_stdout
            .as_deref()
            .map(parse_meminfo_rss_kb)
            .unwrap_or_default();

        let mut samples: Vec<AppPowerSample> = req
            .uid_to_package
            .into_iter()
            .map(|(uid, pkg)| AppPowerSample {
                estimated_mah: mah_map.get(&uid).copied(),
                uid: Some(uid),
                scheduled_jobs: jobs_map.get(&pkg).copied().unwrap_or(0),
                wakeup_alarms: alarms_map.get(&pkg).copied().unwrap_or(0),
                rss_kb: mem_map.get(&pkg).copied(),
                package_name: pkg,
                cpu_time_ms: None,
                wakelock_ms: None,
                standby_bucket: None,
                active_services: 0,
                source: "dumpsys (OS estimates, not sensor power)".to_string(),
            })
            .collect();
        samples.sort_by(|a, b| {
            b.estimated_mah
                .unwrap_or(-1.0)
                .partial_cmp(&a.estimated_mah.unwrap_or(-1.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        samples.truncate(60);

        if let Ok(mut db) = open_db() {
            let _ = db.insert_power_samples(&samples, req.observed_at_ms);
        }

        Ok(PowerDiagnosticsReport {
            samples,
            screen_on_time_ms: None,
            measurement_window: "Since last charge / dumpsys window".to_string(),
            source_note: "BatteryStats provides estimated consumption, not direct hardware sensor power.".to_string(),
            observed_at_ms: req.observed_at_ms,
        })
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct CompareIdleRequest {
    pub baseline: IdleWindowSample,
    pub current: IdleWindowSample,
}

pub fn compare_idle_windows_core(json: &str) -> String {
    let result = (|| -> Result<acp_power::IdleComparison, String> {
        let req: CompareIdleRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        Ok(compare_idle_windows(&req.baseline, &req.current))
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

pub fn save_power_profile_core(json: &str, updated_at_ms: i64) -> String {
    let result = (|| -> Result<bool, String> {
        let profile: PowerProfileConfig =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        db.save_power_profile(&profile, updated_at_ms)
            .map_err(|e| e.to_string())?;
        Ok(true)
    })();
    match result {
        Ok(b) => ok_json(b),
        Err(e) => err_json(e),
    }
}

pub fn list_power_profiles_core() -> String {
    let result = (|| -> Result<Vec<PowerProfileConfig>, String> {
        let db = open_db()?;
        db.list_power_profiles().map_err(|e| e.to_string())
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct PlanPermissionRequest {
    pub package_name: String,
    pub user_id: i32,
    pub hard_protected: bool,
    pub system_class: acp_core::SystemClass,
    pub entry: PermissionEntry,
    pub action: PermissionWriteAction,
}

pub fn plan_permission_action_core(json: &str) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let req: PlanPermissionRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut entry = req.entry;
        if entry.category.is_none() || entry.app_op_name.is_none() {
            let (cat, op) = classify_permission_category(&entry.permission);
            if entry.category.is_none() {
                entry.category = cat;
            }
            if entry.app_op_name.is_none() {
                entry.app_op_name = op.map(str::to_string);
            }
        }
        let plan = evaluate_permission_action(req.hard_protected, req.system_class, &entry, req.action);
        let mut specs = Vec::new();
        if plan.allowed {
            match req.action {
                PermissionWriteAction::Grant => {
                    specs.push(
                        build_permission_grant_op(&req.package_name, req.user_id, &entry.permission, true)
                            .map_err(|e| e.to_string())?,
                    );
                }
                PermissionWriteAction::Revoke => {
                    specs.push(
                        build_permission_grant_op(&req.package_name, req.user_id, &entry.permission, false)
                            .map_err(|e| e.to_string())?,
                    );
                }
                PermissionWriteAction::FakeMode => {
                    specs.push(
                        build_permission_grant_op(&req.package_name, req.user_id, &entry.permission, true)
                            .map_err(|e| e.to_string())?,
                    );
                    if let Some(op) = &entry.app_op_name {
                        specs.push(
                            set_appop_mode(&req.package_name, req.user_id, op, "ignore")
                                .map_err(|e| e.to_string())?,
                        );
                    }
                }
            }
        }
        Ok(serde_json::json!({ "plan": plan, "specs": specs }))
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct AppManagerActionRequest {
    pub key: AppKey,
    pub action: AppManagerAction,
    pub hard_protected: bool,
    pub system_class: acp_core::SystemClass,
    pub is_system_app: bool,
}

pub fn plan_app_manager_action_core(json: &str) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let req: AppManagerActionRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let check = check_app_manager_action(
            req.key.clone(),
            req.action,
            req.hard_protected,
            req.system_class,
            req.is_system_app,
        );
        let spec = if check.allowed {
            match req.action {
                AppManagerAction::ForceStop => {
                    Some(build_force_stop_op(&req.key.package_name, req.key.user_id).map_err(|e| e.to_string())?)
                }
                AppManagerAction::DisableUser => {
                    Some(build_set_enabled_op(&req.key.package_name, req.key.user_id, false).map_err(|e| e.to_string())?)
                }
                AppManagerAction::Enable => {
                    Some(build_set_enabled_op(&req.key.package_name, req.key.user_id, true).map_err(|e| e.to_string())?)
                }
                AppManagerAction::UninstallUser => {
                    Some(build_uninstall_user_op(&req.key.package_name, req.key.user_id).map_err(|e| e.to_string())?)
                }
                AppManagerAction::InstallExistingUser => {
                    Some(build_install_existing_op(&req.key.package_name, req.key.user_id).map_err(|e| e.to_string())?)
                }
                AppManagerAction::ClearData => {
                    Some(build_clear_data_op(&req.key.package_name, req.key.user_id).map_err(|e| e.to_string())?)
                }
                AppManagerAction::ClearCacheOnly => None,
            }
        } else {
            None
        };
        Ok(serde_json::json!({ "check": check, "spec": spec }))
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn inspect_apk_files_core(json: &str) -> String {
    let result = (|| -> Result<Vec<ApkSplitInfo>, String> {
        let paths: Vec<String> = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            out.push(inspect_apk_file(&p).map_err(|e| e.to_string())?);
        }
        Ok(out)
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct NetPolicyOpRequest {
    pub uid: i32,
    pub kind: String,
    pub enable: bool,
}

pub fn build_netpolicy_op_core(json: &str) -> String {
    let result = (|| -> Result<ShellCommandSpec, String> {
        let req: NetPolicyOpRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        match req.kind.as_str() {
            "METERED_RESTRICT" => build_set_netpolicy_metered_op(req.uid, req.enable),
            "DATA_SAVER_WHITELIST" => build_set_data_saver_whitelist_op(req.uid, req.enable),
            _ => Err(acp_shell::ShellError::InvalidArg(req.kind)),
        }
        .map_err(|e| e.to_string())
    })();
    match result {
        Ok(spec) => ok_json(spec),
        Err(e) => err_json(e),
    }
}

pub fn parse_all_appops_core(stdout: &str) -> String {
    ok_json(parse_all_appops(stdout))
}

pub fn stop_vpn_engine_core() -> String {
    // v2: flow persistence lives in Kotlin (V2Db `flows` table) via
    // nativeDrainFlows. The engine handle is kept after stop so a final
    // drain still returns the last aggregates; acp-db is no longer
    // written here (avoids two writable stores for the same entities).
    let result = (|| -> Result<VpnRuntimeStats, String> {
        let guard = vpn_handle_store().lock().map_err(|e| e.to_string())?;
        if let Some(h) = guard.as_ref() {
            h.stop();
            Ok(h.stats())
        } else {
            Ok(VpnRuntimeStats::default())
        }
    })();
    match result {
        Ok(s) => ok_json(s),
        Err(e) => err_json(e),
    }
}

/// Drain aggregated flows as a bare JSON array:
/// `[{"uid":10123,"host":"example.com","ip":"93.184.216.34","protocol":"TCP",
///    "tx":150,"rx":400,"first_ms":1000,"last_ms":3000}, ...]`
/// `uid` is -1 when the owner is unknown; `host` is null when no DNS
/// correlation exists. Draining clears the engine aggregator.
pub fn drain_flows_core() -> String {
    let flows = match vpn_handle_store().lock() {
        Ok(guard) => guard
            .as_ref()
            .map(|h| h.drain_flows())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let arr: Vec<serde_json::Value> = flows
        .iter()
        .map(|f| {
            serde_json::json!({
                "uid": f.uid.unwrap_or(-1),
                "host": f.hostname,
                "ip": f.dst_ip,
                "protocol": f.protocol.as_str(),
                "tx": f.tx_bytes,
                "rx": f.rx_bytes,
                "first_ms": f.first_seen_ms,
                "last_ms": f.last_seen_ms,
                "threat": f.threat_match,
                "blocked": f.blocked,
                "flagged": f.flagged_blocked,
                "tunnel": f.via_tunnel,
            })
        })
        .collect();
    serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string())
}

/// Load the bundled GeoIP asset (raw-deflate bytes from
/// `assets/geoip_country.bin.deflate`; a raw table is also accepted).
/// Also hands the table to the running VPN engine for
/// flagged-country packet decisions; when the engine starts
/// later, `start_vpn_engine_core` applies the stored table.
pub fn geoip_init_core(asset_bytes: &[u8]) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let db = GeoIpDb::load_auto(asset_bytes).map_err(|e| e.to_string())?;
        let info = serde_json::json!({
            "release": db.release_yyyymm(),
            "v4Count": db.v4_count(),
            "v6Count": db.v6_count(),
        });
        {
            let mut guard = geoip_store().lock().map_err(|e| e.to_string())?;
            *guard = Some(Arc::new(db));
        }
        // Best-effort: engine may not be running yet (the start
        // path applies the stored table then).
        let _ = push_geoip_to_engine(asset_bytes);
        Ok(info)
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

/// Load the GeoIP table into the running VPN engine (flagged-
/// country decisions). Errors when the engine is not running.
fn push_geoip_to_engine(asset_bytes: &[u8]) -> Result<(), String> {
    let guard = vpn_handle_store().lock().map_err(|e| e.to_string())?;
    match guard.as_ref() {
        Some(h) => h.set_geoip_db(asset_bytes),
        None => Err("vpn engine not running".to_string()),
    }
}

/// Apply the stored GeoIP table (if loaded) to a freshly started
/// engine. Called from the engine-start path.
fn apply_stored_geoip_to_engine(handle: &VpnEngineHandle) {
    if let Ok(guard) = geoip_store().lock() {
        if let Some(db) = guard.as_ref() {
            let _ = handle.set_geoip_db(&db.to_raw_bytes());
        }
    }
}

/// Bare JSON: `{"country":"CN"}` or `{"country":null}` (unknown/private
/// space, unparseable IP, or GeoIP not initialized yet).
pub fn geoip_country_core(ip: &str) -> String {
    let country: Option<String> = (|| {
        let parsed: std::net::IpAddr = ip.trim().parse().ok()?;
        let guard = geoip_store().lock().ok()?;
        guard.as_ref()?.country_str(parsed)
    })();
    serde_json::json!({ "country": country }).to_string()
}

// ---------------------------------------------------------------------------
// v2.1 offline malware detection (acp-offline). Response shapes follow the
// v2.1 spec directly (not the {ok,data} envelope): every response carries
// "ok"; failures are {"ok":false,"error":"…"}.
// ---------------------------------------------------------------------------

fn offline_err_json(msg: impl Into<String>) -> String {
    serde_json::json!({ "ok": false, "error": msg.into() }).to_string()
}

fn offline_info_json(engine: &OfflineEngine) -> String {
    let info = engine.info();
    let mut value = serde_json::to_value(&info).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = value.as_object_mut() {
        obj.insert("ok".to_string(), serde_json::Value::Bool(true));
    }
    value.to_string()
}

fn offline_engine() -> Result<Arc<OfflineEngine>, String> {
    let guard = offline_store().lock().map_err(|e| e.to_string())?;
    guard
        .clone()
        .ok_or_else(|| "offline engine not initialized; call nativeOfflineInit first".to_string())
}

/// Load (or reload) the offline DB pack from `pack_dir`.
/// Returns `{"ok":true,"version":…,"builtMs":…,"counts":{…},"engineAvailable":…}`.
pub fn offline_init_core(pack_dir: &str) -> String {
    let result = (|| -> Result<Arc<OfflineEngine>, String> {
        let engine = OfflineEngine::load(std::path::Path::new(pack_dir))?;
        let engine = Arc::new(engine);
        let mut guard = offline_store().lock().map_err(|e| e.to_string())?;
        *guard = Some(Arc::clone(&engine));
        Ok(engine)
    })();
    match result {
        Ok(engine) => offline_info_json(&engine),
        Err(e) => offline_err_json(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineTargetIn {
    pub package: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub cert_sha1: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineScanRequest {
    pub targets: Vec<OfflineTargetIn>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Request: `{"targets":[{"package":"…","paths":["…"],"sha256":"…","certSha256":"…"}],"timeoutMs":2000}`
/// Response: `{"ok":true,"verdicts":[OfflineVerdict…]}` (timeoutMs is the
/// per-target budget; 0/absent uses the engine default).
pub fn offline_scan_core(json: &str) -> String {
    let result = (|| -> Result<String, String> {
        let engine = offline_engine()?;
        let req: OfflineScanRequest =
            serde_json::from_str(json).map_err(|e| format!("invalid scan request: {e}"))?;
        let timeout_ms = req.timeout_ms.unwrap_or(0);
        let verdicts: Vec<acp_offline::OfflineVerdict> = req
            .targets
            .into_iter()
            .map(|t| {
                let target = ScanTarget {
                    package: t.package,
                    apk_paths: t.paths.into_iter().map(std::path::PathBuf::from).collect(),
                    sha256: t.sha256,
                    cert_sha256: t.cert_sha256,
                    cert_sha1: t.cert_sha1,
                };
                engine.scan_apk(&target, timeout_ms)
            })
            .collect();
        Ok(serde_json::json!({ "ok": true, "verdicts": verdicts }).to_string())
    })();
    result.unwrap_or_else(offline_err_json)
}

#[derive(Debug, Deserialize)]
pub struct OfflineMatchDestinationRequest {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub ip: String,
}

/// Request: `{"host":"…","ip":"…"}` (host may be null).
/// Response: `{"ok":true,"matches":[OfflineMatch…]}`.
pub fn offline_match_destination_core(json: &str) -> String {
    let result = (|| -> Result<String, String> {
        let engine = offline_engine()?;
        let req: OfflineMatchDestinationRequest = serde_json::from_str(json)
            .map_err(|e| format!("invalid match-destination request: {e}"))?;
        let matches = engine.match_destination(req.host.as_deref(), &req.ip);
        Ok(serde_json::json!({ "ok": true, "matches": matches }).to_string())
    })();
    result.unwrap_or_else(offline_err_json)
}

/// Pack info JSON (`{"ok":true,"version":…,"counts":{…}}`), or
/// `{"ok":false,"error":"…"}` before initialization.
pub fn offline_info_core() -> String {
    match offline_engine() {
        Ok(engine) => offline_info_json(&engine),
        Err(e) => offline_err_json(e),
    }
}

/// Switch engine egress. `socks_port` > 0 routes inspected flows
/// through the tunnel's local SOCKS5 proxy at 127.0.0.1:<port>;
/// 0 restores direct (Network Monitoring) egress. Existing flows are
/// reset by the engine so apps reconnect on the new path.
pub fn set_egress_core(socks_port: i32) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let egress = if socks_port > 0 {
            EgressConfig::Socks5(
                format!("127.0.0.1:{socks_port}")
                    .parse()
                    .map_err(|e| format!("bad socks port: {e}"))?,
            )
        } else {
            EgressConfig::Direct
        };
        let guard = vpn_handle_store().lock().map_err(|e| e.to_string())?;
        match guard.as_ref() {
            Some(h) => {
                h.set_egress(egress);
                Ok(serde_json::json!({ "egressTunnel": egress.is_tunnel() }))
            }
            None => Err("vpn engine not running".to_string()),
        }
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationPolicyRequest {
    #[serde(default)]
    pub enforce: bool,
    #[serde(default)]
    pub block_domains: Vec<String>,
    #[serde(default)]
    pub block_ips: Vec<String>,
    #[serde(default)]
    pub allow_domains: Vec<String>,
    #[serde(default)]
    pub allow_ips: Vec<String>,
    #[serde(default)]
    pub user_block_domains: Vec<String>,
    #[serde(default)]
    pub user_block_ips: Vec<String>,
    /// ISO codes whose destinations block until the user decides.
    #[serde(default)]
    pub flagged_countries: Vec<String>,
    /// Per-app country exceptions (uid + ISO code).
    #[serde(default)]
    pub app_country_allows: Vec<AppCountryAllowRequest>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppCountryAllowRequest {
    pub uid: i32,
    pub country: String,
}

/// Push the destination blocklist policy (threat feeds + offline
/// indicators + user allow/block) into the running engine.
pub fn set_destination_policy_core(json: &str) -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let req: DestinationPolicyRequest =
            serde_json::from_str(json).map_err(|e| format!("invalid policy: {e}"))?;
        let policy = DestinationPolicy::new(
            req.enforce,
            req.block_domains,
            req.block_ips,
            req.allow_domains,
            req.allow_ips,
            req.user_block_domains,
            req.user_block_ips,
            req.flagged_countries,
            req.app_country_allows
                .into_iter()
                .map(|a| (a.uid, a.country))
                .collect(),
        );
        let (domains, ips) = policy.counts();
        let guard = vpn_handle_store().lock().map_err(|e| e.to_string())?;
        match guard.as_ref() {
            Some(h) => {
                h.set_policy(policy);
                Ok(serde_json::json!({ "domains": domains, "ips": ips }))
            }
            None => Err("vpn engine not running".to_string()),
        }
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

/// All offline-DB destination indicators for the firewall policy:
/// `{"ok":true,"domains":[…],"ips":[…]}`.
pub fn offline_destination_indicators_core() -> String {
    let result = (|| -> Result<String, String> {
        let engine = offline_engine()?;
        let (domains, ips) = engine.destination_indicators();
        Ok(serde_json::json!({ "ok": true, "domains": domains, "ips": ips }).to_string())
    })();
    result.unwrap_or_else(offline_err_json)
}

pub fn vpn_status_core() -> String {
    let result = (|| -> Result<serde_json::Value, String> {
        let guard = vpn_handle_store().lock().map_err(|e| e.to_string())?;
        if let Some(h) = guard.as_ref() {
            Ok(serde_json::json!({
                "stats": h.stats(),
                "flows": h.snapshot_flows()
            }))
        } else {
            Ok(serde_json::json!({
                "stats": VpnRuntimeStats::default(),
                "flows": []
            }))
        }
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn upsert_firewall_rule_core(json: &str) -> String {
    let result = (|| -> Result<Vec<FirewallRule>, String> {
        let rule: FirewallRule = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        db.upsert_firewall_rule(&rule).map_err(|e| e.to_string())?;
        let rules = db.list_firewall_rules().map_err(|e| e.to_string())?;
        if let Ok(g) = vpn_handle_store().lock() {
            if let Some(h) = g.as_ref() {
                h.update_rules(rules.clone());
            }
        }
        Ok(rules)
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

pub fn delete_firewall_rule_core(rule_id: &str) -> String {
    let result = (|| -> Result<Vec<FirewallRule>, String> {
        let db = open_db()?;
        db.delete_firewall_rule(rule_id).map_err(|e| e.to_string())?;
        let rules = db.list_firewall_rules().map_err(|e| e.to_string())?;
        if let Ok(g) = vpn_handle_store().lock() {
            if let Some(h) = g.as_ref() {
                h.update_rules(rules.clone());
            }
        }
        Ok(rules)
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

pub fn list_firewall_rules_core() -> String {
    let result = (|| -> Result<Vec<FirewallRule>, String> {
        let db = open_db()?;
        db.list_firewall_rules().map_err(|e| e.to_string())
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

pub fn purge_old_metadata_core(older_than_ms: i64) -> String {
    let result = (|| -> Result<usize, String> {
        let db = open_db()?;
        db.purge_old_metadata(older_than_ms).map_err(|e| e.to_string())
    })();
    match result {
        Ok(n) => ok_json(n),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct SecurityScanRequest {
    pub apps: Vec<SecurityScanAppInput>,
    pub device: DeviceSecurityInput,
    pub threat_list_json: Option<String>,
    pub threat_list_sha256: Option<String>,
}

pub fn run_security_scan_core(json: &str) -> String {
    let result = (|| -> Result<SecurityScanReport, String> {
        let req: SecurityScanRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let bundle: Option<ThreatListBundle> = match req.threat_list_json {
            Some(raw) => Some(validate_threat_list_bundle(
                &raw,
                req.threat_list_sha256.as_deref(),
            )?),
            None => None,
        };
        Ok(run_security_scan(&req.apps, &req.device, bundle.as_ref()))
    })();
    match result {
        Ok(r) => ok_json(r),
        Err(e) => err_json(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateSnapshotRequest {
    pub id: String,
    pub label: String,
    pub user_id: i32,
    pub created_at_ms: i64,
    pub source: String,
}

pub fn create_snapshot_core(json: &str) -> String {
    let result = (|| -> Result<ConfigSnapshot, String> {
        let req: CreateSnapshotRequest = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        let items = db.load_inventory(req.user_id).map_err(|e| e.to_string())?;
        let policies: Vec<SnapshotAppPolicy> = items
            .into_iter()
            .map(|a| SnapshotAppPolicy {
                package_name: a.key.package_name,
                user_id: a.key.user_id,
                signing_digest: a.key.signing_digest,
                bg_mode: a.bg_mode.map(|b| b.as_str().to_string()),
                nt_mode: a.nt_mode.map(|n| n.as_str().to_string()),
            })
            .collect();
        let payload = serde_json::to_string(&policies).map_err(|e| e.to_string())?;
        let snap = ConfigSnapshot::with_label(req.id, req.label, req.created_at_ms, req.source, payload);
        db.save_snapshot(&snap).map_err(|e| e.to_string())?;
        Ok(snap)
    })();
    match result {
        Ok(s) => ok_json(s),
        Err(e) => err_json(e),
    }
}

pub fn list_snapshots_core(limit: usize) -> String {
    let result = (|| -> Result<Vec<ConfigSnapshot>, String> {
        let db = open_db()?;
        db.list_snapshots(limit).map_err(|e| e.to_string())
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn diff_snapshots_core(before_id: &str, after_id: &str) -> String {
    let result = (|| -> Result<Vec<acp_backup::SnapshotDiffEntry>, String> {
        let db = open_db()?;
        let b = db
            .load_snapshot(before_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Snapshot not found: {before_id}"))?;
        let a = db
            .load_snapshot(after_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Snapshot not found: {after_id}"))?;
        diff_snapshots(&b, &a).map_err(|e| e.to_string())
    })();
    match result {
        Ok(d) => ok_json(d),
        Err(e) => err_json(e),
    }
}

pub fn export_redacted_backup_core(exported_at_ms: i64) -> String {
    let result = (|| -> Result<acp_backup::RedactedExportBundle, String> {
        let db = open_db()?;
        let snaps = db.list_snapshots(50).map_err(|e| e.to_string())?;
        export_redacted_bundle(snaps, exported_at_ms).map_err(|e| e.to_string())
    })();
    match result {
        Ok(b) => ok_json(b),
        Err(e) => err_json(e),
    }
}

pub fn import_redacted_backup_core(raw_json: &str) -> String {
    let result = (|| -> Result<usize, String> {
        let bundle = verify_and_import_bundle(raw_json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        for s in &bundle.snapshots {
            db.save_snapshot(s).map_err(|e| e.to_string())?;
        }
        Ok(bundle.snapshots.len())
    })();
    match result {
        Ok(n) => ok_json(n),
        Err(e) => err_json(e),
    }
}

pub fn save_automation_rule_core(json: &str) -> String {
    let result = (|| -> Result<Vec<AutomationRule>, String> {
        let rule: AutomationRule = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        db.save_automation_rule(&rule).map_err(|e| e.to_string())?;
        db.list_automation_rules().map_err(|e| e.to_string())
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn list_automation_rules_core() -> String {
    let result = (|| -> Result<Vec<AutomationRule>, String> {
        let db = open_db()?;
        db.list_automation_rules().map_err(|e| e.to_string())
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn delete_automation_rule_core(rule_id: &str) -> String {
    let result = (|| -> Result<Vec<AutomationRule>, String> {
        let db = open_db()?;
        db.delete_automation_rule(rule_id).map_err(|e| e.to_string())?;
        db.list_automation_rules().map_err(|e| e.to_string())
    })();
    match result {
        Ok(v) => ok_json(v),
        Err(e) => err_json(e),
    }
}

pub fn evaluate_automation_core(ctx_json: &str) -> String {
    let result = (|| -> Result<Vec<acp_core::automation::AutomationEvalDecision>, String> {
        let ctx: AutomationContext = serde_json::from_str(ctx_json).map_err(|e| e.to_string())?;
        let db = open_db()?;
        let rules = db.list_automation_rules().map_err(|e| e.to_string())?;
        let inv = db.load_inventory(0).unwrap_or_default();
        let protected: Vec<String> = inv
            .iter()
            .filter(|a| a.hard_protected)
            .map(|a| a.key.package_name.clone())
            .collect();
        let classes: Vec<(String, acp_core::SystemClass)> = inv
            .iter()
            .map(|a| (a.key.package_name.clone(), a.system_class))
            .collect();
        Ok(evaluate_automation_rules(&rules, &ctx, &protected, &classes))
    })();
    match result {
        Ok(d) => ok_json(d),
        Err(e) => err_json(e),
    }
}

fn read_jstring(env: &mut JNIEnv, s: JString) -> Result<String, String> {
    env.get_string(&s)
        .map(|js| js.into())
        .map_err(|e| format!("invalid jstring: {e}"))
}

fn safe_jstring<F>(env: &mut JNIEnv, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> String,
{
    let result = catch_unwind(AssertUnwindSafe(|| f(env)))
        .unwrap_or_else(|_| err_json("native panic caught at FFI boundary"));
    match env.new_string(&result) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSmokeTest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| smoke_test_payload())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeCrateVersions(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| smoke_test_payload())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeInitDb(
    mut env: JNIEnv,
    _class: JClass,
    db_path: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, db_path) {
        Ok(p) => init_db_core(&p),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeClassifyAndStoreInventory(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => classify_and_store_inventory_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeQueryInventory(
    mut env: JNIEnv,
    _class: JClass,
    query_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, query_json) {
        Ok(j) => query_inventory_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePlanPolicy(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => plan_policy_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeBeginTransaction(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => begin_transaction_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeBuildShellOp(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => build_shell_op_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeParseBgReadback(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => parse_bg_readback_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeRecordTransactionItem(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => record_transaction_item_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeFinishTransaction(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => finish_transaction_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePlanUndo(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => plan_undo_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeListJournals(
    mut env: JNIEnv,
    _class: JClass,
    limit: jint,
) -> jstring {
    safe_jstring(&mut env, |_| list_journals_core(limit.max(1) as usize))
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSaveCapabilities(
    mut env: JNIEnv,
    _class: JClass,
    caps_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, caps_json) {
        Ok(j) => save_capabilities_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeGetCapabilities(
    mut env: JNIEnv,
    _class: JClass,
    device_fingerprint: JString,
    user_id: jint,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, device_fingerprint) {
        Ok(fp) => get_capabilities_core(&fp, user_id),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSetUserOverride(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => set_user_override_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePlanPowerSaver(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => plan_power_saver_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeParsePowerDiagnostics(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => parse_power_diagnostics_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeCompareIdleWindows(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => compare_idle_windows_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSavePowerProfile(
    mut env: JNIEnv,
    _class: JClass,
    profile_json: JString,
    updated_at_ms: jni::sys::jlong,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, profile_json) {
        Ok(j) => save_power_profile_core(&j, updated_at_ms),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeListPowerProfiles(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| list_power_profiles_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePlanPermissionAction(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => plan_permission_action_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePlanAppManagerAction(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => plan_app_manager_action_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeInspectApkFiles(
    mut env: JNIEnv,
    _class: JClass,
    paths_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, paths_json) {
        Ok(j) => inspect_apk_files_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeBuildNetPolicyOp(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => build_netpolicy_op_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeParseAllAppOps(
    mut env: JNIEnv,
    _class: JClass,
    stdout: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, stdout) {
        Ok(s) => parse_all_appops_core(&s),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeStartVpnEngine(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    callback_obj: JObject,
) -> jstring {
    safe_jstring(&mut env, |env| {
        let vm = match env.get_java_vm() {
            Ok(v) => Arc::new(v),
            Err(e) => return err_json(format!("get_java_vm failed: {e}")),
        };
        let global_cb: Arc<GlobalRef> = match env.new_global_ref(&callback_obj) {
            Ok(g) => Arc::new(g),
            Err(e) => return err_json(format!("new_global_ref failed: {e}")),
        };

        let vm_p = Arc::clone(&vm);
        let cb_p = Arc::clone(&global_cb);
        let protect_fn: ProtectSocketFn = Arc::new(move |sock_fd: i32| {
            let Ok(mut thread_env) = vm_p.attach_current_thread() else {
                return false;
            };
            thread_env
                .call_method(cb_p.as_obj(), "protectSocket", "(I)Z", &[JValue::Int(sock_fd)])
                .and_then(|v| v.z())
                .unwrap_or(false)
        });

        let vm_u = Arc::clone(&vm);
        let cb_u = Arc::clone(&global_cb);
        let lookup_uid_fn: LookupUidFn =
            Arc::new(move |proto: i32, src_ip: &str, src_port: u16, dst_ip: &str, dst_port: u16| {
                let Ok(mut thread_env) = vm_u.attach_current_thread() else {
                    return (None, AttributionConfidence::Unknown);
                };
                let Ok(j_src) = thread_env.new_string(src_ip) else {
                    return (None, AttributionConfidence::Unknown);
                };
                let Ok(j_dst) = thread_env.new_string(dst_ip) else {
                    return (None, AttributionConfidence::Unknown);
                };
                let uid = thread_env
                    .call_method(
                        cb_u.as_obj(),
                        "lookupConnectionOwnerUid",
                        "(ILjava/lang/String;ILjava/lang/String;I)I",
                        &[
                            JValue::Int(proto),
                            JValue::Object(&j_src),
                            JValue::Int(src_port as i32),
                            JValue::Object(&j_dst),
                            JValue::Int(dst_port as i32),
                        ],
                    )
                    .and_then(|v| v.i())
                    .unwrap_or(-1);
                if uid >= 0 {
                    (Some(uid), AttributionConfidence::ExactUid)
                } else {
                    (None, AttributionConfidence::Unknown)
                }
            });

        // Load firewall rules off the calling (main) thread; the engine
        // starts MonitorOnly (empty rules) and adopts stored rules moments
        // later. v2 tracking is observe-only, so the brief window is safe.
        if let Ok(mut g) = vpn_handle_store().lock() {
            if let Some(prev) = g.take() {
                prev.stop();
            }
            let handle = start_vpn_engine(tun_fd, Vec::new(), protect_fn, lookup_uid_fn);
            // Flagged-country decisions need the GeoIP table in
            // the engine from the first packet.
            apply_stored_geoip_to_engine(&handle);
            let handle_for_rules = Arc::clone(&handle);
            std::thread::spawn(move || {
                let rules = open_db()
                    .and_then(|db| db.list_firewall_rules().map_err(|e| e.to_string()))
                    .unwrap_or_default();
                if !rules.is_empty() {
                    handle_for_rules.update_rules(rules);
                }
            });
            *g = Some(handle);
        }
        ok_json(true)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeStopVpnEngine(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| stop_vpn_engine_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeVpnStatus(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| vpn_status_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeDrainFlows(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| drain_flows_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSetEgress(
    mut env: JNIEnv,
    _class: JClass,
    socks_port: jint,
) -> jstring {
    safe_jstring(&mut env, |_| set_egress_core(socks_port))
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSetDestinationPolicy(
    mut env: JNIEnv,
    _class: JClass,
    policy_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, policy_json) {
        Ok(j) => set_destination_policy_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeOfflineDestinationIndicators(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| offline_destination_indicators_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeGeoipInit(
    mut env: JNIEnv,
    _class: JClass,
    asset_bytes: jni::objects::JByteArray,
) -> jstring {
    safe_jstring(&mut env, |env| match env.convert_byte_array(&asset_bytes) {
        Ok(bytes) => geoip_init_core(&bytes),
        Err(e) => err_json(format!("invalid byte array: {e}")),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeGeoipCountry(
    mut env: JNIEnv,
    _class: JClass,
    ip: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, ip) {
        Ok(s) => geoip_country_core(&s),
        Err(_) => r#"{"country":null}"#.to_string(),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeOfflineInit(
    mut env: JNIEnv,
    _class: JClass,
    pack_dir: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, pack_dir) {
        Ok(p) => offline_init_core(&p),
        Err(e) => offline_err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeOfflineScan(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => offline_scan_core(&j),
        Err(e) => offline_err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeOfflineMatchDestination(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => offline_match_destination_core(&j),
        Err(e) => offline_err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeOfflineInfo(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| offline_info_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeUpsertFirewallRule(
    mut env: JNIEnv,
    _class: JClass,
    rule_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, rule_json) {
        Ok(j) => upsert_firewall_rule_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeDeleteFirewallRule(
    mut env: JNIEnv,
    _class: JClass,
    rule_id: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, rule_id) {
        Ok(id) => delete_firewall_rule_core(&id),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeListFirewallRules(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| list_firewall_rules_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativePurgeOldMetadata(
    mut env: JNIEnv,
    _class: JClass,
    older_than_ms: jlong,
) -> jstring {
    safe_jstring(&mut env, |_| purge_old_metadata_core(older_than_ms))
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeRunSecurityScan(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => run_security_scan_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeCreateSnapshot(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, request_json) {
        Ok(j) => create_snapshot_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeListSnapshots(
    mut env: JNIEnv,
    _class: JClass,
    limit: jint,
) -> jstring {
    safe_jstring(&mut env, |_| list_snapshots_core(limit.max(1) as usize))
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeDiffSnapshots(
    mut env: JNIEnv,
    _class: JClass,
    before_id: JString,
    after_id: JString,
) -> jstring {
    safe_jstring(&mut env, |env| {
        match (read_jstring(env, before_id), read_jstring(env, after_id)) {
            (Ok(b), Ok(a)) => diff_snapshots_core(&b, &a),
            (Err(e), _) | (_, Err(e)) => err_json(e),
        }
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeExportRedactedBackup(
    mut env: JNIEnv,
    _class: JClass,
    exported_at_ms: jlong,
) -> jstring {
    safe_jstring(&mut env, |_| export_redacted_backup_core(exported_at_ms))
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeImportRedactedBackup(
    mut env: JNIEnv,
    _class: JClass,
    raw_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, raw_json) {
        Ok(j) => import_redacted_backup_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeSaveAutomationRule(
    mut env: JNIEnv,
    _class: JClass,
    rule_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, rule_json) {
        Ok(j) => save_automation_rule_core(&j),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeListAutomationRules(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    safe_jstring(&mut env, |_| list_automation_rules_core())
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeDeleteAutomationRule(
    mut env: JNIEnv,
    _class: JClass,
    rule_id: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, rule_id) {
        Ok(id) => delete_automation_rule_core(&id),
        Err(e) => err_json(e),
    })
}

#[no_mangle]
pub extern "system" fn Java_com_appcontrol_pro_jni_NativeBridge_nativeEvaluateAutomation(
    mut env: JNIEnv,
    _class: JClass,
    ctx_json: JString,
) -> jstring {
    safe_jstring(&mut env, |env| match read_jstring(env, ctx_json) {
        Ok(j) => evaluate_automation_core(&j),
        Err(e) => err_json(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test_payload_returns_ok_and_all_crates() {
        let json = smoke_test_payload();
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["core"], "0.1.0");
        assert_eq!(v["data"]["db"], "0.1.0");
        assert_eq!(v["data"]["jni"], "0.1.0");
    }

    #[test]
    fn shell_op_builder_and_readback_parser_end_to_end() {
        let req = r#"{
            "kind": "APPLY_BG_MODE",
            "package_name": "com.facebook.orca",
            "user_id": 0,
            "target": "RESTRICTED"
        }"#;
        let out = build_shell_op_core(req);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"].as_array().unwrap().len(), 3);

        let parse_req = r#"{
            "package_name": "com.facebook.orca",
            "appops_stdout": "RUN_ANY_IN_BACKGROUND: ignore;\n",
            "whitelist_stdout": "user,com.whatsapp,10234\n",
            "bucket_stdout": "45\n"
        }"#;
        let parsed: serde_json::Value =
            serde_json::from_str(&parse_bg_readback_core(parse_req)).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["data"]["derived_bg_mode"], "RESTRICTED");
    }

    #[test]
    fn geoip_cores_init_and_lookup() {
        use std::net::Ipv4Addr;
        let db = GeoIpDb::from_ranges(
            202612,
            vec![
                (u32::from(Ipv4Addr::new(8, 8, 8, 0)), u32::from(Ipv4Addr::new(8, 8, 8, 255)), *b"US"),
                (u32::from(Ipv4Addr::new(223, 0, 0, 0)), u32::from(Ipv4Addr::new(223, 15, 255, 255)), *b"CN"),
            ],
            vec![],
        )
        .unwrap();
        let init: serde_json::Value =
            serde_json::from_str(&geoip_init_core(&db.to_raw_bytes())).unwrap();
        assert_eq!(init["ok"], true);
        assert_eq!(init["data"]["release"], 202612);
        assert_eq!(init["data"]["v4Count"], 2);

        let us: serde_json::Value = serde_json::from_str(&geoip_country_core("8.8.8.8")).unwrap();
        assert_eq!(us["country"], "US");
        let cn: serde_json::Value = serde_json::from_str(&geoip_country_core("223.5.5.5")).unwrap();
        assert_eq!(cn["country"], "CN");
        let gap: serde_json::Value = serde_json::from_str(&geoip_country_core("10.0.0.1")).unwrap();
        assert_eq!(gap["country"], serde_json::Value::Null);
        let bad: serde_json::Value = serde_json::from_str(&geoip_country_core("not-an-ip")).unwrap();
        assert_eq!(bad["country"], serde_json::Value::Null);

        let bad_init: serde_json::Value =
            serde_json::from_str(&geoip_init_core(b"garbage")).unwrap();
        assert_eq!(bad_init["ok"], false);
    }

    #[test]
    fn offline_cores_init_scan_match_info() {
        use sha2::{Digest, Sha256};
        // Build a minimal pack in a temp dir.
        let dir = std::env::temp_dir().join(format!(
            "acp-jni-offline-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules = r#"
            rule Test_Eicar {
                meta:
                    source = "amar"
                    severity = "HIGH"
                strings:
                    $e = "EICAR-JNI-TEST-MARKER"
                condition:
                    $e
            }
        "#;
        let hashes = acp_offline::hashset::HashSet::empty().to_bytes();
        let indicators = r#"{"packages":{"com.evil.stalker":{"source":"echap","label":"Stalker"}},"domains":["evil.example"],"ips":["203.0.113.7"]}"#;
        std::fs::write(dir.join("rules.yar"), rules).unwrap();
        std::fs::write(dir.join("hashes.bin"), &hashes).unwrap();
        std::fs::write(dir.join("indicators.json"), indicators).unwrap();
        let hex = |b: &[u8]| hex::encode(Sha256::digest(b));
        let manifest = serde_json::json!({
            "packVersion": "test-1",
            "builtMs": 42,
            "files": {
                "rules.yar": hex(rules.as_bytes()),
                "hashes.bin": hex(&hashes),
                "indicators.json": hex(indicators.as_bytes()),
            }
        });
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();

        // Info before init reports the uninitialized error shape.
        let pre: serde_json::Value = serde_json::from_str(&offline_info_core()).unwrap();
        assert_eq!(pre["ok"], false);

        let init: serde_json::Value =
            serde_json::from_str(&offline_init_core(dir.to_str().unwrap())).unwrap();
        assert_eq!(init["ok"], true, "init: {init}");
        assert_eq!(init["version"], "test-1");
        assert_eq!(init["counts"]["rules"], 1);
        assert_eq!(init["counts"]["packages"], 1);
        assert_eq!(init["engineAvailable"], true);

        let info: serde_json::Value = serde_json::from_str(&offline_info_core()).unwrap();
        assert_eq!(info["ok"], true);
        assert_eq!(info["version"], "test-1");

        // Scan: EICAR-marker file + stalker package indicator.
        let marker = dir.join("marker.bin");
        std::fs::write(&marker, b"xx EICAR-JNI-TEST-MARKER yy").unwrap();
        let req = serde_json::json!({
            "targets": [{
                "package": "com.evil.stalker",
                "paths": [marker.to_str().unwrap()],
                "sha256": "",
            }],
            "timeoutMs": 5000,
        })
        .to_string();
        let scan: serde_json::Value = serde_json::from_str(&offline_scan_core(&req)).unwrap();
        assert_eq!(scan["ok"], true, "scan: {scan}");
        let verdicts = scan["verdicts"].as_array().unwrap();
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0]["package"], "com.evil.stalker");
        let kinds: Vec<&str> = verdicts[0]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["matchKind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"yara"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"package"), "kinds: {kinds:?}");

        // Destination matching.
        let mreq = serde_json::json!({"host": "sub.evil.example", "ip": "203.0.113.7"}).to_string();
        let m: serde_json::Value =
            serde_json::from_str(&offline_match_destination_core(&mreq)).unwrap();
        assert_eq!(m["ok"], true);
        assert_eq!(m["matches"].as_array().unwrap().len(), 2);

        // Bad requests return ok:false, never panic.
        let bad: serde_json::Value = serde_json::from_str(&offline_scan_core("not json")).unwrap();
        assert_eq!(bad["ok"], false);
        let bad_init: serde_json::Value =
            serde_json::from_str(&offline_init_core("/nonexistent/pack")).unwrap();
        assert_eq!(bad_init["ok"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drain_flows_without_engine_is_empty_array() {
        // No VPN engine running in host tests → bare empty JSON array.
        assert_eq!(drain_flows_core(), "[]");
    }
}
