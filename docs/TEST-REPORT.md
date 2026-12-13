# Test & Verification Report — App Control Pro

**Target Device:** Vivo T4 5G (Android 16) — NOT ATTACHED IN VM  
**Verification Scope:** Host Rust workspace tests + JVM unit tests + Android NDK cross-compilation + Gradle debug build.  
**Rule:** Any test requiring physical Android runtime, Shizuku binder, or Vivo OEM Settings is explicitly marked `NOT TESTED` until Jit tests on the physical phone.

| Test ID | Scope | Host / JVM Evidence | Device Status (Vivo T4 5G) |
|---|---|---|---|
| T01 | Scan/filters/roles | `acp-core::inventory::tests`, `acp-core::protection::tests` | NOT TESTED |
| T02 | Shizuku startup/deny/disconnect/reboot | `ShizukuManager` read-only fallback, `Batch1UnitTest` | NOT TESTED |
| T03 | Background three modes | `acp-core::planner::tests`, `acp-shell::ops::tests`, `acp-shell::parser::tests` | NOT TESTED |
| T04 | Notification toggle API 33+ and older | `acp-shell::ops::tests::notification_ops_reject_pre_api33_or_undeclared` | NOT TESTED |
| T05 | Bulk controls & exclusions | `acp-core::planner::tests`, `Batch1UnitTest` | NOT TESTED |
| T06 | Undo & external drift | `acp-core::transaction::tests::undo_detects_external_drift_and_reverses_order` | NOT TESTED |
| T07 | Messenger/WhatsApp policy | `acp-power::saver::tests::whatsapp_protected_and_messenger_restricted_with_notifications_on` | NOT TESTED |
| T08 | Profiles/critical protection | `acp-core::protection::tests`, `Batch2UnitTest` | NOT TESTED |
| T09 | Runtime/AppOps/special access | `acp-core::permissions::tests`, `acp-shell::batch3::tests` | NOT TESTED |
| T10 | Freeze/disable/uninstall/cache/data | `acp-core::permissions::tests::cache_only_clear_is_honestly_unsupported_and_clear_data_requires_separate_confirm` | NOT TESTED |
| T11 | APK backup/verify | `acp-security::apk::tests::rejects_zip_slip_paths_and_inspects_valid_apk_archive` | NOT TESTED |
| T12 | VPN permission/traffic | `acp-net::packet::tests`, `acp-net::tcp_relay::tests`, `Batch4UnitTest` | NOT TESTED |
| T13 | UID & endpoint attribution | `acp-net::tests::flow_log_is_bounded`, `LocalVpnService.lookupConnectionOwnerUid` | NOT TESTED |
| T14 | Firewall allow/block/rollback | `acp-net::firewall::tests::defaults_to_monitor_only_and_respects_expiry_and_rollback` | NOT TESTED |
| T15 | Threat list verification | `acp-security::scanner::tests` (tampered digest/size cap rejected) | NOT TESTED |
| T16 | Security scanner | `acp-security::scanner::tests` | NOT TESTED |
| T17 | Power/diagnostics | `acp-power::dumpsys::tests` | NOT TESTED |
| T18 | Battery A/B idle comparison | `acp-power::saver::tests::idle_comparison_flags_mismatched_conditions` | NOT TESTED |
| T19 | Automation hysteresis/cooldown | `acp-core::automation::tests`, `Batch6UnitTest` | NOT TESTED |
| T20 | UI & localization (EN/BN, themes) | EN/BN `strings.xml`, Light/Dark/AMOLED `Theme.kt` | NOT TESTED |
| T21 | Security of own app | `acp-shell::tests::rejects_shell_injection_in_package_names_and_tokens`, `Batch1UnitTest`, `Batch3UnitTest` | NOT TESTED |
| T22 | Privacy/export/retention | `acp-backup::tests`, `Batch5UnitTest`, `acp-db::purge_old_metadata` | NOT TESTED |
| T23 | Battery hardware unavailable labels | `acp-power::tests::battery_snapshot_keeps_unsupported_fields_none` | NOT TESTED |
| T24 | App update/signature drift | `acp-security::scanner::tests` (Signature Drift check) | NOT TESTED |
| T25 | Reproducible debug build | `build-rust-android.sh debug` + `assembleDebug` + `testDebugUnitTest` | Release APK PENDING JIT APPROVAL |
| T26 | Non-essential system apps | `acp-core::protection::tests`, `acp-core::planner::tests`, `acp-power::saver::tests` | NOT TESTED |

## 2.1.9 follow-up: background scan and Global VPN

The new source-level regression evidence for T12/T15/T16/T22 is in [VPN startup and connection](VPN-STARTUP-VERIFICATION.md) and [scan re-entry](SCAN-REENTRY-VERIFICATION.md). All existing physical-device acceptance statuses remain unchanged.
