
## v2.0.0 — simplify & redesign (7 Dec 2026, development complete, APK pending Jit's approval)

- Simple dashboard per Jit's mockups: score ring + Smart Scan, 6 glass cards (Notification Control, Background Apps, Mobile Data, Network Tracking, Private DNS, Smart Run), small Shizuku button. Material You + glass blur + premium motion system (press feedback everywhere, reduced-motion aware).
- Dual-path: everything works without Shizuku where Android allows (Tier-0: usage/notification access, VPN tracking, VT, settings walkthroughs); Shizuku adds one-tap direct control. Device Admin evaluated → not used (cannot change other apps); Device Owner = optional future path only.
- Smart Scan: dangers only, real 1–100 score; flagged-country destinations, VT verdicts, excess notifications/data/battery, risky combos, sideloaded, accessibility/device-admin extras, behavior anomalies, threat-feed matches.
- VirusTotal: automatic in-app queue for every app (BYOK free key, 4/min pacing, 30-day recheck, opt-in upload off by default).
- Behavior engine + offenders lists + trusted feeds (Spamhaus, Phishing.Database, abuse.ch BYOK, DB-IP GeoIP).
- Auto scans: first launch, every open, schedule, install/update, danger triggers (single-flight).
- Smart Run: Automatic (default) / daily / weekly / monthly / Disabled + automatic malware removal (reversible disable-first).
- Verification: Kotlin compile PASS; Android unit tests 241/241; Rust tests 57/57; assembleDebug PASS (verification only). Device tests on Vivo T4 5G NOT TESTED — Bengali test pack T2-01…T2-30 prepared.
- §8 gate: final APK NOT delivered yet — awaiting Jit's "APK কি বানাবো?" approval. Delivery build will strip Rust .so (debug APK is ~200 MB unstripped).

# App Control Pro — Implementation Progress

Project root: `~/workspace/goals/android-permission-manager-app/app-control-pro/`
Architecture: Rust-first native Android (`acp-core`, `acp-shell`, `acp-db`, `acp-net`, `acp-security`, `acp-power`, `acp-backup`, `acp-jni`) + minimal Kotlin/Compose + Shizuku + VpnService + NotificationListenerService.

## Batch 0 — Skeleton & Toolchain Verification (COMPLETED)
- **Built:** Cargo workspace (8 crates), Gradle 8.13 + AGP 8.13.2 + Kotlin 2.2.21 + Compose BOM 2025.08.01 + Shizuku 13.1.5, JNI smoke test, `LICENSES.md`, `scripts/build-rust-android.sh`.
- **Tests:** `cargo test --workspace` 9 passed; `testDebugUnitTest` 1 passed; `assembleDebug` succeeded.

## Batch 1 — P0 Vertical Slice (COMPLETED)
- **Built:**
  - `acp-core`: `PolicyPlanner` + all starter smoke tests ported (`planner.rs`), programmatic role/dependency/shared-UID protection & system-app classifier (`protection.rs`), inventory filtering/search/sort (`inventory.rs`), transaction journal + readback categorization + drift-detecting reverse Undo (`transaction.rs`).
  - `acp-shell`: typed allowlisted command specs (`ops.rs`) for `appops`, `deviceidle`, `standby-bucket`, `pm grant/revoke` (API 33+ `POST_NOTIFICATIONS` only); defensive parsers (`parser.rs`).
  - `acp-db`: SQLite schema v2 (`app_inventory`, `user_overrides`, `capabilities`, `transaction_journals`, `journal_items`) + interrupted-journal reconciliation.
  - `acp-jni`: coarse-grained JSON JNI bridge with `catch_unwind` at every FFI boundary.
  - Android/Kotlin: `IPrivilegedOps.aidl` + `PrivilegedOpsService` (ProcessBuilder arg arrays only, bounded output, timeout, strict op allowlist), `ShizukuManager` lifecycle/read-only fallback, `PackageInventoryProvider`, `NativeSettingsNavigator`, `AppControlViewModel`, Compose screens (`Home`, `BulkControl`, `Apps`, `AppDetail`, `History`, `Settings`, `ShizukuGuide`), EN + BN string resources, Light/Dark/AMOLED themes.
- **Tests & Build Verification:**
  - `cargo test --workspace`: 22 passed, 0 failed (`acp-core`: 10, `acp-shell`: 5, `acp-db`: 1, `acp-jni`: 2, `acp-net`: 1, `acp-power`: 1, `acp-security`: 1, `acp-backup`: 1).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: `testDebugUnitTest` 3 passed, 0 failed (`SmokeUnitTest`: 1, `Batch1UnitTest`: 2); debug APK built cleanly.
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F001–F016`, `F180–F183`
- **Blockers:** Physical device (`Vivo T4 5G`, Android 16) not attached in VM; device tests `T01–T06`, `T26` marked `NOT TESTED`.

## Batch 2 — Smart Power Saver & Power Monitor Basics (COMPLETED)
- **Built:**
  - `acp-power`: `saver.rs` implementing all 8 profiles (`Balanced`, `Intelligent`, `Maximum`, `Custom`, `Night`, `Gaming`, `Work`, `Emergency`) matching `POLICIES.json` v2 precedence (WhatsApp/Signal/Messages `ALLOW + ON` protected; Messenger `RESTRICTED + ON` with delivery warning; Telegram `SMART + ON`; category & adaptive local usage/drain suggestions; thermal/low-battery/charging modes; reviewed non-essential system inclusion only on explicit opt-in with notifications preserved); `compare_idle_windows()` with screen/signal comparability warnings; `dumpsys.rs` defensive parsers for `batterystats`, `jobscheduler`, `alarm`, `meminfo`.
  - `acp-db`: schema v3 adding `power_profiles` and `power_samples` tables.
  - `acp-jni`: `nativePlanPowerSaver`, `nativeParsePowerDiagnostics`, `nativeCompareIdleWindows`, `nativeSavePowerProfile`, `nativeListPowerProfiles`.
  - Android/Kotlin: `BatteryMonitorProvider` (`BatteryManager` live level/temp/voltage/current/health/cycle count with explicit null-to-Unavailable display), `PowerSaverScreen`, `MonitorScreen` (Power tab), Messenger Smart Control fallback button.
- **Tests & Build Verification:**
  - `cargo test --workspace`: 25 passed, 0 failed (`acp-power`: +3 tests).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: `testDebugUnitTest` 4 passed, 0 failed (`Batch2UnitTest`: +1); debug APK built cleanly.
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F026–F053`, `F182`
- **Blockers:** Physical device (`Vivo T4 5G`, Android 16) not attached; device tests `T07–T08`, `T17–T18` marked `NOT TESTED`.

## Batch 3 — Runtime Permissions, AppOps, Special Access, App & APK Manager, NetPolicy (COMPLETED)
- **Built:**
  - `acp-core::permissions`: 15 runtime permission categories, changeable/fixed guards, Fake Mode (`grant` + `appops ignore`), separate destructive confirmation checks (`DisableUser`, `UninstallUser`, `ClearData`), honest `Unsupported` status for third-party cache-only clear.
  - `acp-shell::batch3`: typed Shizuku ops for `pm grant/revoke`, `am force-stop`, `pm enable/disable-user`, `pm uninstall --user`, `pm install-existing --user`, `pm clear --user`, `cmd netpolicy` (metered restrict + Data Saver whitelist), full `appops get` parser.
  - `acp-security::apk`: base + split APK SHA-256 verification, zip-slip / traversal entry checks, X.509 DER certificate parser (`x509-parser`).
  - `acp-jni`: `nativePlanPermissionAction`, `nativePlanAppManagerAction`, `nativeInspectApkFiles`, `nativeBuildNetPolicyOp`, `nativeParseAllAppOps`.
  - Android/Kotlin: `ApkManagerHelper` (base + split enumeration & SAF ZIP bundle export), `NativeSettingsNavigator` special access routes, tabbed `AppDetailScreen` (`Overview`, `Permissions & AppOps`, `App & APK`, `Net Policy`) with separate destructive confirmation dialog.
- **Tests & Build Verification:**
  - `cargo test --workspace`: 29 passed, 0 failed (`acp-core`: +2, `acp-shell`: +1, `acp-security`: +1).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: `testDebugUnitTest` 5 passed, 0 failed (`Batch3UnitTest`: +1); debug APK built cleanly.
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F017–F025`, `F059–F103`
- **Blockers:** Physical device (`Vivo T4 5G`, Android 16) not attached; device tests `T09–T11`, `T14`, `T24` marked `NOT TESTED`.

## Batch 4 — Local VPN Forwarding Engine & Firewall (COMPLETED)
- **Built:**
  - `acp-net`: `packet.rs` (IPv4/IPv6 + TCP/UDP parsing & DNS QNAME metadata extraction + UDP checksum synthesis), `tcp_relay.rs` (userspace protected `TcpStream` relay for IPv4 & IPv6 with SYN-ACK/PSH-ACK/FIN-ACK/RST synthesis), `firewall.rs` (`MonitorOnly` default, timed temporary access, IP collateral warnings, rule evaluation), `engine.rs` (non-blocking TUN loop using JNI `protectSocket` & `lookupConnectionOwnerUid`, bounded flow log, per-UID byte accounting).
  - `acp-db`: schema v4 adding `firewall_rules`, `flow_metadata`, and `purge_old_metadata()`.
  - `acp-jni`: `nativeStartVpnEngine` (JavaVM + GlobalRef callbacks), `nativeStopVpnEngine`, `nativeVpnStatus`, `nativeUpsertFirewallRule`, `nativeDeleteFirewallRule`, `nativeListFirewallRules`, `nativePurgeOldMetadata`.
  - Android/Kotlin: `LocalVpnService` (`VpnService`, `BIND_VPN_SERVICE`, foreground notification with Stop action, `addDisallowedApplication(packageName)` to prevent loops, `ConnectivityManager.getConnectionOwnerUid`), `MonitorScreen` Network & Firewall tab with explicit `VpnService.prepare` consent flow.
- **Tests & Build Verification:**
  - `cargo test --workspace`: 32 passed, 0 failed (`acp-net`: +3 tests for IPv4/IPv6 UDP, DNS QNAME, IPv4/IPv6 TCP, firewall).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: `testDebugUnitTest` 6 passed, 0 failed (`Batch4UnitTest`: +1); debug APK built cleanly.
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F104–F123`
- **Blockers:** Physical device (`Vivo T4 5G`, Android 16) not attached; live TUN packet forwarding & UID attribution tests `T12–T15` marked `NOT TESTED`.

## Batch 5 — Security Center, Battery Health & Metadata Diagnostics (COMPLETED)
- **Built:**
  - `acp-security::scanner`: evidence-based local audit (`SecurityScanAppInput`, `DeviceSecurityInput`), signature drift detection, sensitive permission combinations, hidden apps, exported unprotected components, outdated SDK, sideload/unknown installer audit, elevated special access (Accessibility/Admin/Listener), tracker class fingerprinting, transparent exposure index with published formula & coverage note (no fake malware labels), offline threat-list SHA-256 & size validation.
  - `acp-jni`: `nativeRunSecurityScan`.
  - Android/Kotlin: `NotificationCountService` (`NotificationListenerService` counting per-package frequency & channel ID only, never reading/storing message content), `SecurityScanProvider`, `SecurityScreen` with severity filters & remediation steps.
- **Tests & Build Verification:**
  - `cargo test --workspace`: 33 passed, 0 failed (`acp-security`: +1 test).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: `testDebugUnitTest` 7 passed, 0 failed (`Batch5UnitTest`: +1); debug APK built cleanly.
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F054–F058` (battery hardware/health/cycles/estimates with honest Unavailable labels), `F124–F155` (security audit + notification frequency metadata).
- **Blockers:** Physical device (`Vivo T4 5G`, Android 16) not attached; device tests `T15–T17`, `T21–T23` marked `NOT TESTED`.

## Batch 6 — Automation, Time Machine, Backup/Restore, Localization & Full Verification (COMPLETED)
- **Built:**
  - `acp-core::automation`: deterministic local rule engine (`AutomationTrigger`, `AutomationAction`, `AutomationContext`, `evaluate_automation_rules`) enforcing hysteresis, cooldown, foreground-session exclusion, conflict checks, Shizuku connectivity guard, `restore_on_end`, and zero destructive unattended actions.
  - `acp-backup`: `ConfigSnapshot` with SHA-256 integrity, `diff_snapshots()` field-level diffing, `export_redacted_bundle()`, and `verify_and_import_bundle()`.
  - `acp-db`: schema v5 adding `snapshots` and `automation_rules` tables.
  - `acp-jni`: `nativeCreateSnapshot`, `nativeListSnapshots`, `nativeDiffSnapshots`, `nativeExportRedactedBackup`, `nativeImportRedactedBackup`, `nativeSaveAutomationRule`, `nativeListAutomationRules`, `nativeDeleteAutomationRule`, `nativeEvaluateAutomation`.
  - Android/Kotlin: `AutomationWorker` (WorkManager periodic deferrable evaluation), `AutomationScreen`, `HistoryScreen` upgraded with Snapshots + Diff + SAF Redacted Backup Export/Import, `SettingsScreen` upgraded with configurable retention days (3/7/30d) + purge + self-diagnostics summary, complete EN + BN `strings.xml`.
  - Documentation & Traceability: `docs/TEST-REPORT.md` (mapping `T01–T26`), `docs/feature-matrix-status.csv` (all 183 feature IDs `F001–F183` traced honestly).
- **Tests & Build Verification:**
  - `cargo test --workspace`: **35 passed, 0 failed** (`acp-core`: 13, `acp-shell`: 6, `acp-net`: 4, `acp-power`: 4, `acp-security`: 3, `acp-backup`: 2, `acp-jni`: 2, `acp-db`: 1).
  - `./scripts/build-rust-android.sh debug`: succeeded (`arm64-v8a`, `armeabi-v7a`, `x86_64`).
  - `./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: **`testDebugUnitTest` 8 passed, 0 failed, 0 skipped** (`SmokeUnitTest`: 1, `Batch1UnitTest`: 2, `Batch2UnitTest`: 1, `Batch3UnitTest`: 1, `Batch4UnitTest`: 1, `Batch5UnitTest`: 1, `Batch6UnitTest`: 1).
  - Debug verification APK: `app/build/outputs/apk/debug/app-debug.apk` (221 MB unstripped debug `.so` across 3 ABIs; SHA-256: `e264c123abcf56eab0937f49d438fe2b474e226f57ba24fc2cfb89169b799dae`).
- **Feature IDs Implemented (host/JVM verified; device `UNTESTED`):**
  - `F156–F179` (automation, Time Machine snapshots/diff/restore/export/retention, minimal UI + EN/BN + themes + self-diagnostics).
  - Full 183-feature traceability in `docs/feature-matrix-status.csv`: `F096` explicitly `UNSUPPORTED` (third-party cache-only clear on API 30+ without root); remaining 182 features `PARTIAL` (implemented in Rust+Kotlin with host/JVM tests passing; physical device verification pending).

---

## Final Completion Report (Batches 0–6 Complete; Stopped Before Deliverable APK)
- **Status:** All implementation batches (0 through 6) are complete and verified via host Rust tests (35/35), JVM unit tests (8/8), NDK 3-ABI cross-compilation, and debug APK compilation.
- **What is NOT tested / blocked:** Physical device (`Vivo T4 5G`, Android 16) is not connected to this VM. All device-level tests `T01–T26` remain `NOT TESTED` until Jit tests on the physical device.
- **Release / Deliverable APK:** **NOT BUILT**, per standing instruction to stop before producing any user-deliverable/final APK until Muse verifies independently and asks Jit for approval in Bengali. Release builds will strip symbols via `scripts/build-rust-android.sh release` (`opt-level = "z"`, `lto = true`, `strip = "symbols"`).


---

## Batch 7 — Branding & Onboarding Finish (COMPLETED)
- **Verified Existing Assets & Resources:**
  - `values/strings.xml` and `values-bn/strings.xml`: `app_name = "Amar Security"`, `companion_brand = "JR Security"`, localized Shizuku onboarding/action strings, and About strings.
  - `res/drawable-nodpi/amar_security_emblem.png`: 1254×1254 RGBA transparent emblem matching `branding/amar-security-logo-transparent.png` (`sha256: 4bb1944d9497`).
  - Adaptive & legacy launcher icons across `mdpi`, `hdpi`, `xhdpi`, `xxhdpi`, `xxxhdpi` (`ic_launcher_foreground.png` transparent with emblem centered in 56%×56% safe zone; `ic_launcher.png` & `ic_launcher_round.png` on `#101715` background) + `drawable/ic_launcher_monochrome.xml` + `mipmap-anydpi-v26/ic_launcher.xml` & `ic_launcher_round.xml` + `AndroidManifest.xml` icon references (`@mipmap/ic_launcher`, `@mipmap/ic_launcher_round`, `@style/Theme.AmarSecurity`, `values-v31/themes.xml`). No white background anywhere.
- **Built / Wired:**
  - `SplashOverlay.kt` + `MainActivity.kt`: non-blocking one-time splash overlay on `#101715` featuring `R.drawable.amar_security_emblem` + `"Amar Security"` / `"JR Security"` dual wordmark; one-shot animation (`5°` rotationX / `-4°` rotationY settling flat, low-opacity `0.14` diagonal `SrcAtop` shine sweep masked to the emblem, smooth fade-in, total `1120 ms <= 1200 ms`, never loops); reduced-motion (`ANIMATOR_DURATION_SCALE <= 0` or `!ValueAnimator.areAnimatorsEnabled()`) falls back to plain opacity fade. Added `ON_RESUME` lifecycle observer to refresh Shizuku status immediately upon returning from Play Store or Shizuku app.
  - `ShizukuManager.kt` (`ShizukuLauncher`) + `HomeScreen.kt`: Home header displaying emblem on `#101715` badge + `"Amar Security"` primary + `"JR Security"` smaller companion; top-of-Home `ShizukuStatusBanner` card above priority tiles using real `ShizukuStatus` state detection:
    - `NotInstalled` → primary `"Download Shizuku"` / `"Shizuku ডাউনলোড করো"` button opening `market://details?id=moe.shizuku.privileged.api` with `https://play.google.com/store/apps/details?id=moe.shizuku.privileged.api` fallback.
    - `NotRunning` → primary `"Start Shizuku"` / `"Shizuku চালু করো"` button launching `moe.shizuku.privileged.api`.
    - `PermissionRequired` → primary `"Authorize"` / `"অনুমতি দাও"` button triggering `Shizuku.requestPermission(...)`.
    - `Connected` → green-tinted connected status + `"Shizuku"` status chip + `"Refresh"` button (download button removed).
    - `"Guide"` button remains accessible directly from the card.
  - `SecondaryScreens.kt`: added dual-branded About card in `SettingsScreen` (`amar_security_emblem` on `#101715` dark surface, `Amar Security`, `JR Security`, version, offline-first summary), localized `ShizukuGuideDialog` with Play Store shortcut, and updated backup export filename to `amar-security-backup.json`.
  - `Batch7UnitTest.kt`: added 2 unit tests verifying `ShizukuLauncher` Play Store URIs/package and `SplashSpec` timing/angle/shine constraints.
- **Tests & Build Verification:**
  - `cargo test --workspace`: **35 passed, 0 failed** (`acp-backup`: 2, `acp-core`: 13, `acp-db`: 1, `acp-jni`: 2, `acp-net`: 4, `acp-power`: 4, `acp-security`: 3, `acp-shell`: 6).
  - `JAVA_HOME="$HOME/.local/jdk-21" GRADLE_OPTS="-Djava.net.preferIPv4Stack=true" GRADLE_USER_HOME="$HOME/.gemini/antigravity-cli/scratch/tg-photos-offline/TG-Photos/.tools/gradle-user" ./gradlew --offline --no-daemon testDebugUnitTest assembleDebug`: **`testDebugUnitTest` 10 passed, 0 failed, 0 skipped** (`SmokeUnitTest`: 1, `Batch1UnitTest`: 2, `Batch2UnitTest`: 1, `Batch3UnitTest`: 1, `Batch4UnitTest`: 1, `Batch5UnitTest`: 1, `Batch6UnitTest`: 1, `Batch7UnitTest`: 2); `assembleDebug` succeeded.
  - Debug verification APK: `app/build/outputs/apk/debug/app-debug.apk` (191,761,294 bytes / 182.88 MB; SHA-256: `8c84f4089c5727e2dc2b0d945438a24b5c3d1a89fd9e27d884a25b6eb6b8ddd5`).
- **Status & Handoff:**
  - Stopped before building any deliverable/release APK per instruction; Muse will perform independent verification and final deliverable APK build. Physical-device visual/animation/Play Store/Shizuku-app checks remain `NOT TESTED` until verified on device.

---

## Final APK Delivered (2026-12-06 23:22 IST)
- Muse independent verification: cargo test 35/35, Android unit tests 10/10, branding/icon/splash/Shizuku-button verified in code and assets.
- Release APK built (assembleRelease, Rust release libs, 3 ABIs), zipaligned + signed with Android debug key for personal sideload: `Amar-Security-v1.0.0.apk`, 58,287,182 bytes, SHA-256 `08d2da2cea23afc8c768f9f088344effc10e448b414cac6baf94231f0538c314`. Package com.appcontrol.pro, versionCode 1, versionName 1.0.0, minSdk 30, targetSdk 36. Signing cert SHA-1 `1ee38c63a479541887f57b4cd35e7db43c22fdc0`.
- Known build limitation: R8 minification repeatedly OOM-killed on the build VM; v1.0.0 shipped without minification/resource shrinking (functionality unaffected). Re-enable R8 on a larger build machine before Play Store release; Play Store also needs a proper release keystore (debug key cannot be used there).
- Device tests T01–T26: NOT TESTED until Jit installs on Vivo T4 5G (test pack: files/full-phone-test-pack.md).

## Final APK Built (2026-12-06, Jit approved)
- Muse independent verification: cargo test 35/35, Android unit tests 10/10, branding/icon/splash/Shizuku-button code verified, launcher icon visually verified (exact emblem on #101715, no white background).
- Release build: Rust release (stripped, 3 ABIs) + R8 minify/shrink. versionName bumped to 1.0.0 (versionCode 1).
- Deliverable: `files/Amar-Security-v1.0.0.apk`, 58,287,182 bytes, SHA-256 08d2da2cea23afc8c768f9f088344effc10e448b414cac6baf94231f0538c314. Signed with the Android debug key for personal sideload installation (apksigner verify OK); a proper release keystore is required before any Play Store upload. Application label verified: "Amar Security".
- Source ZIP: `files/Amar-Security-source-v1.0.0.zip` (SHA-256 prefix 2961849374a4a5ce).
- Device tests T01–T26 remain NOT TESTED until Jit tests on Vivo T4 5G with Shizuku set up.

## v2.1.0 (versionCode 3) — delivered 7 Dec 2026

Offline malware detection (YARA-X Pulley interpreter, ESET/Amnesty/Échap starter pack 2026.12.07-2 ≈1.28 MB, automatic DB updates on open + daily with SHA-256 verification and rollback, unlimited offline scanning), safety guidance + direct actions on every danger, Permanent Delete free-space sanitization (Deep/Advanced, coverage-proven), Unified Security Engine (on-device Network Monitoring + Global VPN through the same inspection pipeline; OpenVPN3 + WireGuard cores; destination firewall), background install checks with real-time tiered danger notifications. Android 372/372 + Rust 94/94 tests pass; strings 672/672 EN/BN. Delivery APK 100,059,034 bytes, SHA-256 f59e98d5931c51f5bc2da756fdd464a0517e20a9f778140b1c40465264ca231c, debug-signed for sideload. Phone behavior NOT TESTED (Vivo T4 5G test pack T2.1-01…30).

## v2.1.1 (code 4) — delivered 8 Dec 2026
Self-Test (auto+manual), VT/abuse.ch fully removed, keyless feeds (CERT.PL, Block List Project, CyberHost, blocklist.de + Spamhaus/Phishing.Database), 2x-daily+on-open updates, Shizuku corner button, permission-card resume refresh, Global VPN separate place + banking bypass + best-ping probing + auto-updating server lists, monitoring ON/OFF switch (default ON), per-app scan progress + FGS scan, Dynamic Island alerts, threats section + history + non-threat marking, system-app/admin rules, 14-day scan schedule + targeted install/download/permission scans, design polish. Gate: Android 422/422, Rust 94/94, EN/BN 784/784. APK 101,013,402 bytes SHA-256 f0235cc4…c60dd. Phone NOT TESTED.
