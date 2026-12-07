# Development evidence
All 183 feature requirements remain in scope. Initial implementation only; no feature is certified SUPPORTED until tested on the specified Android/device build. Original ZIP contains the authoritative feature matrix and UI reference; this initial commit does not yet include the complete original handoff files.
 
Implemented source (not compiled/tested yet):
- F001 inventory, subset F002/F003 search/user/system filter; F016 native settings routes; partial F017/F019/F020/F022/F025 package details.
- F014 Shizuku connection status/consent only, not privileged UserService.
- F006–F013, F180–F183: Rust pure planning/exclusion rules and tests, no actual privileged writes; reviewed-system UI flow not implemented.
- F027/F028 policy suggestions, not applied.
- Partial F055 battery temperature/voltage; F124/F128/F130 static indicators, not malware detection.
- Partial F170/F172/F176/F177/F178/F179 native UI/status, offline-only design and documentation.
 
Unimplemented: remaining scope including actual background/notification mutation, power profiles and automation, reviewed system app classification/evidence and bulk approvals, secure journal/readback/undo, VPN forwarding/firewall, runtime permission controls, APK tools, full battery and security diagnostics, complete localization and accessibility validation. Do not represent these as working. No fake values.
 
Build target pinned to API 35 and NDK 27.2 as an initial toolchain; API 36 compile/target migration and Android 16 compatibility must be verified. GitHub Actions configuration and Gradle wrapper are still needed. Host environment lacks Rust/Gradle/Android SDK. No final APK built. Before final APK obtain explicit user approval in Bengali.

## Development update
- Global fixed top header includes state-aware Shizuku Download/Open/Authorize/Manage action; verified official Google Play URL and HTTPS fallback. Requires user installation and explicit authorization; no silent install.
- Finite startup 3D tilt/fade/scale and card size animation added; actual runtime rendering unverified. Approved logo artwork remains pending binary import at app/src/main/res/drawable-nodpi/brand_approved.webp; original approved PNG should be retained in design/brand. Do not substitute another design.
- Android-reported foreground usage and battery-optimization exemption, signing certificate digest, UID scope and conservative Rust protection classifier added. Foreground usage is not proof of background activity; system role discovery deliberately marked incomplete.
- Earlier Rust unit tests and Clippy passed. Android CI failed initially because sdkmanager was missing, then because SDK setup requested removed legacy tools. Workflow now pins setup-android v4.0.3 and platform-tools explicitly; outcome pending. No APK assembled.
- Direct background and notification mutation, VPN forwarding, database, rollback, automation, full feature matrix coverage, device validation and complete localization remain unfinished.

## Approved old APK cancelled — next implementation batch
The owner canceled the previous test APK and requested all 183 features before the next APK. Do not assemble or publish an incomplete replacement as the final app.
- Added a bounded current-user Shizuku v13+ shell-mode read-only service for RUN_ANY_IN_BACKGROUND, strict Rust parser, JNI bridge and on-demand UI. Actual device behavior not verified.
- Added optional OS-authorized notification listener with current-user package event counts only, in-memory, reset on reconnect/day change. No content persistence; reposts can count as events.
- Added four Rust profile previews and scoped selection/counts in app lists. These are advisory; not working privileged mutations or eligible system-app approvals.
- Run #31 verified earlier source compilation, unit tests and lint (0 errors, 4 warnings). New code requires fresh CI. No APK for this batch yet.
- Remaining critical work: actual reversible supported background/notification operations, full role and OEM capability qualification, durable transactional journal, forwarding VPN/firewall, automation, many advanced permissions/security/diagnostics features, localization and approved binary artwork, actual device and integration testing. Retain every feature ID F001–F183.

## Snapshot and local firewall batch
- Run #63 (source bb582f937ce5855ab1858da100293506a9171db4): both Android and Rust jobs passed; 38 Rust tests, 0 lint errors, 4 lint warnings. Snapshot capture/diff/export/delete, app storage inspection and APK archive export are compiled but not device-certified.
- New local firewall: explicit user consent, one eligible ordinary app routed into a local discard-only VPN, no packet content retained or forwarded. Rust eligibility checks; Android lifecycle, foreground notification and stop action. Reject system/protected/shared-UID/other-profile or unverified target; no always-on or lockdown. Does not implement general VPN forwarding, domain filtering, per-network or multi-app rules. OEM/device behavior and VPN interaction must be tested. Android/Play foreground-service and VPN policy review remains necessary.
- Still not implemented or verified: direct privileged background/notification mutation and readback/undo, system-app review and supported OEM adapters, full automation, persistent transactional journal, general firewall scope, remaining features, localization and selected artwork import. No final APK authorization for an incomplete batch.

## Reversible background control batch
- Run #72 verified prior single-app local VPN firewall source compilation, Rust tests and Android lint. Runtime network behavior remains untested.
- Added narrowly scoped ADB Shizuku package-level RUN_ANY_IN_BACKGROUND allow/ignore mutation. Rust strictly parses recognized package/default modes and rejects UID overrides, unknown and other modes. Service checks caller, installed package identity, role evidence, UID and requested mode before executing fixed commands; rechecks afterward. Explicit user preview and confirmation required. No actual device write performed during development.
- Added per-package atomic private undo record saved before mutation; uncertain outcomes retain original-mode evidence. Undo only when identity/current mode matches; explicit discard is possible. Undo restores observed AOSP mode, not a full AppOps history or OEM configuration. Shell UserService context, JNI availability, role probes and actual device behavior still require testing.
- Protected handoff messaging packages, selected active privileged roles and VPN service providers. Non-essential system apps remain excluded pending full dependency review and supported OEM capability evidence.
- Added device capability scanner (JNI self-check, current profile, Shizuku, Usage Access, notification listener, VPN consent, selected role evidence, ADB setting).
- Remaining critical P0: OEM-specific full background Always Allow/Smart/Restricted mapping and idle exemption readback, direct notification On/Off with permission flags and safe undo, per-target batch transactions and system-app inclusion review. Remaining P1–P3 and localization, final approved artwork, device integration testing and 183-feature certification remain unfinished. No final APK.

## Bulk control and recovery review batch
- Run #73 passed both Android and Rust jobs for the preceding reversible-background source. No device certification.
- Added explicit bulk AOSP background preview/apply, maximum 20 selected apps per batch. Each target gets fresh identity/role/mode/recovery checks, separately persisted undo evidence, and typed result. Stops on the first non-verified result; cancellation does not revert previously verified changes. Not an all-or-nothing transaction.
- Added notification settings review queue using Android's own per-app Settings, and fresh POST_NOTIFICATIONS grant evidence on return where applicable. Not a privileged notification on/off or full channel-state adapter.
- Added Recovery Center listing persisted per-package records, including unreadable and missing/changed identity evidence. Added fresh local identity verification before mode reads. No automatic restore of changed identities.
- Power Saver can navigate to manually selected bulk AOSP allow/restrict, not automatic profile execution. System apps remain excluded from privileged writes. Exact OEM state and implicit AppOps history not restorable. Still pending: complete notification permission/flag adapter, safe non-essential system app controls, automation, expanded firewall, full feature-matrix acceptance, branding/localization and device validation. No final APK.

## Per-app network, permission audit and activity history batch
- Run #75 (f22bfca3775c7a73822f5f60606848e0cfb9a324): both Android and Rust validation jobs passed.
- Added on-demand OS-provided per-UID Wi-Fi/mobile traffic history for 1/7/30 days, gated by Usage Access and fresh current-user identity/single-package UID checks. Rust performs bounded checked aggregation. Missing buckets are unavailable, not zero. Historical UID reuse/coarse buckets and OEM visibility limit attribution; no endpoint or live packet evidence.
- Added permission metadata and fresh grant evidence with dangerous-permission filter, detected enabled accessibility/admin/notification-listener roles and native special-access settings navigation. Special permission declaration is not authorization. No privileged permission mutation.
- Added on-demand recent Android UsageEvents activity/foreground-service timeline (bounded to 100 displayed events and 100000 scanned, after last package update), latest use time and own CPU/PSS/UID traffic/standby diagnostics. Not an app background-duration or battery-usage estimate.
- This batch adds partial source coverage, not device-certified feature completion. Direct app-level notification on/off/undo, OEM-specific background and reviewed-system controls, automation, broader firewall, acceptance tests, localization and approved logo asset remain release blockers. No final APK.

## Consolidated notification, power and preinstalled-app review batch
- Run #76: Android compile/lint passed; 52 Rust tests passed; Rust Clippy failed on two chunks_exact findings. Fixed network aggregation with as_chunks in this batch. New CI is required.
- Added Android 13+ direct POST_NOTIFICATIONS grant/revoke adapter for ordinary, eligible apps targeting API 33+. Strict Rust parser accepts only the exact selected package's primary-user runtime permission with recognized non-fixed flags. Compare before writing, cross-check PackageManager grant and flags afterward, retain original evidence before every write, and undo only when identity and exact observed state match. No flag clearing, forced policy override, arbitrary commands or runtime device writes by development. Individual and 20-app confirmed bulk controls; native settings fallback remains. Unsupported OEM output and flags excluded; this does not control exempt notification types, DND or channels.
- Added local 7-day/336-sample battery history, observed charge/drain interval analysis, Rust thermal/low-battery/night/charging/screen-off advisory conditions, and explicitly enabled nominal 30-minute JobScheduler sampling (not reboot-persisted; OS may defer). No unattended app mutations. Intervening screen and charging states are unknown; not continuous background-duration evidence or battery-life prediction.
- Connected selected power profile suggestions to per-app confirmed AOSP allow/ignore previews; Smart Control remains excluded rather than simulated, notifications unchanged.
- Added preinstalled-app role, signing, UID, manifest and shared-library dependency evidence, power-exemption checks, explicit identity-bound review intent and reviewed-system filter. Updated-system, platform-signed, privileged-path, dependent and unknown packages are excluded. OEM runtime dependency coverage is not certified; system-app privileged writes still disabled.
- This is a substantial source batch, not completion of all 183 requirements. Device support, OEM mapping, advanced permissions/AppOps, APK installation/freeze/restore, full traffic-forwarding firewall and automation, localization, approved artwork integration, and other unmapped features remain outstanding. No final APK.
