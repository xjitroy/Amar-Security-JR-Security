package com.appcontrol.pro.v2.domain

/**
 * Amar Security v2 — core domain types.
 *
 * Shapes follow `hidden_files/v2/contracts.md` §2 exactly; the coordinator and
 * the UI/engine agents compile against these names. Additive types needed by
 * the controls data layer (OpResult, BgDataState, BatteryRawState, bulk
 * aggregation) live here as well so every layer shares one vocabulary.
 */

// ---------------------------------------------------------------------------
// Contract types (contracts.md §2 — do not rename)
// ---------------------------------------------------------------------------

enum class BatteryMode { DISABLE, SMART, ALWAYS_ALLOW }

/**
 * Why an app's battery mode cannot be changed at all (v2.1.4
 * action-availability rule): such apps present no selectors —
 * the row shows this reason instead of dead circles. Mirrors the
 * gateway's static battery exclusions so the Shizuku and
 * No-Shizuku paths agree on which apps are controllable; the
 * Shizuku path additionally hides them via its capability probe.
 */
enum class BatteryUnchangeableReason {
    /** Core system UID (< 10000): Android offers no battery modes. */
    SYSTEM_UID,

    /** Persistent always-running system app. */
    PERSISTENT,

    /** Device/profile owner (management) app. */
    DEVICE_OWNER,

    /** Default home/dialer/SMS/keyboard app — background protected. */
    ROLE_HOLDER,

    /** Fixed system battery exemption (detected on the Shizuku path). */
    FIXED_EXEMPTION,

    /** Package no longer installed/readable. */
    PACKAGE_MISSING,
}

enum class DangerSeverity { CRITICAL, HIGH, MEDIUM, LOW }

enum class DangerKind {
    FLAGGED_COUNTRY, SENSITIVE_COMBO, HIDDEN_APP,
    EXCESS_NOTIFICATIONS, EXCESS_BG_DATA, EXCESS_BG_BATTERY, SIDELOADED_RISK,
    ACCESSIBILITY_ACTIVE, DEVICE_ADMIN_ACTIVE,
    DEVICE_POSTURE,
    // Behavior Detection Engine (Jit spec addition, 7 Dec 2026): per-app
    // behavior anomalies vs the app's own 7-day baseline, and destinations
    // matched against public keyless threat feeds (Spamhaus DROP,
    // Phishing.Database) and the offline indicator databases.
    BEHAVIOR_ANOMALY, NETWORK_THREAT_FEED,
    // v2.1 offline malware detection (Jit, 7 Dec 2026 19:58): on-device
    // YARA-X/hash matching (ESET malware-ioc + Amar heuristics) and
    // indicator matching against Amnesty spyware + Échap stalkerware
    // databases. See hidden_files/v2/v21-offline-spec.md.
    OFFLINE_MALWARE, KNOWN_SPYWARE, KNOWN_STALKERWARE,
}

data class AppRef(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val versionCode: Long,
    val installer: String?,
    val firstInstallMs: Long,
    val lastUpdateMs: Long,
    val hasLauncher: Boolean,
)

/**
 * Where a preinstalled app comes from (v2.1.2 OEM handling, Jit
 * 8 Dec 2026 01:28). Android core and Google system apps stay
 * silent for permission findings; OEM (phone-maker) preinstalled
 * apps are monitored and actionable. Classification evidence and
 * rules live in `SystemAppClassifier` (engine layer, pure).
 */
enum class SystemAppClass {
    /** User-installed app — normal threat rules. */
    USER,

    /** AOSP/platform system app (Android core). */
    AOSP_CORE,

    /** Google system app (Play services, Play Store, …). */
    GOOGLE_SYSTEM,

    /** Phone-maker preinstalled app (Vivo, Xiaomi, Samsung, …). */
    OEM_PREINSTALLED,

    /**
     * System app whose origin could not be proven. Treated as core
     * (silent) — Amar never accuses a core component it cannot
     * distinguish from the platform.
     */
    UNKNOWN_SYSTEM,
    ;

    /** True for classes that stay silent for permission findings. */
    val isCoreSilent: Boolean
        get() = this == AOSP_CORE || this == GOOGLE_SYSTEM || this == UNKNOWN_SYSTEM

    val isOem: Boolean get() = this == OEM_PREINSTALLED
}

data class Danger(
    val id: String,
    val app: AppRef?,
    val kind: DangerKind,
    val severity: DangerSeverity,
    val title: String,
    val reason: String,
    val evidence: String,
    val action: DangerAction?,
    /** v2.1 firewall: matched destination for ALLOW_DESTINATION actions. */
    val destinationHost: String? = null,
    val destinationIp: String? = null,
    /**
     * v2.1.2 OEM handling: origin class of [app], resolved by the
     * scan engine's threat-policy pass. Defaults to [SystemAppClass.USER]
     * for producers that run before classification.
     */
    val systemClass: SystemAppClass = SystemAppClass.USER,
    /**
     * v2.1.2 OEM handling: granted sensitive permissions the
     * "Remove permission" action revokes (runtime permissions only).
     * Empty when permission removal is not the action path.
     */
    val targetPermissions: List<String> = emptyList(),
    /**
     * v2.1.4 (Worker D): structured inputs for the plain-language
     * threat explanation. The UI builds its simple "why" sentence
     * from these facts — never by parsing the technical [evidence]
     * string, and never showing raw permission names, risk scores
     * or confidence jargon on the card face. Null for dangers that
     * are not permission-driven; the UI falls back to per-kind
     * plain templates.
     */
    val permissionRisk: PermissionRiskInfo? = null,
    /**
     * v2.1.4 mitigation honesty (audit C): a containment action
     * (background data off, data/Wi-Fi off, firewall block) is
     * verified active, but the underlying access remains. A
     * mitigated finding stays listed as mitigated — never
     * presented as resolved — and deducts half its warning
     * weight (see ScoreEngine). Resolved means the access
     * itself is gone (permission removed, special access off,
     * app disabled/uninstalled) and the finding disappears.
     */
    val mitigated: Boolean = false,
    /**
     * v2.1.4 (checker D-7): structured facts behind the
     * technical evidence, so the UI renders the evidence in
     * the app language instead of showing the engine's
     * English [evidence] sentences. Null when the producer
     * has no structured form (feed/behavior passthrough);
     * the UI then falls back to [evidence].
     */
    val evidenceFacts: EvidenceFacts? = null,
)

/** One scored line of a permission-risk breakdown. */
data class EvidenceBreakdownPart(
    /** PERMISSION, COMBO, SIDELOADED, TRUSTED_STORE, SIGNER_MATCH, OEM_PREINSTALLED, OLD_SDK, BEHAVIOR. */
    val kind: String,
    /** Permission id for PERMISSION parts. */
    val permissionId: String? = null,
    val points: Int,
    /** PERMISSION parts: anomalous vs partly-expected fit. */
    val anomalous: Boolean = true,
)

/** One offline-database match behind a malware evidence line. */
data class OfflineMatchFact(
    val source: String,
    /** hash, yara, ip, host, or other. */
    val matchKind: String,
    val ruleOrIndicator: String,
    /** Feed-provided technical note (kept verbatim). */
    val note: String = "",
)

/**
 * Structured evidence facts (checker D-7). Every field is a
 * measured fact or identifier — never a pre-built sentence —
 * so the UI can compose the evidence in EN or BN.
 */
data class EvidenceFacts(
    val score: Int? = null,
    val breakdown: List<EvidenceBreakdownPart> = emptyList(),
    val purposeKnown: Boolean = false,
    /** PREINSTALLED, SIDELOADED, STORE, UNKNOWN, or empty. */
    val origin: String = "",
    /** Store display name (proper noun) for STORE origin. */
    val storeName: String? = null,
    /** ACCESSIBILITY, DEVICE_ADMIN, NOTIFICATION_LISTENER, OVERLAY. */
    val specialAccess: List<String> = emptyList(),
    val destinations: List<String> = emptyList(),
    val countries: List<String> = emptyList(),
    val totalBytes: Long? = null,
    val lastSeenAgeDays: Int? = null,
    val notifNewPerDay: Double? = null,
    val notifEventsPerDay: Double? = null,
    val notifThreshold: Int? = null,
    val bgBytes7d: Long? = null,
    val totalBytes7d: Long? = null,
    val bgSharePercent: Int? = null,
    val lastOpenedDaysAgo: Int? = null,
    val wakelockMinPer24h: Double? = null,
    val alarmWakeupsPerDay: Double? = null,
    val standbyBucket: Int? = null,
    val securityPatch: String? = null,
    val patchAgeDays: Int? = null,
    val buildTags: String? = null,
    val impersonatedName: String? = null,
    val sensitivePermissionIds: List<String> = emptyList(),
    val connectionCount: Int? = null,
    val distinctDays: Int? = null,
    val changeableCount: Int? = null,
    val flaggedCount: Int? = null,
    val windowDays: Int? = null,
    val offlineMatches: List<OfflineMatchFact> = emptyList(),
    val apkSha256: String? = null,
    val withOverlay: Boolean = false,
    val sideloaded: Boolean = false,
    // Behavior findings (D-7): rule key + measured metrics.
    val behaviorRule: String = "",
    val behaviorMetrics: Map<String, Double> = emptyMap(),
    // Threat-feed findings (D-7).
    val feedNames: List<String> = emptyList(),
    val feedMatchedValues: List<String> = emptyList(),
    val feedTxBytes: Long? = null,
    val feedRxBytes: Long? = null,
    val feedBlocked: Boolean = false,
    val feedCompromised: Boolean = false,
    val feedWeakOnly: Boolean = false,
    val feedCritical: Boolean = false,
    val feedCriticalFloorBytes: Long? = null,
    val feedNotOpenedRecently: Boolean = false,
    val feedBanking: Boolean = false,
    /** Feed-provided technical note (kept verbatim). */
    val feedDetail: String = "",
    // Network-behavior findings (D-7 residual): rule key in
    // [behaviorRule] ("rare-destination" / "doh-bypass" /
    // "odd-hour"), byte metrics in [behaviorMetrics], hosts in
    // [destinations]; the fields below carry the rest.
    /** DoH provider display names (proper nouns) for doh-bypass. */
    val dohProviders: List<String> = emptyList(),
    /** A matched DoH resolver is retired (stale hardcoded resolver). */
    val dohRetired: Boolean = false,
    /** Latest night-activity time "HH:mm" for odd-hour. */
    val nightLatestTime: String = "",
    /** Night activity repeated across several nights. */
    val nightRepeated: Boolean = false,
    // Protection-database warning (D-7 residual).
    /** Last successful database update epoch ms (null = never). */
    val dbLastUpdatedMs: Long? = null,
    /** Verification failed and automatic repair did not succeed. */
    val dbUnrecoverable: Boolean = false,
    // Downloaded-APK malware (D-7 residual round 2).
    /** Downloaded file name (proper noun) for download dangers. */
    val downloadFileName: String = "",
)

/**
 * Structured permission-risk facts behind a warning (v2.1.4):
 * what the app appears to be for, which granted permissions drove
 * the warning (worst first), and which known-bad combination
 * patterns fired. Permission ids are full `android.permission.*`
 * strings (including the special-access ids BIND_ACCESSIBILITY_
 * SERVICE / BIND_DEVICE_ADMIN / BIND_NOTIFICATION_LISTENER_
 * SERVICE / SYSTEM_ALERT_WINDOW); the UI maps each id to plain
 * words. [purposeKey] is the engine's AppPurpose name (e.g.
 * "PHOTOGRAPHY_MEDIA"); an unrecognized or "UNKNOWN" key renders
 * as the plain "most apps don't need this" wording — confidence
 * is never shown to the user.
 */
data class PermissionRiskInfo(
    val purposeKey: String,
    val drivingPermissions: List<String>,
    val comboKeys: List<String>,
    /**
     * v2.1.4 (Worker E): driving permissions that can actually be
     * changed for this app (runtime-revocable or changeable
     * special access). The UI suggests removal only for these;
     * a driving permission absent here has no working toggle.
     */
    val actionablePermissions: List<String> = emptyList(),
    /**
     * v2.1.4 (Worker E): engine ActionKind name of the best
     * available action for this finding (e.g.
     * "REVOKE_RUNTIME_PERMISSION", "BACKGROUND_DATA_OFF"), or
     * null when no action addresses it (such findings are not
     * listed for system apps). UI maps the key to its action.
     */
    val bestActionKey: String? = null,
    /**
     * v2.1.4 (Worker D): engine ActionKind names of ALL truly
     * available actions for this finding, best first
     * (BestActionSelector.ordered). Threat Details lists them;
     * the card suggests the first. Empty for findings stamped
     * before this field existed (UI falls back to guidance
     * ladders filtered by the same availability rules).
     */
    val availableActionKeys: List<String> = emptyList(),
    /**
     * v2.1.4 (audit B3): special accesses granted on paper but
     * currently OFF (e.g. draw-over-apps flag-granted while the
     * AppOps state is off). Never claimed as "can …" on the
     * card; Threat Details distinguishes granted vs active in
     * plain words.
     */
    val inactivePermissions: List<String> = emptyList(),
)

enum class DangerAction {
    DISABLE_NOTIFICATIONS, RESTRICT_BG_DATA, DISABLE_BG_BATTERY,
    DISABLE_APP, UNINSTALL_APP, OPEN_SETTINGS,
    /** v2.1.2 OEM handling: revoke [Danger.targetPermissions]. */
    REVOKE_PERMISSIONS,
    /** v2.1.4: turn the app's mobile-data network off (per-app network management page). */
    TURN_OFF_DATA_NETWORK,
    /** v2.1.4: turn the app's Wi-Fi access off (per-app network management page). */
    TURN_OFF_WIFI,
}

/**
 * Info-level note (v2.1.2 trusted-apps rule, Jit 8 Dec 2026
 * 01:25): a behavior finding (excess notifications / background
 * data / background battery / behavior anomaly) on a *verified
 * trusted* app. Info notes are never threats: they never enter
 * [ScanReport.dangers], never deduct score, and never alert.
 * They render in a quiet "Info" section under Threats so the
 * behavior stays visible without being declared a threat.
 */
data class InfoNote(
    /** Stable id: `info-<source danger id>`. */
    val id: String,
    val packageName: String,
    val appLabel: String,
    val title: String,
    val reason: String,
    val evidence: String,
    /** The behavior kind this note was converted from (merge scoping). */
    val sourceKind: DangerKind,
    /**
     * v2.1.4 (Checker 1 D-1): structured plain-language inputs
     * carried from the source danger so the UI renders the
     * note's reason in the app language (from sourceKind +
     * these facts) instead of the engine's English [reason].
     * [reason]/[evidence] remain as the technical fallback.
     */
    val permissionRisk: PermissionRiskInfo? = null,
    val targetPermissions: List<String> = emptyList(),
    /**
     * D-7 residual round 2: structured technical-evidence
     * facts carried from the source danger, so a kept-safe
     * history record rebuilt from this note keeps localized
     * Technical details instead of the English [evidence].
     */
    val evidenceFacts: EvidenceFacts? = null,
)

data class ScanReport(
    val score: Int,
    val dangers: List<Danger>,
    val appsScanned: Int,
    val scannedAtMs: Long,
    val trackingUsed: Boolean,
    val notes: List<String>,
    /** v2.1: offline engine contributed to this report. */
    val offlineUsed: Boolean = false,
    /** v2.1: offline DB pack version used, when [offlineUsed]. */
    val offlineDbVersion: String? = null,
    /** v2.1.2: trusted-app behavior notes (info only, never scored). */
    val infoNotes: List<InfoNote> = emptyList(),
)

data class FlowRecord(
    val uid: Int,
    val packageName: String?,
    val host: String?,
    val ip: String,
    val country: String?,
    val protocol: String,
    val txBytes: Long,
    val rxBytes: Long,
    val firstSeenMs: Long,
    val lastSeenMs: Long,
    /** v2.1 firewall: destination was blocked by policy (never silent). */
    val blocked: Boolean = false,
    /** v2.1 firewall: destination matched a threat indicator. */
    val threatMatch: Boolean = false,
    /** Blocked by the flagged-country rule, awaiting user review. */
    val flaggedBlocked: Boolean = false,
    /** v2.1 unified engine: flow egressed through the Global VPN tunnel. */
    val viaTunnel: Boolean = false,
)

data class DnsOption(
    val id: String,
    val name: String,
    val purpose: String,
    val hostname: String,
)

// ---------------------------------------------------------------------------
// Operation results (contracts.md §1 — verify-after-write reporting)
// ---------------------------------------------------------------------------

/**
 * Outcome of a privileged write after verify-after-write readback.
 *
 * - [Success]: the write was applied AND the readback confirms the target state.
 * - [Failed]: the write or its readback proves the target state was NOT reached;
 *   [Failed.reason] carries the human-readable cause (never swallowed).
 * - [Unverified]: the write was issued but readback could not confirm or deny
 *   the result (e.g. Shizuku binder died during verification, or a secondary
 *   reinforcement such as a standby-bucket write did not stick while the
 *   primary lever verified). Callers must surface this honestly instead of
 *   claiming success.
 */
sealed class OpResult {
    data object Success : OpResult()
    data class Failed(val reason: String) : OpResult()
    data object Unverified : OpResult()

    val succeeded: Boolean get() = this is Success

    /** Failure reason when this is [Failed]; null otherwise. */
    val failureReason: String? get() = (this as? Failed)?.reason
}

// ---------------------------------------------------------------------------
// Controls-layer types
// ---------------------------------------------------------------------------

/** AppOps mode tokens as printed by `cmd appops get`. */
enum class AppOpMode {
    ALLOW, IGNORE, DENY, DEFAULT, FOREGROUND, UNKNOWN;

    companion object {
        fun fromToken(token: String?): AppOpMode = when (token?.trim()?.lowercase()) {
            "allow" -> ALLOW
            "ignore" -> IGNORE
            "deny" -> DENY
            "default" -> DEFAULT
            "foreground" -> FOREGROUND
            else -> UNKNOWN
        }
    }

    /** Shell token for `cmd appops set` (null for UNKNOWN — never written). */
    val shellToken: String?
        get() = when (this) {
            ALLOW -> "allow"
            IGNORE -> "ignore"
            DENY -> "deny"
            DEFAULT -> "default"
            FOREGROUND -> "foreground"
            UNKNOWN -> null
        }
}

/**
 * Effective per-app background-data state, distinguishing Amar's own
 * restriction from the global Data Saver (feasibility-android.md §2).
 * The underlying mechanism blocks background traffic on metered networks only.
 */
enum class BgDataState {
    /** UID is on the restrict-background blacklist (per-app restriction). */
    RESTRICTED,

    /** Not blacklisted, but global Data Saver is on and the UID is not whitelisted. */
    RESTRICTED_BY_DATA_SAVER,

    /** Background metered data is allowed. */
    ALLOWED,
}

/**
 * Raw battery-control levers for one package, exactly as read back from the
 * system. Recorded before the first v2 change so "restore original" and
 * honest classification are possible (feasibility-android.md §3).
 */
data class BatteryRawState(
    val runAnyInBackground: AppOpMode,
    val runInBackground: AppOpMode,
    /** Numeric standby bucket (5 exempted, 10 active, 20 working_set, 30 frequent, 40 rare, 45 restricted, 50 never); null when unreadable. */
    val standbyBucket: Int?,
    /** True when the app is exempt from battery optimizations (Doze whitelist). */
    val whitelisted: Boolean,
    /** True when the whitelist entry is a ROM-fixed `system,` entry (cannot be removed). */
    val whitelistedBySystem: Boolean,
)

// ---------------------------------------------------------------------------
// Private DNS providers (v2-spec.md feasibility corrections §5 — authoritative)
// ---------------------------------------------------------------------------

object DnsProviders {
    val AD_BLOCKER = DnsOption(
        id = "adguard_adblock",
        name = "Ad-Blocker",
        purpose = "Blocks ads and trackers (AdGuard DNS)",
        hostname = "dns.adguard-dns.com",
    )
    val SECURE = DnsOption(
        id = "quad9_secure",
        name = "Secure",
        purpose = "Blocks malware and phishing domains (Quad9)",
        hostname = "dns.quad9.net",
    )
    val PRIVACY = DnsOption(
        id = "cloudflare_privacy",
        name = "Privacy",
        purpose = "Fast private DNS (Cloudflare 1.1.1.1)",
        hostname = "one.one.one.one",
    )
    val FAMILY = DnsOption(
        id = "adguard_family",
        name = "Family",
        purpose = "Blocks adult content (AdGuard Family)",
        hostname = "family.adguard-dns.com",
    )

    /** The four provider hostnames shown in the radial picker; Automatic/Off are modes, not providers. */
    val ALL: List<DnsOption> = listOf(AD_BLOCKER, SECURE, PRIVACY, FAMILY)

    fun byHostname(hostname: String?): DnsOption? =
        hostname?.let { host -> ALL.firstOrNull { it.hostname.equals(host, ignoreCase = true) } }
}

// ---------------------------------------------------------------------------
// Bulk result aggregation (pure logic — unit tested)
// ---------------------------------------------------------------------------

data class BulkItemResult(
    val packageName: String,
    val result: OpResult,
)

data class BulkSummary(
    val total: Int,
    val succeeded: Int,
    val failed: Int,
    val unverified: Int,
    val items: List<BulkItemResult>,
) {
    val allSucceeded: Boolean get() = total > 0 && failed == 0 && unverified == 0
    val failures: List<BulkItemResult> get() = items.filter { it.result is OpResult.Failed }
}

// ---------------------------------------------------------------------------
// Smart Scan / Smart Run types (scan-engine layer)
// ---------------------------------------------------------------------------

/**
 * Per-app security signals gathered on-device for Smart Scan.
 * [previousSigningDigest] comes from the persisted package snapshot
 * (v1 audit B18: the v1 drift check never fired because this was never
 * populated). [hasLauncher] is computed directly from PackageManager
 * (v1 audit B18: v1 defaulted it to true when inventory was missing).
 */
data class AppSignals(
    val packageName: String,
    val grantedPermissions: Set<String>,
    val requestedPermissions: Set<String>,
    val isAccessibilityEnabled: Boolean,
    val isDeviceAdminEnabled: Boolean,
    val isNotificationListenerEnabled: Boolean,
    val hasOverlayAccess: Boolean,
    val isDebuggable: Boolean,
    val targetSdk: Int,
    val hasLauncher: Boolean,
    val signingDigest: String,
    val previousSigningDigest: String?,
    val sourceDir: String?,
    val splitCount: Int,
    val isDefaultSms: Boolean,
    val isDefaultDialer: Boolean,
    val isDefaultLauncher: Boolean,
    val isActiveIme: Boolean,
    /** Signing-certificate subject DN (admin allowlist signer check, v2.1.1). */
    val signerSubject: String = "",
    /**
     * SHA-256 of every signing certificate (lowercase hex): union
     * of `apkContentsSigners` and `signingCertificateHistory`, so
     * key-rotation histories match (v2.1.2 trusted-apps rule).
     * Empty when unreadable — trust then never verifies.
     * [signingDigest] (first cert only) stays the drift signal.
     */
    val signingCertSha256s: Set<String> = emptySet(),
    /** FLAG_UPDATED_SYSTEM_APP: preinstalled app updated via a store (v2.1.2). */
    val isUpdatedSystemApp: Boolean = false,
    /** FLAG_PERSISTENT: core persistent process — never disable/restrict (v2.1.2). */
    val isPersistent: Boolean = false,
    /**
     * Granted runtime (dangerous-protection) permissions that can
     * actually be revoked — via Shizuku `pm revoke` or the Settings
     * permission toggle. Signature/privileged permissions are
     * excluded: their toggles are fixed (v2.1.2 OEM actionability).
     */
    val removablePermissions: Set<String> = emptySet(),
    /**
     * v2.1.4: [removablePermissions] was gathered from real
     * protection levels, so an EMPTY set is authoritative ("nothing
     * is revocable"), not "unknown". Without this flag the pure
     * fallback mistook an authoritative empty set for missing data
     * and promised revokes that cannot work.
     */
    val removablePermissionsKnown: Boolean = false,
    /**
     * Granted permissions whose grant is fixed by the system
     * or by policy (FLAG_PERMISSION_SYSTEM_FIXED /
     * POLICY_FIXED — privileged default grants): the Settings
     * toggle is disabled and `pm revoke` cannot remove them
     * (Jit, 9 Dec 2026 — Companion Device Manager location).
     * Never removable, whatever the protection level says.
     */
    val fixedPermissions: Set<String> = emptySet(),
    /**
     * v2.1.4: effective REQUEST_INSTALL_PACKAGES special access
     * (AppOps mode allowed). The manifest grant flag alone is not
     * the effective state — preinstalled apps routinely carry the
     * flag with the AppOps mode off, and only the effective state
     * is a risk (or an action).
     */
    val canInstallPackages: Boolean = false,
    /** v2.1.4: ApplicationInfo.enabled — an already-disabled app needs no Disable action. */
    val isEnabled: Boolean = true,
    /**
     * v2.1.4 Danger Mode: effective WRITE_SETTINGS ("Modify system
     * settings") special access (AppOps WRITE_SETTINGS mode
     * allowed), read the same way as [canInstallPackages] — the
     * manifest grant flag alone is not the effective state.
     */
    val canWriteSettings: Boolean = false,
    /**
     * v2.1.4 changeability enumeration (Worker E for Danger
     * Mode): effective special-access states beyond the
     * finding set, read from AppOps modes. False = off or
     * unreadable.
     */
    val hasUsageAccess: Boolean = false,
    val canScheduleExactAlarm: Boolean = false,
    val hasManageExternalStorage: Boolean = false,
    /** VPN consent granted (AppOps ACTIVATE_VPN allowed). */
    val vpnConsentGranted: Boolean = false,
    /** RoleManager roles held (e.g. "android.app.role.SMS"). */
    val heldRoles: Set<String> = emptySet(),
    /**
     * Raw AppOps modes by op string (AppOpsManager.MODE_*),
     * for the enumerated app-op surfaces. Missing = unread.
     */
    val appOpModes: Map<String, Int> = emptyMap(),
)

/** Device-level posture inputs for Smart Scan. */
data class DevicePosture(
    val adbEnabled: Boolean,
    val securityPatch: String,
    val patchAgeDays: Int?,
    val buildTags: String,
    val httpProxyConfigured: Boolean,
    val sdkInt: Int,
    /** A VPN transport is active that is not Amar's own tracking VPN. */
    val otherVpnActive: Boolean = false,
    /** Private DNS explicitly set to Off in system settings. */
    val privateDnsOff: Boolean = false,
    /**
     * A secure screen lock (PIN/pattern/password, with or without
     * biometrics) is set — KeyguardManager.isDeviceSecure. Defaults true
     * so an unreadable state never false-alarms.
     */
    val screenLockSecure: Boolean = true,
)

/** One persisted auto-removal / manual-removal record. */
data class RemovalRecord(
    val id: Long,
    val packageName: String,
    val label: String,
    /** DISABLED, CONTAINED, UNINSTALLED, FAILED, PENDING. */
    val kind: String,
    val detail: String,
    val removedAtMs: Long,
    val reversed: Boolean,
)

/** One row of the persisted package snapshot (package-diff + cert drift). */
data class PackageSnapshotEntry(
    val packageName: String,
    val versionCode: Long,
    val firstInstallMs: Long,
    val lastUpdateMs: Long,
    val signingDigest: String,
    /** v2.1.1: digest of granted permissions (targeted re-checks). */
    val permDigest: String = "",
    /** v2.1.1: digest of admin/accessibility/listener/overlay flags. */
    val flagsDigest: String = "",
)

/** Digests for targeted change detection (permission grants, admin activation). */
object SnapshotDigests {
    fun permDigest(grantedPermissions: Set<String>): String =
        grantedPermissions.sorted().joinToString(",").hashCode().toString(16)

    fun flagsDigest(signals: AppSignals): String = listOf(
        signals.isDeviceAdminEnabled,
        signals.isAccessibilityEnabled,
        signals.isNotificationListenerEnabled,
        signals.hasOverlayAccess,
    ).joinToString(",") { if (it) "1" else "0" }
}

/** Aggregates per-app verified results into honest counts. Never hides failures. */
fun aggregateBulk(items: List<BulkItemResult>): BulkSummary {
    var succeeded = 0
    var failed = 0
    var unverified = 0
    for (item in items) {
        when (item.result) {
            is OpResult.Success -> succeeded++
            is OpResult.Failed -> failed++
            is OpResult.Unverified -> unverified++
        }
    }
    return BulkSummary(
        total = items.size,
        succeeded = succeeded,
        failed = failed,
        unverified = unverified,
        items = items,
    )
}
