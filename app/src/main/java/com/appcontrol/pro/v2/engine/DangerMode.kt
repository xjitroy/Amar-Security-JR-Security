package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.SystemClock
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.SystemAppClass
import org.json.JSONArray
import org.json.JSONObject

// ---------------------------------------------------------------------------
// Danger Mode (v2.1.4, Jit 8 Dec 2026 09:58 IST): one-tap emergency
// lockdown at the very bottom of the dashboard.
//
// One confirmed operation, Shizuku required (mass actions need
// shell; without Shizuku nothing runs — no fake partial run):
//   1. Background data OFF for every affected app.
//   2. "Display over other apps" (SYSTEM_ALERT_WINDOW) and
//      "Modify system settings" (WRITE_SETTINGS) special access
//      OFF for every affected app.
//   3. ALL revocable permissions removed from every affected app
//      (runtime permissions revoked with readback verify; other
//      appop special access toggled off where changeable).
//   4. Apps matching the virus/malware database are fully
//      DELETED (uninstalled). System malware that cannot be
//      uninstalled is disabled + network-blocked with an honest
//      "cannot be removed" notice (standing rule).
//
// Exemption: Google apps downloaded from the Play Store ONLY
// ([LockdownExemption] — verified Google signer from the signer
// DB AND installer = Play Store; Worker E infrastructure, no
// parallel check). Functional necessities are also exempt and
// stated in the confirmation: Amar Security itself and the
// Shizuku app. A malware-database match overrides the Google
// exemption (malware flags absolutely); self/Shizuku stay
// exempt even then — they are what runs Danger Mode — and the
// match is reported as a notice instead of a deletion.
//
// Safe List (v2.1.4, Worker J): apps Jit safe-listed are fully
// exempt from every Danger Mode action (the planner exempts
// them before any surface is planned). A malware match
// overrides the safe list exactly like the Google exemption:
// the app is deleted / contained and the confirmation + report
// say so. Safe-listed apps never enter the snapshot, so
// Restore never touches them either.
//
// Safety design: the confirmation shows exact pre-computed
// counts from [DangerModePlan]; before anything changes, a
// snapshot of every affected app's permission / special-access
// / background-data state is persisted, and one-tap Restore
// re-grants from it with readback verification. Execution is
// async with per-category progress and safe cancellation
// (stops between items; applied changes stay, the snapshot
// still restores them). The final report gives per-category
// counts, malware names, skips with reasons, and exemptions.
// Everything is recorded in History / Run history by the
// Android layer ([com.appcontrol.pro.v2.platform.DangerModeRunner]).
//
// Changeability comes from Worker E's [ActionAvailabilityResolver]
// — Danger Mode never promises an action that cannot really be
// taken for that app; unchangeable items are counted as skips
// with reasons, in the confirmation and in the report.
//
// Pure: no Android, no I/O. Device effects sit behind
// [DangerModeOps]; persistence behind the codecs + store.
// ---------------------------------------------------------------------------

/** Why an app is exempt from Danger Mode. */
enum class DangerModeExemption {
    /** Verified Google app installed from the Play Store. */
    GOOGLE_PLAY_STORE,

    /** Amar Security itself (runs Danger Mode). */
    SELF,

    /** The Shizuku app (executes the mass actions). */
    SHIZUKU,

    /** Kept safe by the user (Safe List, Worker J). */
    USER_SAFE_LIST,
}

/** Action categories Danger Mode plans, executes and reports. */
enum class DangerModeCategory {
    MALWARE_DELETE,
    MALWARE_CONTAIN,
    BACKGROUND_DATA,
    OVERLAY,
    WRITE_SETTINGS,
    INSTALL_PACKAGES,
    DEVICE_ADMIN,
    PERMISSIONS,

    /** "Open supported links" (app-links link handling, Jit 10:08). */
    APP_LINKS,

    /** Usage access (GET_USAGE_STATS appop). */
    USAGE_ACCESS,

    /** Notification-listener service binding (secure setting). */
    NOTIFICATION_LISTENER,

    /** Accessibility service binding (secure setting). */
    ACCESSIBILITY,

    /** VPN consent (ACTIVATE_VPN appop). */
    VPN_CONSENT,

    /** Picture-in-picture appop. */
    PICTURE_IN_PICTURE,

    /** Alarms & reminders (SCHEDULE_EXACT_ALARM appop). */
    EXACT_ALARM,

    /** All-files access (MANAGE_EXTERNAL_STORAGE appop). */
    ALL_FILES_ACCESS,

    /** Media management (MANAGE_MEDIA appop). */
    MEDIA_MANAGEMENT,

    /** Wi-Fi control special access (appop where the platform exposes one). */
    WIFI_CONTROL,

    /** Other risky app-ops set to ignore (see [DangerModeAppOps]). */
    APP_OPS,

    /**
     * Premium SMS: skip-only. The premium-SMS state lives in
     * telephony storage with no shell toggle; revoking
     * SEND_SMS (PERMISSIONS) blocks premium sending, and the
     * untouched premium state is reported honestly.
     */
    PREMIUM_SMS,
}

/**
 * App-op surfaces Danger Mode turns off (v2.1.4 expansion,
 * Jit 10:08: "সমস্ত permission" — every permission surface,
 * hidden or wherever it lives). Op strings are AOSP
 * AppOpsManager op names; the Android layer probes which ops
 * this device's Android version actually exposes
 * ([DangerModePlanner.plan] `supportedOps`) — an op the
 * platform does not expose becomes an honest
 * [DangerModeSkipReason.VERSION_UNSUPPORTED] skip where the
 * app holds the related capability, never a fake promise.
 */
object DangerModeAppOps {

    /** Named app-op surfaces: category → op string. */
    val NAMED: Map<DangerModeCategory, String> = mapOf(
        DangerModeCategory.USAGE_ACCESS to "android:get_usage_stats",
        DangerModeCategory.VPN_CONSENT to "android:activate_vpn",
        DangerModeCategory.PICTURE_IN_PICTURE to "android:picture_in_picture",
        DangerModeCategory.EXACT_ALARM to "android:schedule_exact_alarm",
        DangerModeCategory.ALL_FILES_ACCESS to "android:manage_external_storage",
        DangerModeCategory.MEDIA_MANAGEMENT to "android:manage_media",
    )

    /**
     * Wi-Fi control op candidates, in preference order. The
     * platform has exposed this special access under different
     * op names across versions; the first candidate the device
     * supports wins. None supported → honest skip (the
     * NEARBY_WIFI_DEVICES runtime revoke still applies).
     */
    val WIFI_CONTROL_CANDIDATES: List<String> = listOf(
        "android:manage_wifi",
        "android:change_wifi_state",
    )

    /**
     * Generic risky app-ops (capability ops with no dedicated
     * Settings surface of their own): device-identifier access,
     * ICC auth with device identifier, IPsec tunnel management.
     * Battery ops (RUN_ANY_IN_BACKGROUND etc.) are deliberately
     * excluded — they belong to the battery feature, not the
     * permission surfaces.
     */
    val GENERIC: List<String> = listOf(
        "android:read_device_identifiers",
        "android:use_icc_auth_with_device_identifier",
        "android:manage_ipsec_tunnels",
    )

    /** Every op Danger Mode may probe/plan. */
    val ALL_OPS: Set<String> =
        (NAMED.values + WIFI_CONTROL_CANDIDATES + GENERIC).toSet()

    /** Category an op belongs to (restore reporting). */
    fun categoryFor(op: String): DangerModeCategory =
        NAMED.entries.firstOrNull { it.value == op }?.key
            ?: if (op in WIFI_CONTROL_CANDIDATES) {
                DangerModeCategory.WIFI_CONTROL
            } else {
                DangerModeCategory.APP_OPS
            }

    /**
     * Capability indicator per named surface: a granted/
     * requested permission proving the app holds the surface,
     * used to record an honest skip when the op itself is not
     * exposed on this Android version.
     */
    val INDICATOR_PERMISSIONS: Map<DangerModeCategory, Set<String>> = mapOf(
        DangerModeCategory.USAGE_ACCESS to setOf(
            "android.permission.PACKAGE_USAGE_STATS",
        ),
        DangerModeCategory.VPN_CONSENT to setOf(
            "android.permission.BIND_VPN_SERVICE",
        ),
        DangerModeCategory.EXACT_ALARM to setOf(
            "android.permission.SCHEDULE_EXACT_ALARM",
            "android.permission.USE_EXACT_ALARM",
        ),
        DangerModeCategory.ALL_FILES_ACCESS to setOf(
            "android.permission.MANAGE_EXTERNAL_STORAGE",
        ),
        DangerModeCategory.MEDIA_MANAGEMENT to setOf(
            "android.permission.MANAGE_MEDIA",
        ),
        DangerModeCategory.WIFI_CONTROL to setOf(
            "android.permission.CHANGE_WIFI_STATE",
        ),
    )

    const val SEND_SMS_PERMISSION = "android.permission.SEND_SMS"
    const val CHANGE_WIFI_STATE_PERMISSION = "android.permission.CHANGE_WIFI_STATE"
}

/** One planned app-op switch-off (category + op string). */
data class DangerModeAppOpPlan(
    val category: DangerModeCategory,
    val op: String,
)

/** Why the confirmation must warn about one affected app by name. */
enum class DangerModeWarningKind {
    /** The phone's default SMS app will lose SMS access. */
    DEFAULT_SMS,

    /** The default phone/dialer app will lose phone access. */
    DEFAULT_DIALER,

    /** The default home/launcher app will lose access. */
    DEFAULT_LAUNCHER,

    /** The active keyboard (IME) will lose access. */
    KEYBOARD_IME,

    /** An enabled accessibility service will be turned off. */
    ACCESSIBILITY_SERVICE,
}

/** One named confirmation warning (Jit confirms with open eyes). */
data class DangerModeWarning(
    val packageName: String,
    val label: String,
    val kind: DangerModeWarningKind,
)

/** Why a planned-looking action cannot be taken for an app. */
enum class DangerModeSkipReason {
    /** Already in the target state (e.g. background data already off). */
    ALREADY_OFF,

    /** No working toggle for this app (fixed permission / locked special access). */
    NOT_CHANGEABLE,

    /** App has no INTERNET permission, so background data is moot. */
    NO_INTERNET,

    /** Persistent always-running system app. */
    PERSISTENT_APP,

    /** Core system UID (< 10000): Android offers no per-app control. */
    SYSTEM_UID,

    /** Service toggle that only the exact Settings page can change. */
    MANUAL_TOGGLE_REQUIRED,

    /** Core system component that must never be disabled/removed. */
    PROTECTED_CORE,

    /** App signals could not be read; state unverifiable, so untouched. */
    SIGNALS_UNAVAILABLE,

    /** Required to run Danger Mode itself (self / Shizuku). */
    REQUIRED_TO_RUN,

    /** Restore: the app was deleted by Danger Mode. */
    APP_DELETED,

    /** Restore: the app is no longer installed. */
    APP_NOT_INSTALLED,

    /** Restore: device-admin must be re-activated by hand in Settings. */
    MANUAL_REACTIVATION_REQUIRED,

    /**
     * The mechanism does not exist on this Android version
     * (app-op not exposed, app-links state unreadable…).
     */
    VERSION_UNSUPPORTED,
}

/** What Danger Mode will do with one malware-matched app. */
enum class DangerModeMalwareAction {
    /** User app: uninstall via Shizuku. */
    DELETE,

    /** System / non-uninstallable: disable + network block + notice. */
    CONTAIN,

    /** Matched, but exempt as a functional necessity: notice only. */
    NOTICE_ONLY,
}

/** One app's inputs to the planner (gathered by the Android layer). */
data class DangerModeAppInput(
    val app: AppRef,
    val signals: AppSignals?,
    val systemClass: SystemAppClass,
    /** Malware-database match for this app, or null. */
    val malwareDanger: Danger?,
    /** Current per-app background-data restriction (netpolicy blacklist). */
    val bgDataRestricted: Boolean,
    /** Active device-admin components (flattened) for this package. */
    val adminComponents: List<String> = emptyList(),
    /**
     * "Open supported links" state: true = links open in this
     * app, false = link handling off, null = the app declares
     * no app links (nothing to turn off).
     */
    val appLinksAllowed: Boolean? = null,
    /** False when the app-links state could not be read at all. */
    val appLinksReadable: Boolean = true,
    /** Enabled accessibility-service components (flattened) of this app. */
    val accessibilityComponents: List<String> = emptyList(),
    /** Enabled notification-listener components (flattened) of this app. */
    val notificationListenerComponents: List<String> = emptyList(),
    /**
     * Curated app-ops ([DangerModeAppOps]) effectively allowed
     * for this app right now (op strings).
     */
    val appOpsAllowed: Set<String> = emptySet(),
    /**
     * Curated app-ops with an explicit ALLOW mode (not merely
     * default-allowed). Picture-in-picture uses this as its
     * fallback signal when PiP-support detection is blocked.
     */
    val appOpsExplicitlyAllowed: Set<String> = emptySet(),
    /** The app declares picture-in-picture support. */
    val supportsPip: Boolean = false,
)

/** One planned skip (counted in the confirmation and the report). */
data class DangerModeSkip(
    val category: DangerModeCategory,
    val reason: DangerModeSkipReason,
    /** Permission concerned, when the skip is per-permission. */
    val permission: String? = null,
)

/** The exact per-app plan. Counts in the confirmation derive from these. */
data class DangerModeAppPlan(
    val app: AppRef,
    val exemption: DangerModeExemption?,
    /** True when a malware match overrode an exemption. */
    val malwareOverrodeExemption: Boolean = false,
    /**
     * Which exemption the malware match overrode (Google or
     * the user's Safe List); null when nothing was overridden.
     * Confirmation/report wording keys on this.
     */
    val overriddenExemption: DangerModeExemption? = null,
    val malwareAction: DangerModeMalwareAction? = null,
    val malwareDangerId: String? = null,
    val malwareTitle: String? = null,
    /** Containment levers planned (MALWARE_CONTAIN only). */
    val containDisable: Boolean = false,
    val containBgBlock: Boolean = false,
    val bgDataOff: Boolean = false,
    val overlayOff: Boolean = false,
    val writeSettingsOff: Boolean = false,
    val installPackagesOff: Boolean = false,
    val adminComponentsToRemove: List<String> = emptyList(),
    val permissionsToRevoke: List<String> = emptyList(),
    /** "Open supported links" will be turned off. */
    val appLinksOff: Boolean = false,
    /** Accessibility components to disable (one item per app). */
    val accessibilityComponentsToDisable: List<String> = emptyList(),
    /** Notification-listener components to disable (one item per app). */
    val notificationListenerComponentsToDisable: List<String> = emptyList(),
    /** App-op switch-offs planned for this app. */
    val appOpsOff: List<DangerModeAppOpPlan> = emptyList(),
    /** Granted permissions with no working toggle (skipped, counted). */
    val fixedPermissionCount: Int = 0,
    val skips: List<DangerModeSkip> = emptyList(),
) {
    val affected: Boolean get() = exemption == null

    /** Planned executable items for this app (progress denominator). */
    val plannedItems: Int
        get() = (if (malwareAction == DangerModeMalwareAction.DELETE) 1 else 0) +
            (if (malwareAction == DangerModeMalwareAction.CONTAIN) 1 else 0) +
            (if (containBgBlock) 1 else 0) +
            (if (bgDataOff) 1 else 0) +
            (if (overlayOff) 1 else 0) +
            (if (writeSettingsOff) 1 else 0) +
            (if (installPackagesOff) 1 else 0) +
            adminComponentsToRemove.size +
            permissionsToRevoke.size +
            (if (appLinksOff) 1 else 0) +
            (if (accessibilityComponentsToDisable.isNotEmpty()) 1 else 0) +
            (if (notificationListenerComponentsToDisable.isNotEmpty()) 1 else 0) +
            appOpsOff.size
}

/** Exact pre-computed counts shown in the confirmation sheet. */
data class DangerModeCounts(
    val totalApps: Int,
    val affectedApps: Int,
    val exemptApps: Int,
    val bgDataApps: Int,
    val overlayApps: Int,
    val writeSettingsApps: Int,
    val installPackagesApps: Int,
    val deviceAdminApps: Int,
    val permissionRevocations: Int,
    val permissionApps: Int,
    val fixedPermissionsSkipped: Int,
    val malwareDeleteApps: Int,
    val malwareContainApps: Int,
    val malwareNoticeApps: Int,
    val plannedItems: Int,
    /** Installed apps kept safe by the user's Safe List (Worker J). */
    val safeListApps: Int = 0,
    /** Apps whose "Open supported links" will be turned off. */
    val appLinksApps: Int = 0,
    val usageAccessApps: Int = 0,
    val notificationListenerApps: Int = 0,
    val accessibilityApps: Int = 0,
    val vpnConsentApps: Int = 0,
    val pipApps: Int = 0,
    val exactAlarmApps: Int = 0,
    val allFilesApps: Int = 0,
    val mediaManagementApps: Int = 0,
    val wifiControlApps: Int = 0,
    /** Total app-op switch-offs (named + generic). */
    val appOpsTotal: Int = 0,
    /** Apps holding SEND_SMS (premium-SMS state itself is not shell-changeable). */
    val premiumSmsApps: Int = 0,
)

/** Aggregated skip line (category + reason + how many apps). */
data class DangerModeSkipSummary(
    val category: DangerModeCategory,
    val reason: DangerModeSkipReason,
    val appCount: Int,
    val appLabels: List<String>,
)

/** One exempt app, for the confirmation/report exemption list. */
data class DangerModeExemptionRecord(
    val packageName: String,
    val label: String,
    val reason: DangerModeExemption,
)

/** The full pre-computed plan the user confirms. */
data class DangerModePlan(
    val apps: List<DangerModeAppPlan>,
    val counts: DangerModeCounts,
    val exemptions: List<DangerModeExemptionRecord>,
    val skipSummaries: List<DangerModeSkipSummary>,
    /** When the malware list was scanned (null = no scan yet). */
    val malwareScanMs: Long?,
    val createdMs: Long,
    /** True when Shizuku was absent: the plan must never execute. */
    val blockedNoShizuku: Boolean,
    /**
     * Named warnings the confirmation must show (role holders
     * and accessibility services that will lose access, so
     * Jit confirms with open eyes).
     */
    val warnings: List<DangerModeWarning> = emptyList(),
) {
    val affectedApps: List<DangerModeAppPlan> get() = apps.filter { it.affected }

    /** Exemption records of one [reason] (confirmation/report lists). */
    fun exemptionsOf(reason: DangerModeExemption): List<DangerModeExemptionRecord> =
        exemptions.filter { it.reason == reason }

    /** Apps kept safe by the user's Safe List, with names. */
    val safeListExemptions: List<DangerModeExemptionRecord>
        get() = exemptionsOf(DangerModeExemption.USER_SAFE_LIST)

    fun plannedFor(category: DangerModeCategory): Int = when (category) {
        DangerModeCategory.MALWARE_DELETE -> counts.malwareDeleteApps
        DangerModeCategory.MALWARE_CONTAIN -> counts.malwareContainApps
        DangerModeCategory.BACKGROUND_DATA -> counts.bgDataApps
        DangerModeCategory.OVERLAY -> counts.overlayApps
        DangerModeCategory.WRITE_SETTINGS -> counts.writeSettingsApps
        DangerModeCategory.INSTALL_PACKAGES -> counts.installPackagesApps
        DangerModeCategory.DEVICE_ADMIN ->
            apps.sumOf { it.adminComponentsToRemove.size }
        DangerModeCategory.PERMISSIONS -> counts.permissionRevocations
        DangerModeCategory.APP_LINKS -> counts.appLinksApps
        DangerModeCategory.USAGE_ACCESS -> counts.usageAccessApps
        DangerModeCategory.NOTIFICATION_LISTENER -> counts.notificationListenerApps
        DangerModeCategory.ACCESSIBILITY -> counts.accessibilityApps
        DangerModeCategory.VPN_CONSENT -> counts.vpnConsentApps
        DangerModeCategory.PICTURE_IN_PICTURE -> counts.pipApps
        DangerModeCategory.EXACT_ALARM -> counts.exactAlarmApps
        DangerModeCategory.ALL_FILES_ACCESS -> counts.allFilesApps
        DangerModeCategory.MEDIA_MANAGEMENT -> counts.mediaManagementApps
        DangerModeCategory.WIFI_CONTROL -> counts.wifiControlApps
        DangerModeCategory.APP_OPS ->
            apps.sumOf { plan -> plan.appOpsOff.count { it.category == category } }
        DangerModeCategory.PREMIUM_SMS -> 0
    }
}

/** Builds the exact Danger Mode plan. Pure. */
object DangerModePlanner {

    const val SELF_PACKAGE = "com.appcontrol.pro"
    const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"
    const val WRITE_SETTINGS_PERMISSION = "android.permission.WRITE_SETTINGS"
    const val INTERNET_PERMISSION = "android.permission.INTERNET"

    /**
     * Core components that must never be disabled or removed,
     * even when malware-matched: containment is network-block +
     * honest notice only. Mirrors the core of
     * `RemovalActions.PROTECTED_PACKAGES` (engine layer keeps
     * its own copy so planning stays pure).
     */
    val CORE_PROTECTED: Set<String> = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.server.telecom",
        "com.android.shell",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.providers.settings",
        "com.android.providers.telephony",
        "com.android.bluetooth",
    )

    fun plan(
        inputs: List<DangerModeAppInput>,
        trustedList: TrustedList,
        shizukuConnected: Boolean,
        malwareScanMs: Long?,
        nowMs: Long,
        /**
         * Safe-listed packages (Worker J): fully exempt from
         * every Danger Mode action unless malware-matched.
         */
        safeList: Set<String> = emptySet(),
        /**
         * App-ops this device's Android version exposes
         * (probed by the Android layer). Ops outside this set
         * become honest VERSION_UNSUPPORTED skips.
         */
        supportedOps: Set<String> = DangerModeAppOps.ALL_OPS,
    ): DangerModePlan {
        val device = DeviceCapabilities(shizukuConnected = shizukuConnected)
        val appPlans = inputs.map { input ->
            planApp(input, trustedList, device, shizukuConnected, safeList, supportedOps)
        }
        val affected = appPlans.filter { it.affected }
        val counts = DangerModeCounts(
            totalApps = appPlans.size,
            affectedApps = affected.size,
            exemptApps = appPlans.size - affected.size,
            // Includes containment network blocks: their
            // background data is turned off too (counted once,
            // executed by the containment step).
            bgDataApps = affected.count { it.bgDataOff || it.containBgBlock },
            overlayApps = affected.count { it.overlayOff },
            writeSettingsApps = affected.count { it.writeSettingsOff },
            installPackagesApps = affected.count { it.installPackagesOff },
            deviceAdminApps = affected.count { it.adminComponentsToRemove.isNotEmpty() },
            permissionRevocations = affected.sumOf { it.permissionsToRevoke.size },
            permissionApps = affected.count { it.permissionsToRevoke.isNotEmpty() },
            fixedPermissionsSkipped = affected.sumOf { it.fixedPermissionCount },
            malwareDeleteApps = affected.count {
                it.malwareAction == DangerModeMalwareAction.DELETE
            },
            malwareContainApps = affected.count {
                it.malwareAction == DangerModeMalwareAction.CONTAIN
            },
            malwareNoticeApps = appPlans.count {
                it.malwareAction == DangerModeMalwareAction.NOTICE_ONLY
            },
            plannedItems = affected.sumOf { it.plannedItems },
            safeListApps = appPlans.count {
                it.exemption == DangerModeExemption.USER_SAFE_LIST
            },
            appLinksApps = affected.count { it.appLinksOff },
            usageAccessApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.USAGE_ACCESS }
            },
            notificationListenerApps = affected.count {
                it.notificationListenerComponentsToDisable.isNotEmpty()
            },
            accessibilityApps = affected.count {
                it.accessibilityComponentsToDisable.isNotEmpty()
            },
            vpnConsentApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.VPN_CONSENT }
            },
            pipApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.PICTURE_IN_PICTURE }
            },
            exactAlarmApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.EXACT_ALARM }
            },
            allFilesApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.ALL_FILES_ACCESS }
            },
            mediaManagementApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.MEDIA_MANAGEMENT }
            },
            wifiControlApps = affected.count { plan ->
                plan.appOpsOff.any { it.category == DangerModeCategory.WIFI_CONTROL }
            },
            appOpsTotal = affected.sumOf { it.appOpsOff.size },
            premiumSmsApps = affected.count { plan ->
                plan.skips.any { it.category == DangerModeCategory.PREMIUM_SMS }
            },
        )
        return DangerModePlan(
            apps = appPlans,
            counts = counts,
            exemptions = appPlans.mapNotNull { plan ->
                plan.exemption?.let { reason ->
                    DangerModeExemptionRecord(plan.app.packageName, plan.app.label, reason)
                }
            },
            skipSummaries = summarizeSkips(appPlans),
            malwareScanMs = malwareScanMs,
            createdMs = nowMs,
            blockedNoShizuku = !shizukuConnected,
            warnings = buildWarnings(appPlans, inputs),
        )
    }

    /**
     * Named confirmation warnings: affected role holders
     * (default SMS / dialer / launcher / keyboard) whose
     * access will be removed, and accessibility services that
     * will be turned off. Exempt apps never warn (untouched).
     */
    private fun buildWarnings(
        appPlans: List<DangerModeAppPlan>,
        inputs: List<DangerModeAppInput>,
    ): List<DangerModeWarning> {
        val inputsByPkg = inputs.associateBy { it.app.packageName }
        val warnings = mutableListOf<DangerModeWarning>()
        for (plan in appPlans) {
            if (!plan.affected || plan.plannedItems == 0) continue
            val signals = inputsByPkg[plan.app.packageName]?.signals ?: continue
            val pkg = plan.app.packageName
            val label = plan.app.label
            if (signals.isDefaultSms) {
                warnings += DangerModeWarning(pkg, label, DangerModeWarningKind.DEFAULT_SMS)
            }
            if (signals.isDefaultDialer) {
                warnings += DangerModeWarning(pkg, label, DangerModeWarningKind.DEFAULT_DIALER)
            }
            if (signals.isDefaultLauncher) {
                warnings += DangerModeWarning(pkg, label, DangerModeWarningKind.DEFAULT_LAUNCHER)
            }
            if (signals.isActiveIme) {
                warnings += DangerModeWarning(pkg, label, DangerModeWarningKind.KEYBOARD_IME)
            }
            if (plan.accessibilityComponentsToDisable.isNotEmpty()) {
                warnings += DangerModeWarning(
                    pkg, label, DangerModeWarningKind.ACCESSIBILITY_SERVICE,
                )
            }
        }
        return warnings.sortedWith(compareBy({ it.kind.ordinal }, { it.label.lowercase() }))
    }

    private fun planApp(
        input: DangerModeAppInput,
        trustedList: TrustedList,
        device: DeviceCapabilities,
        shizukuConnected: Boolean,
        safeList: Set<String>,
        supportedOps: Set<String>,
    ): DangerModeAppPlan {
        val app = input.app
        val malware = input.malwareDanger

        // Functional necessities: exempt even when malware-matched
        // (they execute Danger Mode); the match becomes a notice.
        val functionalExemption = when (app.packageName) {
            SELF_PACKAGE -> DangerModeExemption.SELF
            SHIZUKU_PACKAGE -> DangerModeExemption.SHIZUKU
            else -> null
        }
        if (functionalExemption != null) {
            return DangerModeAppPlan(
                app = app,
                exemption = functionalExemption,
                malwareAction = if (malware != null) {
                    DangerModeMalwareAction.NOTICE_ONLY
                } else {
                    null
                },
                malwareDangerId = malware?.id,
                malwareTitle = malware?.title,
                skips = if (malware != null) {
                    listOf(
                        DangerModeSkip(
                            DangerModeCategory.MALWARE_DELETE,
                            DangerModeSkipReason.REQUIRED_TO_RUN,
                        ),
                    )
                } else {
                    emptyList()
                },
            )
        }

        // Safe List (Worker J): the user's explicit choice wins
        // the exemption reason over Google (the confirmation
        // reports it as "kept safe by you"). Fully exempt from
        // every surface below — this return happens before any
        // action is planned. A malware match overrides the safe
        // list exactly like the Google exemption.
        val safeListed = app.packageName in safeList
        if (safeListed && malware == null) {
            return DangerModeAppPlan(
                app = app,
                exemption = DangerModeExemption.USER_SAFE_LIST,
            )
        }

        // Google + Play Store exemption — overridden by a malware
        // match (malware flags absolutely).
        val googleExempt = LockdownExemption.isExempt(trustedList, app, input.signals)
        if (googleExempt && malware == null) {
            return DangerModeAppPlan(
                app = app,
                exemption = DangerModeExemption.GOOGLE_PLAY_STORE,
            )
        }
        // Reaching here with a malware match means an exemption
        // was overridden (safe list takes naming precedence).
        val overriddenExemption = if (malware == null) {
            null
        } else if (safeListed) {
            DangerModeExemption.USER_SAFE_LIST
        } else if (googleExempt) {
            DangerModeExemption.GOOGLE_PLAY_STORE
        } else {
            null
        }

        val signals = input.signals
        if (signals == null) {
            // Unverifiable state: untouched, counted honestly. A
            // malware match still plans delete/contain from the
            // AppRef alone (system flag + core list decide).
            val malwareAction = malware?.let { malwareActionFor(app, null, device) }
            return DangerModeAppPlan(
                app = app,
                exemption = null,
                malwareOverrodeExemption = overriddenExemption != null,
                overriddenExemption = overriddenExemption,
                malwareAction = malwareAction,
                malwareDangerId = malware?.id,
                malwareTitle = malware?.title,
                containDisable = malwareAction == DangerModeMalwareAction.CONTAIN &&
                    app.packageName !in CORE_PROTECTED && app.uid >= 10_000,
                containBgBlock = malwareAction == DangerModeMalwareAction.CONTAIN &&
                    app.uid >= 10_000 && !input.bgDataRestricted,
                // App-links state is read independently of signals,
                // so it can still be planned honestly here.
                appLinksOff = input.appLinksAllowed == true &&
                    malwareAction != DangerModeMalwareAction.DELETE &&
                    app.packageName !in CORE_PROTECTED,
                skips = listOf(
                    DangerModeSkip(
                        DangerModeCategory.PERMISSIONS,
                        DangerModeSkipReason.SIGNALS_UNAVAILABLE,
                    ),
                ),
            )
        }

        val availability = ActionAvailabilityResolver.resolve(
            app = app,
            signals = signals,
            systemClass = input.systemClass,
            device = device,
            bgDataAlreadyRestricted = input.bgDataRestricted,
        )
        val skips = mutableListOf<DangerModeSkip>()

        // --- Malware -------------------------------------------------
        val malwareAction = malware?.let { malwareActionFor(app, availability, device) }
        var containDisable = false
        var containBgBlock = false
        if (malwareAction == DangerModeMalwareAction.CONTAIN) {
            val coreProtected = app.packageName in CORE_PROTECTED
            containDisable = !coreProtected && availability.disableApp != null
            containBgBlock = availability.backgroundDataOff != null
            if (coreProtected) {
                skips += DangerModeSkip(
                    DangerModeCategory.MALWARE_CONTAIN,
                    DangerModeSkipReason.PROTECTED_CORE,
                )
            } else if (!containDisable && !containBgBlock) {
                skips += DangerModeSkip(
                    DangerModeCategory.MALWARE_CONTAIN,
                    DangerModeSkipReason.NOT_CHANGEABLE,
                )
            }
        }
        val deleting = malwareAction == DangerModeMalwareAction.DELETE

        // --- Background data -----------------------------------------
        // Contained malware gets its network block from the
        // containment step (counted there), never twice.
        var bgDataOff = false
        if (!deleting && malwareAction != DangerModeMalwareAction.CONTAIN) {
            if (availability.backgroundDataOff != null) {
                bgDataOff = true
            } else {
                skips += DangerModeSkip(
                    DangerModeCategory.BACKGROUND_DATA,
                    when {
                        input.bgDataRestricted -> DangerModeSkipReason.ALREADY_OFF
                        signals.isPersistent -> DangerModeSkipReason.PERSISTENT_APP
                        app.uid < 10_000 -> DangerModeSkipReason.SYSTEM_UID
                        INTERNET_PERMISSION !in signals.grantedPermissions ->
                            DangerModeSkipReason.NO_INTERNET
                        else -> DangerModeSkipReason.NOT_CHANGEABLE
                    },
                )
            }
        }

        // --- Special access ------------------------------------------
        var overlayOff = false
        var writeSettingsOff = false
        var installPackagesOff = false
        var adminToRemove = emptyList<String>()
        if (!deleting) {
            if (signals.hasOverlayAccess) {
                if (availability.isChangeable(SpecialAccess.OVERLAY)) {
                    overlayOff = true
                } else {
                    skips += DangerModeSkip(
                        DangerModeCategory.OVERLAY,
                        DangerModeSkipReason.NOT_CHANGEABLE,
                        SpecialAccess.OVERLAY,
                    )
                }
            }
            if (signals.canWriteSettings) {
                // WRITE_SETTINGS is appop-backed like overlay; its
                // changeability follows the same Worker E rule
                // (user apps always; system apps with Shizuku or
                // store-updated evidence).
                if (ActionAvailabilityResolver.specialAccessChangeable(app, signals, device)) {
                    writeSettingsOff = true
                } else {
                    skips += DangerModeSkip(
                        DangerModeCategory.WRITE_SETTINGS,
                        DangerModeSkipReason.NOT_CHANGEABLE,
                        WRITE_SETTINGS_PERMISSION,
                    )
                }
            }
            if (signals.canInstallPackages) {
                if (availability.isChangeable(SpecialAccess.INSTALL_PACKAGES)) {
                    installPackagesOff = true
                } else {
                    skips += DangerModeSkip(
                        DangerModeCategory.INSTALL_PACKAGES,
                        DangerModeSkipReason.NOT_CHANGEABLE,
                        SpecialAccess.INSTALL_PACKAGES,
                    )
                }
            }
            if (signals.isDeviceAdminEnabled) {
                if (input.adminComponents.isNotEmpty()) {
                    adminToRemove = input.adminComponents
                } else {
                    skips += DangerModeSkip(
                        DangerModeCategory.DEVICE_ADMIN,
                        DangerModeSkipReason.NOT_CHANGEABLE,
                        SpecialAccess.DEVICE_ADMIN,
                    )
                }
            }
        }

        // --- Every other permission surface (Jit 10:08) ---------------
        // App links, service bindings (accessibility / notification
        // listener via their secure settings), and the app-op
        // special-access set. Core system components keep their
        // surfaces (PROTECTED_CORE skip): disabling SystemUI's
        // bindings would break the phone's basic function.
        var appLinksOff = false
        var accessibilityToDisable = emptyList<String>()
        var listenerToDisable = emptyList<String>()
        val appOpsOff = mutableListOf<DangerModeAppOpPlan>()
        if (!deleting) {
            val coreProtected = app.packageName in CORE_PROTECTED

            // "Open supported links" (app-links link handling).
            when {
                !input.appLinksReadable -> skips += DangerModeSkip(
                    DangerModeCategory.APP_LINKS,
                    DangerModeSkipReason.VERSION_UNSUPPORTED,
                )
                input.appLinksAllowed == true -> {
                    if (coreProtected) {
                        skips += DangerModeSkip(
                            DangerModeCategory.APP_LINKS,
                            DangerModeSkipReason.PROTECTED_CORE,
                        )
                    } else {
                        appLinksOff = true
                    }
                }
                input.appLinksAllowed == false -> skips += DangerModeSkip(
                    DangerModeCategory.APP_LINKS,
                    DangerModeSkipReason.ALREADY_OFF,
                )
                // null: the app declares no app links — nothing to do.
            }

            // Accessibility service binding. Components come from
            // the secure setting; enabled-but-unknown components
            // stay an honest manual-toggle skip.
            if (signals.isAccessibilityEnabled) {
                when {
                    coreProtected -> skips += DangerModeSkip(
                        DangerModeCategory.ACCESSIBILITY,
                        DangerModeSkipReason.PROTECTED_CORE,
                        SpecialAccess.ACCESSIBILITY,
                    )
                    input.accessibilityComponents.isNotEmpty() ->
                        accessibilityToDisable = input.accessibilityComponents
                    else -> skips += DangerModeSkip(
                        DangerModeCategory.ACCESSIBILITY,
                        DangerModeSkipReason.MANUAL_TOGGLE_REQUIRED,
                        SpecialAccess.ACCESSIBILITY,
                    )
                }
            }

            // Notification-listener binding (same mechanism).
            if (signals.isNotificationListenerEnabled) {
                when {
                    coreProtected -> skips += DangerModeSkip(
                        DangerModeCategory.NOTIFICATION_LISTENER,
                        DangerModeSkipReason.PROTECTED_CORE,
                        SpecialAccess.NOTIFICATION_LISTENER,
                    )
                    input.notificationListenerComponents.isNotEmpty() ->
                        listenerToDisable = input.notificationListenerComponents
                    else -> skips += DangerModeSkip(
                        DangerModeCategory.NOTIFICATION_LISTENER,
                        DangerModeSkipReason.MANUAL_TOGGLE_REQUIRED,
                        SpecialAccess.NOTIFICATION_LISTENER,
                    )
                }
            }

            // Named app-op surfaces.
            for ((category, op) in DangerModeAppOps.NAMED) {
                val indicator = DangerModeAppOps.INDICATOR_PERMISSIONS[category]
                    .orEmpty()
                val holdsCapability = op in input.appOpsAllowed ||
                    indicator.any {
                        it in signals.grantedPermissions ||
                            it in signals.requestedPermissions
                    } ||
                    (category == DangerModeCategory.PICTURE_IN_PICTURE &&
                        input.supportsPip)
                if (coreProtected) {
                    if (holdsCapability && op in input.appOpsAllowed) {
                        skips += DangerModeSkip(
                            category, DangerModeSkipReason.PROTECTED_CORE, op,
                        )
                    }
                    continue
                }
                if (op !in supportedOps) {
                    if (holdsCapability) {
                        skips += DangerModeSkip(
                            category, DangerModeSkipReason.VERSION_UNSUPPORTED, op,
                        )
                    }
                    continue
                }
                val effectivelyOn = op in input.appOpsAllowed &&
                    (category != DangerModeCategory.PICTURE_IN_PICTURE ||
                        input.supportsPip ||
                        op in input.appOpsExplicitlyAllowed)
                if (effectivelyOn) {
                    appOpsOff += DangerModeAppOpPlan(category, op)
                }
            }

            // Wi-Fi control (op name varies by platform version).
            val wifiOp = DangerModeAppOps.WIFI_CONTROL_CANDIDATES
                .firstOrNull { it in supportedOps }
            val wifiCapable =
                DangerModeAppOps.CHANGE_WIFI_STATE_PERMISSION in signals.grantedPermissions
            when {
                coreProtected -> {
                    if (wifiCapable && wifiOp != null && wifiOp in input.appOpsAllowed) {
                        skips += DangerModeSkip(
                            DangerModeCategory.WIFI_CONTROL,
                            DangerModeSkipReason.PROTECTED_CORE,
                            wifiOp,
                        )
                    }
                }
                wifiOp == null -> {
                    if (wifiCapable) {
                        skips += DangerModeSkip(
                            DangerModeCategory.WIFI_CONTROL,
                            DangerModeSkipReason.VERSION_UNSUPPORTED,
                            DangerModeAppOps.CHANGE_WIFI_STATE_PERMISSION,
                        )
                    }
                }
                wifiOp in input.appOpsAllowed ->
                    appOpsOff += DangerModeAppOpPlan(
                        DangerModeCategory.WIFI_CONTROL, wifiOp,
                    )
            }

            // Generic risky app-ops.
            if (!coreProtected) {
                for (op in DangerModeAppOps.GENERIC) {
                    if (op in supportedOps && op in input.appOpsAllowed) {
                        appOpsOff += DangerModeAppOpPlan(DangerModeCategory.APP_OPS, op)
                    }
                }
            }

            // Premium SMS: the premium state itself has no shell
            // toggle (telephony storage). SEND_SMS revocation
            // below blocks premium sending; the untouched state
            // is reported, never claimed as changed.
            if (DangerModeAppOps.SEND_SMS_PERMISSION in signals.grantedPermissions) {
                skips += DangerModeSkip(
                    DangerModeCategory.PREMIUM_SMS,
                    DangerModeSkipReason.NOT_CHANGEABLE,
                    DangerModeAppOps.SEND_SMS_PERMISSION,
                )
            }
        }

        // --- Runtime permissions --------------------------------------
        var permissionsToRevoke = emptyList<String>()
        var fixedCount = 0
        if (!deleting) {
            permissionsToRevoke = availability.permissionOptions
                .filter { it.kind == ActionKind.REVOKE_RUNTIME_PERMISSION }
                .mapNotNull { it.permission }
                .distinct()
                .sorted()
            val removable = PermissionRemovability.removableOf(signals)
            // Fixed = sensitive/runtime permissions that are
            // granted but have no working revoke toggle. Normal
            // install-time permissions (INTERNET etc.) are not
            // counted — they are not user-revocable by design
            // and would inflate the number meaninglessly.
            fixedCount = signals.grantedPermissions.count { permission ->
                !SpecialAccess.isSpecial(permission) &&
                    permission != WRITE_SETTINGS_PERMISSION &&
                    permission !in removable &&
                    (permission in ScanThresholds.SENSITIVE_PERMISSIONS ||
                        permission in PermissionRemovability.KNOWN_RUNTIME_PERMISSIONS)
            }
            if (fixedCount > 0) {
                skips += DangerModeSkip(
                    DangerModeCategory.PERMISSIONS,
                    DangerModeSkipReason.NOT_CHANGEABLE,
                )
            }
        }

        return DangerModeAppPlan(
            app = app,
            exemption = null,
            malwareOverrodeExemption = overriddenExemption != null,
            overriddenExemption = overriddenExemption,
            malwareAction = malwareAction,
            malwareDangerId = malware?.id,
            malwareTitle = malware?.title,
            containDisable = containDisable,
            containBgBlock = containBgBlock,
            bgDataOff = bgDataOff,
            overlayOff = overlayOff,
            writeSettingsOff = writeSettingsOff,
            installPackagesOff = installPackagesOff,
            adminComponentsToRemove = adminToRemove,
            permissionsToRevoke = permissionsToRevoke,
            appLinksOff = appLinksOff,
            accessibilityComponentsToDisable = accessibilityToDisable,
            notificationListenerComponentsToDisable = listenerToDisable,
            appOpsOff = appOpsOff,
            fixedPermissionCount = fixedCount,
            skips = skips,
        )
    }

    /**
     * DELETE only for user apps with a working uninstall path;
     * everything else (system apps, core components) contains.
     */
    private fun malwareActionFor(
        app: AppRef,
        availability: AppActionAvailability?,
        device: DeviceCapabilities,
    ): DangerModeMalwareAction {
        if (app.isSystem || app.packageName in CORE_PROTECTED) {
            return DangerModeMalwareAction.CONTAIN
        }
        val uninstallable = availability?.uninstallApp != null || availability == null
        return if (uninstallable && device.shizukuConnected) {
            DangerModeMalwareAction.DELETE
        } else {
            DangerModeMalwareAction.CONTAIN
        }
    }

    private fun summarizeSkips(
        appPlans: List<DangerModeAppPlan>,
    ): List<DangerModeSkipSummary> {
        val grouped = mutableMapOf<Pair<DangerModeCategory, DangerModeSkipReason>, MutableList<String>>()
        for (plan in appPlans) {
            for (skip in plan.skips) {
                grouped.getOrPut(skip.category to skip.reason) { mutableListOf() } += plan.app.label
            }
        }
        return grouped.entries
            .map { (key, labels) ->
                DangerModeSkipSummary(
                    category = key.first,
                    reason = key.second,
                    appCount = labels.size,
                    appLabels = labels.sorted(),
                )
            }
            .sortedWith(compareBy({ it.category.ordinal }, { it.reason.ordinal }))
    }
}

// ---------------------------------------------------------------------------
// Snapshot (taken before any change; Restore re-grants from it)
// ---------------------------------------------------------------------------

/** One app's pre-Danger-Mode state, exactly as Restore needs it. */
data class DangerModeSnapshotEntry(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    /** Removable runtime permissions granted at snapshot time. */
    val grantedPermissions: List<String>,
    val overlayAllowed: Boolean,
    val writeSettingsAllowed: Boolean,
    val installPackagesAllowed: Boolean,
    /** Device-admin components active at snapshot time. */
    val adminComponents: List<String>,
    /** Background data was already restricted before Danger Mode. */
    val bgDataRestricted: Boolean,
    /** App was enabled at snapshot time (containment may disable it). */
    val wasEnabled: Boolean,
    val malwareAction: DangerModeMalwareAction?,
    val malwareDangerId: String?,
    val malwareTitle: String?,
    /** "Open supported links" state (null = app has no app links). */
    val appLinksAllowed: Boolean? = null,
    /**
     * Danger Mode actually planned to turn app links off for
     * this app. Restore re-enables links only for these apps:
     * an app whose link state was on but unreadable (or core
     * protected) was skipped, never turned off, and Restore
     * must not claim to have re-enabled it.
     */
    val appLinksTurnedOff: Boolean = false,
    /** Accessibility components enabled at snapshot time. */
    val accessibilityComponents: List<String> = emptyList(),
    /** Notification-listener components enabled at snapshot time. */
    val notificationListenerComponents: List<String> = emptyList(),
    /** App-ops Danger Mode switched off (Restore re-allows them). */
    val appOpsAllowed: List<String> = emptyList(),
)

/** The persisted pre-lockdown snapshot (survives app restart). */
data class DangerModeSnapshot(
    val id: String,
    val createdMs: Long,
    val malwareScanMs: Long?,
    val entries: List<DangerModeSnapshotEntry>,
    /** Set when a restore finished; the offer clears only on full restore. */
    val restoredMs: Long? = null,
) {
    fun entryFor(packageName: String): DangerModeSnapshotEntry? =
        entries.firstOrNull { it.packageName == packageName }
}

/** Builds the snapshot from the same inputs + plan the user confirmed. */
object DangerModeSnapshotBuilder {

    fun build(
        plan: DangerModePlan,
        inputs: List<DangerModeAppInput>,
        nowMs: Long,
    ): DangerModeSnapshot {
        val inputsByPkg = inputs.associateBy { it.app.packageName }
        val entries = plan.affectedApps.mapNotNull { appPlan ->
            val input = inputsByPkg[appPlan.app.packageName] ?: return@mapNotNull null
            val signals = input.signals
            DangerModeSnapshotEntry(
                packageName = appPlan.app.packageName,
                label = appPlan.app.label,
                uid = appPlan.app.uid,
                isSystem = appPlan.app.isSystem,
                // Snapshot exactly the revocable granted set the
                // plan may revoke (plus any removable granted
                // permission, so Restore is complete even if the
                // plan and snapshot are built moments apart).
                grantedPermissions = signals?.let {
                    (PermissionRemovability.removableOf(it) intersect it.grantedPermissions)
                        .sorted()
                } ?: appPlan.permissionsToRevoke,
                overlayAllowed = signals?.hasOverlayAccess ?: false,
                writeSettingsAllowed = signals?.canWriteSettings ?: false,
                installPackagesAllowed = signals?.canInstallPackages ?: false,
                adminComponents = input.adminComponents,
                bgDataRestricted = input.bgDataRestricted,
                wasEnabled = signals?.isEnabled ?: true,
                malwareAction = appPlan.malwareAction,
                malwareDangerId = appPlan.malwareDangerId,
                malwareTitle = appPlan.malwareTitle,
                appLinksAllowed = input.appLinksAllowed,
                // Exactly the apps whose links the plan turns
                // off, so Restore re-enables precisely those
                // (same rule as appOpsAllowed below).
                appLinksTurnedOff = appPlan.appLinksOff,
                accessibilityComponents = input.accessibilityComponents,
                notificationListenerComponents = input.notificationListenerComponents,
                // Exactly the ops the plan switches off, so
                // Restore re-allows precisely those.
                appOpsAllowed = appPlan.appOpsOff.map { it.op },
            )
        }
        return DangerModeSnapshot(
            id = "danger-mode-$nowMs",
            createdMs = nowMs,
            malwareScanMs = plan.malwareScanMs,
            entries = entries,
        )
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/** Device effects Danger Mode needs. Every write is readback-verified. */
interface DangerModeOps {
    suspend fun isShizukuConnected(): Boolean
    suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult
    suspend fun revokePermission(pkg: String, permission: String): OpResult
    suspend fun grantPermission(pkg: String, permission: String): OpResult
    suspend fun setSpecialAccess(pkg: String, permission: String, allowed: Boolean): OpResult
    suspend fun removeDeviceAdmin(component: String): OpResult
    suspend fun uninstallApp(pkg: String): OpResult
    suspend fun disableApp(pkg: String): OpResult
    suspend fun enableApp(pkg: String): OpResult
    suspend fun forceStop(pkg: String): OpResult
    suspend fun isInstalled(pkg: String): Boolean
    suspend fun isEnabled(pkg: String): Boolean?
    suspend fun readGrantedPermissions(pkg: String): Set<String>?

    /** Sets "Open supported links" link handling, readback-verified. */
    suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult

    /** Current link-handling state; null = no app links / unreadable. */
    suspend fun readAppLinksAllowed(pkg: String): Boolean?

    /** Sets one app-op allowed/ignored, readback-verified. */
    suspend fun setAppOp(pkg: String, op: String, allowed: Boolean): OpResult

    /**
     * Enables/disables this app's accessibility-service
     * components in the secure setting, readback-verified.
     */
    suspend fun setAccessibilityEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult

    /**
     * Enables/disables this app's notification-listener
     * components in the secure setting, readback-verified.
     */
    suspend fun setNotificationListenerEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult

    /**
     * Plain failure wording for report details (H-12
     * residual): the platform layer returns the in-app
     * language's string resource so a Bengali report never
     * shows a hardcoded English line. The English defaults
     * keep pure-engine tests and any other implementer
     * working without a Context.
     */
    suspend fun failureText(kind: DangerModeFailureText): String = when (kind) {
        DangerModeFailureText.CHANGE_FAILED -> "The change could not be completed."
        DangerModeFailureText.CHANGE_UNCONFIRMED ->
            "the change could not be confirmed"
        DangerModeFailureText.DELETE_UNCONFIRMED ->
            "the deletion could not be confirmed"
    }
}

/** Which generic failure line a report detail needs. */
enum class DangerModeFailureText {
    CHANGE_FAILED,
    CHANGE_UNCONFIRMED,
    DELETE_UNCONFIRMED,
}

enum class DangerModeItemStatus { DONE, FAILED, UNVERIFIED, SKIPPED, NOT_ATTEMPTED }

/** Outcome of one executed item (one app × one category/permission). */
data class DangerModeItemResult(
    val packageName: String,
    val label: String,
    val category: DangerModeCategory,
    val status: DangerModeItemStatus,
    /** Permission concerned (PERMISSIONS / special-access items). */
    val permission: String? = null,
    /** Failure/skip detail (plain reason key or gateway message). */
    val detail: String = "",
    val skipReason: DangerModeSkipReason? = null,
)

enum class DangerModeMalwareStatus { DELETED, CONTAINED, FAILED, NOTICE_ONLY }

/** Per-malware-app outcome for the report + History. */
data class DangerModeMalwareOutcome(
    val packageName: String,
    val label: String,
    val dangerId: String?,
    val detectionTitle: String?,
    val status: DangerModeMalwareStatus,
    val detail: String,
    val atMs: Long,
    /** True when the app was safe-listed and malware overrode it (Worker J). */
    val wasSafeListed: Boolean = false,
)

/**
 * Resume state after a process kill (Jit, 9 Dec 2026):
 * results already produced plus the (category|package)
 * app keys fully completed — those apps are not redone.
 */
data class DangerModeResume(
    val priorItems: List<DangerModeItemResult> = emptyList(),
    val priorMalware: List<DangerModeMalwareOutcome> = emptyList(),
    val completedAppKeys: Set<String> = emptySet(),
)

/** Live progress emitted during execution/restore. */
data class DangerModeProgress(
    val category: DangerModeCategory,
    val done: Int,
    val total: Int,
    val currentLabel: String,
)

/** The final Danger Mode report (persisted; shown after execution). */
data class DangerModeReport(
    val snapshotId: String,
    val startedMs: Long,
    val finishedMs: Long,
    val cancelled: Boolean,
    /** Shizuku dropped mid-run; remaining items were not attempted. */
    val interrupted: Boolean,
    /** Shizuku absent at start: nothing ran at all. */
    val blockedNoShizuku: Boolean,
    /** Snapshot could not be persisted: nothing ran (no irreversible run). */
    val snapshotFailed: Boolean = false,
    val counts: DangerModeCounts,
    val items: List<DangerModeItemResult>,
    val malware: List<DangerModeMalwareOutcome>,
    val exemptions: List<DangerModeExemptionRecord>,
    val skipSummaries: List<DangerModeSkipSummary>,
) {
    fun doneCount(category: DangerModeCategory): Int =
        items.count { it.category == category && it.status == DangerModeItemStatus.DONE }

    fun failedCount(category: DangerModeCategory): Int =
        items.count {
            it.category == category &&
                (it.status == DangerModeItemStatus.FAILED ||
                    it.status == DangerModeItemStatus.UNVERIFIED)
        }

    val totalDone: Int get() = items.count { it.status == DangerModeItemStatus.DONE }
    val totalFailed: Int
        get() = items.count {
            it.status == DangerModeItemStatus.FAILED ||
                it.status == DangerModeItemStatus.UNVERIFIED
        }
    val totalNotAttempted: Int
        get() = items.count { it.status == DangerModeItemStatus.NOT_ATTEMPTED }
    val deletedMalware: List<DangerModeMalwareOutcome>
        get() = malware.filter { it.status == DangerModeMalwareStatus.DELETED }
    val containedMalware: List<DangerModeMalwareOutcome>
        get() = malware.filter { it.status == DangerModeMalwareStatus.CONTAINED }

    /** Exemption records of one [reason] (report lists). */
    fun exemptionsOf(reason: DangerModeExemption): List<DangerModeExemptionRecord> =
        exemptions.filter { it.reason == reason }

    /** Apps kept safe by the user's Safe List, with names. */
    val safeListExemptions: List<DangerModeExemptionRecord>
        get() = exemptionsOf(DangerModeExemption.USER_SAFE_LIST)

    /** Partial = cancelled/interrupted or any item failed/unattempted. */
    val isPartial: Boolean
        get() = cancelled || interrupted || totalFailed > 0 || totalNotAttempted > 0
}

/** One restore step the user must finish by hand. */
data class DangerModeManualStep(
    val packageName: String,
    val label: String,
    val reason: DangerModeSkipReason,
    val detail: String = "",
)

/** The Restore report: what came back, what could not, and why. */
data class DangerModeRestoreReport(
    val snapshotId: String,
    val startedMs: Long,
    val finishedMs: Long,
    val cancelled: Boolean,
    val blockedNoShizuku: Boolean,
    val items: List<DangerModeItemResult>,
    /** Apps Danger Mode deleted (cannot be restored). */
    val deletedApps: List<String>,
    val manualSteps: List<DangerModeManualStep>,
) {
    fun doneCount(category: DangerModeCategory): Int =
        items.count { it.category == category && it.status == DangerModeItemStatus.DONE }

    val totalFailed: Int
        get() = items.count {
            it.status == DangerModeItemStatus.FAILED ||
                it.status == DangerModeItemStatus.UNVERIFIED
        }

    /** Full restore = nothing failed and no manual step remains. */
    val fullyRestored: Boolean
        get() = !cancelled && !blockedNoShizuku && totalFailed == 0 && manualSteps.isEmpty()
}

/**
 * Executes a confirmed plan and restores from a snapshot.
 * Async by construction (every op suspends on the gateway's IO
 * dispatcher); progress is emitted per item; cancellation is
 * cooperative between items, never mid-write.
 *
 * Execution state machine (v2.1.4, defined explicitly):
 *
 * ```
 * PLAN ──(user confirms exact counts)──▶ SNAPSHOT
 *   ▲                                      │ persist ok
 *   │ persist fails: nothing runs,         ▼
 *   │ report.snapshotFailed             EXECUTE ──▶ VERIFY (per item,
 *   │                                      │          readback in ops)
 *   │                                      ▼
 *   │                                   REPORT (persisted; History +
 *   │                                      │     run history recorded)
 *   │                                      ▼
 *   └────────────── RESTORE ◀──(one tap, snapshot present)
 *                      │
 *                      ├─ full restore ──▶ snapshot cleared,
 *                      │                   contained malware
 *                      │                   reactivated in History
 *                      └─ partial ──▶ snapshot kept (restoredMs
 *                                     stamped), Restore offered
 *                                     again with manual steps
 * ```
 *
 * Transitions and failure behavior:
 * - PLAN: pure computation from fresh signals + a fresh
 *   malware scan. No device state changes. Shizuku absent →
 *   prepare fails; no plan is offered (no fake partial run).
 * - SNAPSHOT: the pre-state of every affected app is
 *   persisted (commit) BEFORE any write. Persist failure
 *   aborts the run untouched — an irreversible lockdown is
 *   never started.
 * - EXECUTE: category order MALWARE_DELETE → MALWARE_CONTAIN
 *   → BACKGROUND_DATA → OVERLAY → WRITE_SETTINGS →
 *   INSTALL_PACKAGES → DEVICE_ADMIN → PERMISSIONS →
 *   APP_LINKS → USAGE_ACCESS → NOTIFICATION_LISTENER →
 *   ACCESSIBILITY → VPN_CONSENT → PICTURE_IN_PICTURE →
 *   EXACT_ALARM → ALL_FILES_ACCESS → MEDIA_MANAGEMENT →
 *   WIFI_CONTROL → APP_OPS. Each item is one verified write.
 * - VERIFY: every write is readback-verified inside the ops
 *   layer (appop re-read, permission re-check, setting
 *   re-read, link-state re-read). A write whose readback
 *   disagrees is FAILED, never DONE; an unreadable readback
 *   is UNVERIFIED. Delete failure falls back to containment
 *   (disable + network block) and is reported as such.
 * - Cancel: cooperative, checked between items and between
 *   categories. Applied items stay applied (the snapshot
 *   restores them); unreached planned items are reported
 *   NOT_ATTEMPTED. The report is marked partial.
 * - Interrupt: Shizuku is re-checked at every category
 *   boundary; a drop stops the run the same way as cancel
 *   (interrupted=true, NOT_ATTEMPTED for the rest).
 * - Partial failure: any FAILED/UNVERIFIED/NOT_ATTEMPTED item
 *   makes the report partial; failures are listed per app
 *   with reasons. Nothing is silently dropped: every
 *   planned item ends as DONE, FAILED, UNVERIFIED, or
 *   NOT_ATTEMPTED, and every unchangeable item was already
 *   a counted skip in the plan.
 * - REPORT: persisted across restart; malware outcomes land
 *   in History (Deleted/Contained + timestamp) and the run
 *   in Run history.
 * - RESTORE: re-enable → bg-data unrestrict → special access
 *   → app links → app-ops → listeners → accessibility →
 *   permissions (each readback-verified). Deleted apps are
 *   listed as unrestorable; device-admin and failed service
 *   re-enables become explicit manual steps. The snapshot
 *   is cleared ONLY on a full restore (nothing failed, no
 *   manual steps); otherwise it stays for another attempt.
 */
class DangerModeExecutor(
    private val ops: DangerModeOps,
    private val clock: Clock = SystemClock,
) {

    suspend fun execute(
        plan: DangerModePlan,
        snapshot: DangerModeSnapshot,
        onProgress: (DangerModeProgress) -> Unit = {},
        isCancelled: () -> Boolean = { false },
        onItemResult: (DangerModeItemResult) -> Unit = {},
        onMalwareOutcome: (DangerModeMalwareOutcome) -> Unit = {},
        resume: DangerModeResume? = null,
    ): DangerModeReport {
        val startedMs = clock.nowMs()
        if (plan.blockedNoShizuku || !ops.isShizukuConnected()) {
            // No fake partial run: without Shizuku nothing executes.
            return DangerModeReport(
                snapshotId = snapshot.id,
                startedMs = startedMs,
                finishedMs = clock.nowMs(),
                cancelled = false,
                interrupted = false,
                blockedNoShizuku = true,
                counts = plan.counts,
                items = emptyList(),
                malware = emptyList(),
                exemptions = plan.exemptions,
                skipSummaries = plan.skipSummaries,
            )
        }

        val items = (resume?.priorItems ?: emptyList()).toMutableList()
        val malwareOutcomes = (resume?.priorMalware ?: emptyList()).toMutableList()
        var cancelled = false
        var interrupted = false
        var done = 0
        val total = plan.counts.plannedItems

        var emittedResults = items.size
        var emittedMalware = malwareOutcomes.size
        fun emitNewResults() {
            while (emittedResults < items.size) {
                onItemResult(items[emittedResults])
                emittedResults++
            }
            while (emittedMalware < malwareOutcomes.size) {
                onMalwareOutcome(malwareOutcomes[emittedMalware])
                emittedMalware++
            }
        }

        fun progress(category: DangerModeCategory, label: String) {
            // The previous item finished: stream its result
            // before announcing the next app (Jit, 9 Dec 2026).
            emitNewResults()
            onProgress(DangerModeProgress(category, done, total, label))
        }

        // Category order: delete malware first (its other actions
        // would be moot), then containment, then the mass
        // lockdown categories.
        val categoryOrder = listOf(
            DangerModeCategory.MALWARE_DELETE,
            DangerModeCategory.MALWARE_CONTAIN,
            DangerModeCategory.BACKGROUND_DATA,
            DangerModeCategory.OVERLAY,
            DangerModeCategory.WRITE_SETTINGS,
            DangerModeCategory.INSTALL_PACKAGES,
            DangerModeCategory.DEVICE_ADMIN,
            DangerModeCategory.PERMISSIONS,
            DangerModeCategory.APP_LINKS,
            DangerModeCategory.USAGE_ACCESS,
            DangerModeCategory.NOTIFICATION_LISTENER,
            DangerModeCategory.ACCESSIBILITY,
            DangerModeCategory.VPN_CONSENT,
            DangerModeCategory.PICTURE_IN_PICTURE,
            DangerModeCategory.EXACT_ALARM,
            DangerModeCategory.ALL_FILES_ACCESS,
            DangerModeCategory.MEDIA_MANAGEMENT,
            DangerModeCategory.WIFI_CONTROL,
            DangerModeCategory.APP_OPS,
        )

        categoryLoop@ for (category in categoryOrder) {
            if (isCancelled()) {
                cancelled = true
                break
            }
            if (!ops.isShizukuConnected()) {
                interrupted = true
                break
            }
            for (appPlan in plan.affectedApps) {
                if (isCancelled()) {
                    cancelled = true
                    break@categoryLoop
                }
                val pkg = appPlan.app.packageName
                val label = appPlan.app.label
                // Resume (Jit, 9 Dec 2026): apps fully
                // completed before the kill are not redone;
                // their checkpointed items already count.
                if (resume != null &&
                    "$category|$pkg" in resume.completedAppKeys
                ) {
                    done += resume.priorItems.count {
                        it.category == category && it.packageName == pkg
                    }
                    continue
                }
                when (category) {
                    DangerModeCategory.MALWARE_DELETE -> {
                        if (appPlan.malwareAction != DangerModeMalwareAction.DELETE) continue
                        progress(category, label)
                        val result = runOp { ops.uninstallApp(pkg) }
                        if (result is OpResult.Success) {
                            items += item(appPlan, category, DangerModeItemStatus.DONE)
                            malwareOutcomes += malwareOutcome(
                                appPlan, DangerModeMalwareStatus.DELETED,
                                "Deleted by Danger Mode",
                            )
                        } else {
                            // Delete failed: fall back to containment
                            // so the malware is still neutralized.
                            // Levers are forced here: the plan only
                            // computed them for CONTAIN apps.
                            val reason = result.failureReason
                                ?: ops.failureText(
                                    DangerModeFailureText.DELETE_UNCONFIRMED,
                                )
                            val containment = contain(appPlan, items, forceLevers = true)
                            done += containment.extraItems
                            val contained = containment.contained
                            items += item(
                                appPlan, category,
                                DangerModeItemStatus.FAILED,
                                detail = "Could not be deleted: $reason" +
                                    if (contained) {
                                        "; disabled and blocked from the " +
                                            "network instead (${containment.detail})"
                                    } else {
                                        ""
                                    },
                            )
                            malwareOutcomes += malwareOutcome(
                                appPlan,
                                if (contained) {
                                    DangerModeMalwareStatus.CONTAINED
                                } else {
                                    DangerModeMalwareStatus.FAILED
                                },
                                "Could not be deleted: $reason" +
                                    if (contained) {
                                        ". Disabled and blocked from the " +
                                            "network instead."
                                    } else {
                                        ". It also could not be disabled " +
                                            "or blocked."
                                    },
                            )
                        }
                        done++
                    }
                    DangerModeCategory.MALWARE_CONTAIN -> {
                        if (appPlan.malwareAction != DangerModeMalwareAction.CONTAIN) continue
                        progress(category, label)
                        val containment = contain(appPlan, items)
                        done += containment.extraItems
                        val contained = containment.contained
                        items += item(
                            appPlan, category,
                            if (contained) {
                                DangerModeItemStatus.DONE
                            } else {
                                DangerModeItemStatus.FAILED
                            },
                            detail = containment.detail,
                        )
                        malwareOutcomes += malwareOutcome(
                            appPlan,
                            if (contained) {
                                DangerModeMalwareStatus.CONTAINED
                            } else {
                                DangerModeMalwareStatus.FAILED
                            },
                            if (contained) {
                                "System malware cannot be removed; " +
                                    "disabled and blocked from the network"
                            } else {
                                "System malware could not be disabled or blocked"
                            },
                        )
                        done++
                    }
                    DangerModeCategory.BACKGROUND_DATA -> {
                        if (!appPlan.bgDataOff) continue
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp { ops.setBgDataRestricted(appPlan.app.uid, true) },
                        )
                        done++
                    }
                    DangerModeCategory.OVERLAY -> {
                        if (!appPlan.overlayOff) continue
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp {
                                ops.setSpecialAccess(pkg, SpecialAccess.OVERLAY, false)
                            },
                            permission = SpecialAccess.OVERLAY,
                        )
                        done++
                    }
                    DangerModeCategory.WRITE_SETTINGS -> {
                        if (!appPlan.writeSettingsOff) continue
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp {
                                ops.setSpecialAccess(
                                    pkg, DangerModePlanner.WRITE_SETTINGS_PERMISSION, false,
                                )
                            },
                            permission = DangerModePlanner.WRITE_SETTINGS_PERMISSION,
                        )
                        done++
                    }
                    DangerModeCategory.INSTALL_PACKAGES -> {
                        if (!appPlan.installPackagesOff) continue
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp {
                                ops.setSpecialAccess(
                                    pkg, SpecialAccess.INSTALL_PACKAGES, false,
                                )
                            },
                            permission = SpecialAccess.INSTALL_PACKAGES,
                        )
                        done++
                    }
                    DangerModeCategory.DEVICE_ADMIN -> {
                        for (component in appPlan.adminComponentsToRemove) {
                            if (isCancelled()) {
                                cancelled = true
                                break@categoryLoop
                            }
                            progress(category, label)
                            items += opItem(
                                appPlan, category,
                                runOp { ops.removeDeviceAdmin(component) },
                                permission = SpecialAccess.DEVICE_ADMIN,
                            )
                            done++
                        }
                    }
                    DangerModeCategory.PERMISSIONS -> {
                        for (permission in appPlan.permissionsToRevoke) {
                            if (isCancelled()) {
                                cancelled = true
                                break@categoryLoop
                            }
                            progress(category, label)
                            items += opItem(
                                appPlan, category,
                                runOp { ops.revokePermission(pkg, permission) },
                                permission = permission,
                            )
                            done++
                        }
                    }
                    DangerModeCategory.APP_LINKS -> {
                        if (!appPlan.appLinksOff) continue
                        progress(category, label)
                        val result = runOp { ops.setAppLinksAllowed(pkg, false) }
                        // Readback beyond the gateway's own: link
                        // handling must now read OFF.
                        val verified = when (result) {
                            is OpResult.Success -> {
                                val nowAllowed = runCatching {
                                    ops.readAppLinksAllowed(pkg)
                                }.getOrNull()
                                if (nowAllowed == true) {
                                    OpResult.Failed(
                                        "Open supported links is still on after change",
                                    )
                                } else {
                                    result
                                }
                            }
                            else -> result
                        }
                        items += opItem(appPlan, category, verified)
                        done++
                    }
                    DangerModeCategory.NOTIFICATION_LISTENER -> {
                        if (appPlan.notificationListenerComponentsToDisable.isEmpty()) {
                            continue
                        }
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp {
                                ops.setNotificationListenerEnabled(
                                    pkg,
                                    appPlan.notificationListenerComponentsToDisable,
                                    false,
                                )
                            },
                            permission = SpecialAccess.NOTIFICATION_LISTENER,
                        )
                        done++
                    }
                    DangerModeCategory.ACCESSIBILITY -> {
                        if (appPlan.accessibilityComponentsToDisable.isEmpty()) continue
                        progress(category, label)
                        items += opItem(
                            appPlan, category,
                            runOp {
                                ops.setAccessibilityEnabled(
                                    pkg,
                                    appPlan.accessibilityComponentsToDisable,
                                    false,
                                )
                            },
                            permission = SpecialAccess.ACCESSIBILITY,
                        )
                        done++
                    }
                    DangerModeCategory.USAGE_ACCESS,
                    DangerModeCategory.VPN_CONSENT,
                    DangerModeCategory.PICTURE_IN_PICTURE,
                    DangerModeCategory.EXACT_ALARM,
                    DangerModeCategory.ALL_FILES_ACCESS,
                    DangerModeCategory.MEDIA_MANAGEMENT,
                    DangerModeCategory.WIFI_CONTROL,
                    DangerModeCategory.APP_OPS,
                    -> {
                        for (appOp in appPlan.appOpsOff.filter { it.category == category }) {
                            if (isCancelled()) {
                                cancelled = true
                                break@categoryLoop
                            }
                            progress(category, label)
                            val result = runOp { ops.setAppOp(pkg, appOp.op, false) }
                            items += opItem(
                                appPlan, category, result, permission = appOp.op,
                            )
                            done++
                            // Revoking VPN consent does not drop a
                            // live tunnel by itself: force-stop so
                            // the connection actually ends.
                            if (category == DangerModeCategory.VPN_CONSENT &&
                                result is OpResult.Success
                            ) {
                                runOp { ops.forceStop(pkg) }
                            }
                        }
                    }
                    DangerModeCategory.PREMIUM_SMS -> Unit // skip-only
                }
            }
        }

        // Malware notices for exempt functional necessities.
        for (appPlan in plan.apps) {
            if (appPlan.malwareAction == DangerModeMalwareAction.NOTICE_ONLY) {
                malwareOutcomes += malwareOutcome(
                    appPlan, DangerModeMalwareStatus.NOTICE_ONLY,
                    "Matches the malware database but is required to run " +
                        "Danger Mode, so it was not deleted",
                )
            }
        }

        // Anything planned but never reached (cancel/interrupt)
        // is reported as NOT_ATTEMPTED, never silently dropped.
        if (cancelled || interrupted) {
            items += notAttemptedItems(plan, items)
        }
        emitNewResults()

        return DangerModeReport(
            snapshotId = snapshot.id,
            startedMs = startedMs,
            finishedMs = clock.nowMs(),
            cancelled = cancelled,
            interrupted = interrupted,
            blockedNoShizuku = false,
            counts = plan.counts,
            items = items.distinctBy {
                "${it.category}|${it.packageName}|${it.permission}"
            },
            malware = malwareOutcomes.distinctBy { it.packageName },
            exemptions = plan.exemptions,
            skipSummaries = plan.skipSummaries,
        )
    }

    private data class Containment(
        val contained: Boolean,
        val detail: String,
        /** Extra items recorded (the bg-block item), for progress accounting. */
        val extraItems: Int,
    )

    /**
     * Containment: disable (when planned) + bg block + force-stop.
     * The bg block records its own BACKGROUND_DATA item; the
     * disable outcome folds into the single MALWARE_CONTAIN
     * summary item the caller adds, so per-category counts stay
     * one-per-app.
     *
     * [forceLevers] is the delete-failure fallback: the plan
     * computed no levers for a DELETE app, so derive them here
     * (disable when the app is disableable, bg-block when the
     * UID supports it) instead of containing with nothing.
     */
    private suspend fun contain(
        appPlan: DangerModeAppPlan,
        items: MutableList<DangerModeItemResult>,
        forceLevers: Boolean = false,
    ): Containment {
        val parts = mutableListOf<String>()
        var contained = false
        var extraItems = 0
        val doDisable = appPlan.containDisable || (forceLevers &&
            appPlan.app.uid >= 10_000 &&
            appPlan.app.packageName !in DangerModePlanner.CORE_PROTECTED)
        val doBgBlock = appPlan.containBgBlock || (forceLevers &&
            appPlan.app.uid >= 10_000)
        if (doDisable) {
            val result = runOp { ops.disableApp(appPlan.app.packageName) }
            if (result is OpResult.Success) {
                contained = true
                parts += "disabled"
            } else {
                parts += "could not be disabled: " +
                    (result.failureReason ?: ops.failureText(
                        DangerModeFailureText.CHANGE_UNCONFIRMED,
                    ))
            }
        }
        if (doBgBlock) {
            val result = runOp { ops.setBgDataRestricted(appPlan.app.uid, true) }
            items += opItem(appPlan, DangerModeCategory.BACKGROUND_DATA, result)
            extraItems++
            if (result is OpResult.Success) {
                contained = true
                parts += "blocked from the network"
            } else {
                parts += "could not be blocked from the network: " +
                    (result.failureReason ?: ops.failureText(
                        DangerModeFailureText.CHANGE_UNCONFIRMED,
                    ))
            }
        }
        runOp { ops.forceStop(appPlan.app.packageName) }
        val detail = when {
            contained && parts.isNotEmpty() ->
                parts.joinToString(", ") + "; cannot be removed"
            contained -> "disabled and blocked; cannot be removed"
            parts.isNotEmpty() -> parts.joinToString(", ")
            else -> "there was no way to disable or block it; " +
                "it cannot be removed"
        }
        return Containment(contained, detail, extraItems)
    }

    private fun notAttemptedItems(
        plan: DangerModePlan,
        attempted: List<DangerModeItemResult>,
    ): List<DangerModeItemResult> {
        val attemptedKeys = attempted.map {
            Triple(it.packageName, it.category, it.permission)
        }.toSet()
        val out = mutableListOf<DangerModeItemResult>()
        fun add(appPlan: DangerModeAppPlan, category: DangerModeCategory, permission: String? = null) {
            val key = Triple(appPlan.app.packageName, category, permission)
            if (key !in attemptedKeys) {
                out += item(appPlan, category, DangerModeItemStatus.NOT_ATTEMPTED, permission)
            }
        }
        for (appPlan in plan.affectedApps) {
            when (appPlan.malwareAction) {
                DangerModeMalwareAction.DELETE ->
                    add(appPlan, DangerModeCategory.MALWARE_DELETE)
                DangerModeMalwareAction.CONTAIN ->
                    add(appPlan, DangerModeCategory.MALWARE_CONTAIN)
                else -> Unit
            }
            if (appPlan.bgDataOff || appPlan.containBgBlock) {
                add(appPlan, DangerModeCategory.BACKGROUND_DATA)
            }
            if (appPlan.overlayOff) {
                add(appPlan, DangerModeCategory.OVERLAY, SpecialAccess.OVERLAY)
            }
            if (appPlan.writeSettingsOff) {
                add(
                    appPlan, DangerModeCategory.WRITE_SETTINGS,
                    DangerModePlanner.WRITE_SETTINGS_PERMISSION,
                )
            }
            if (appPlan.installPackagesOff) {
                add(
                    appPlan, DangerModeCategory.INSTALL_PACKAGES,
                    SpecialAccess.INSTALL_PACKAGES,
                )
            }
            appPlan.adminComponentsToRemove.forEach {
                add(appPlan, DangerModeCategory.DEVICE_ADMIN, SpecialAccess.DEVICE_ADMIN)
            }
            appPlan.permissionsToRevoke.forEach { permission ->
                add(appPlan, DangerModeCategory.PERMISSIONS, permission)
            }
            if (appPlan.appLinksOff) add(appPlan, DangerModeCategory.APP_LINKS)
            if (appPlan.accessibilityComponentsToDisable.isNotEmpty()) {
                add(
                    appPlan, DangerModeCategory.ACCESSIBILITY,
                    SpecialAccess.ACCESSIBILITY,
                )
            }
            if (appPlan.notificationListenerComponentsToDisable.isNotEmpty()) {
                add(
                    appPlan, DangerModeCategory.NOTIFICATION_LISTENER,
                    SpecialAccess.NOTIFICATION_LISTENER,
                )
            }
            appPlan.appOpsOff.forEach { appOp ->
                add(appPlan, appOp.category, appOp.op)
            }
        }
        return out
    }

    // -------------------------------------------------------------------
    // Restore
    // -------------------------------------------------------------------

    suspend fun restore(
        snapshot: DangerModeSnapshot,
        onProgress: (DangerModeProgress) -> Unit = {},
        isCancelled: () -> Boolean = { false },
        onItemResult: (DangerModeItemResult) -> Unit = {},
        resume: DangerModeResume? = null,
    ): DangerModeRestoreReport {
        val startedMs = clock.nowMs()
        if (!ops.isShizukuConnected()) {
            return DangerModeRestoreReport(
                snapshotId = snapshot.id,
                startedMs = startedMs,
                finishedMs = clock.nowMs(),
                cancelled = false,
                blockedNoShizuku = true,
                items = emptyList(),
                deletedApps = emptyList(),
                manualSteps = emptyList(),
            )
        }
        val items = (resume?.priorItems ?: emptyList()).toMutableList()
        val deletedApps = mutableListOf<String>()
        val manualSteps = mutableListOf<DangerModeManualStep>()
        var cancelled = false
        var done = 0

        fun resumeDone(category: DangerModeCategory, pkg: String, permission: String? = null): Boolean {
            val key = "$category|$pkg|${permission ?: ""}"
            val doneAlready = resume != null && resume.priorItems.any {
                "${it.category}|${it.packageName}|${it.permission ?: ""}" == key
            }
            if (doneAlready) done++
            return doneAlready
        }
        val total = snapshot.entries.sumOf { entry ->
            entry.grantedPermissions.size +
                (if (entry.overlayAllowed) 1 else 0) +
                (if (entry.writeSettingsAllowed) 1 else 0) +
                (if (entry.installPackagesAllowed) 1 else 0) +
                (if (!entry.bgDataRestricted) 1 else 0) +
                (if (entry.wasEnabled) 1 else 0) +
                (if (entry.appLinksTurnedOff) 1 else 0) +
                (if (entry.accessibilityComponents.isNotEmpty()) 1 else 0) +
                (if (entry.notificationListenerComponents.isNotEmpty()) 1 else 0) +
                entry.appOpsAllowed.size
        }

        var emittedResults = items.size
        fun emitNewResults() {
            while (emittedResults < items.size) {
                onItemResult(items[emittedResults])
                emittedResults++
            }
        }

        entryLoop@ for (entry in snapshot.entries) {
            if (isCancelled()) {
                cancelled = true
                break
            }
            val pkg = entry.packageName
            if (entry.malwareAction == DangerModeMalwareAction.DELETE) {
                deletedApps += entry.label
                continue
            }
            if (!ops.isInstalled(pkg)) {
                manualSteps += DangerModeManualStep(
                    pkg, entry.label, DangerModeSkipReason.APP_NOT_INSTALLED,
                    "App is no longer installed",
                )
                continue
            }
            // Re-enable first (containment may have disabled it);
            // permissions cannot be granted to a disabled app
            // reliably, and the user expects the app back whole.
            if (entry.wasEnabled &&
                !resumeDone(DangerModeCategory.MALWARE_CONTAIN, pkg) &&
                ops.isEnabled(pkg) == false
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.MALWARE_CONTAIN, done, total, entry.label,
                    ),
                )
                items += restoreItem(
                    entry, DangerModeCategory.MALWARE_CONTAIN,
                    runOp { ops.enableApp(pkg) },
                )
                done++
            }
            if (!entry.bgDataRestricted &&
                !resumeDone(DangerModeCategory.BACKGROUND_DATA, pkg)
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.BACKGROUND_DATA, done, total, entry.label,
                    ),
                )
                items += restoreItem(
                    entry, DangerModeCategory.BACKGROUND_DATA,
                    runOp { ops.setBgDataRestricted(entry.uid, false) },
                )
                done++
            }
            if (entry.overlayAllowed &&
                !resumeDone(DangerModeCategory.OVERLAY, pkg, SpecialAccess.OVERLAY)
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(DangerModeCategory.OVERLAY, done, total, entry.label),
                )
                items += restoreItem(
                    entry, DangerModeCategory.OVERLAY,
                    runOp { ops.setSpecialAccess(pkg, SpecialAccess.OVERLAY, true) },
                    permission = SpecialAccess.OVERLAY,
                )
                done++
            }
            if (entry.writeSettingsAllowed &&
                !resumeDone(
                    DangerModeCategory.WRITE_SETTINGS, pkg,
                    DangerModePlanner.WRITE_SETTINGS_PERMISSION,
                )
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.WRITE_SETTINGS, done, total, entry.label,
                    ),
                )
                items += restoreItem(
                    entry, DangerModeCategory.WRITE_SETTINGS,
                    runOp {
                        ops.setSpecialAccess(
                            pkg, DangerModePlanner.WRITE_SETTINGS_PERMISSION, true,
                        )
                    },
                    permission = DangerModePlanner.WRITE_SETTINGS_PERMISSION,
                )
                done++
            }
            if (entry.installPackagesAllowed &&
                !resumeDone(
                    DangerModeCategory.INSTALL_PACKAGES, pkg,
                    SpecialAccess.INSTALL_PACKAGES,
                )
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.INSTALL_PACKAGES, done, total, entry.label,
                    ),
                )
                items += restoreItem(
                    entry, DangerModeCategory.INSTALL_PACKAGES,
                    runOp { ops.setSpecialAccess(pkg, SpecialAccess.INSTALL_PACKAGES, true) },
                    permission = SpecialAccess.INSTALL_PACKAGES,
                )
                done++
            }
            if (entry.appLinksTurnedOff &&
                !resumeDone(DangerModeCategory.APP_LINKS, pkg)
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.APP_LINKS, done, total, entry.label,
                    ),
                )
                val result = runOp { ops.setAppLinksAllowed(pkg, true) }
                val verified = when (result) {
                    is OpResult.Success -> {
                        val nowAllowed = runCatching {
                            ops.readAppLinksAllowed(pkg)
                        }.getOrNull()
                        if (nowAllowed == false) {
                            OpResult.Failed(
                                "Open supported links did not read back as on",
                            )
                        } else {
                            result
                        }
                    }
                    else -> result
                }
                items += restoreItem(entry, DangerModeCategory.APP_LINKS, verified)
                done++
            }
            for (op in entry.appOpsAllowed) {
                if (isCancelled()) {
                    cancelled = true
                    break@entryLoop
                }
                val category = DangerModeAppOps.categoryFor(op)
                if (resumeDone(category, pkg, op)) continue
                onProgress(DangerModeProgress(category, done, total, entry.label))
                items += restoreItem(
                    entry, category,
                    runOp { ops.setAppOp(pkg, op, true) },
                    permission = op,
                )
                done++
            }
            if (entry.notificationListenerComponents.isNotEmpty() &&
                !resumeDone(
                    DangerModeCategory.NOTIFICATION_LISTENER, pkg,
                    SpecialAccess.NOTIFICATION_LISTENER,
                )
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.NOTIFICATION_LISTENER, done, total, entry.label,
                    ),
                )
                val result = runOp {
                    ops.setNotificationListenerEnabled(
                        pkg, entry.notificationListenerComponents, true,
                    )
                }
                items += restoreItem(
                    entry, DangerModeCategory.NOTIFICATION_LISTENER, result,
                    permission = SpecialAccess.NOTIFICATION_LISTENER,
                )
                if (result !is OpResult.Success) {
                    manualSteps += DangerModeManualStep(
                        pkg, entry.label,
                        DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED,
                        "Notification access must be turned back on in Settings",
                    )
                }
                done++
            }
            if (entry.accessibilityComponents.isNotEmpty() &&
                !resumeDone(
                    DangerModeCategory.ACCESSIBILITY, pkg,
                    SpecialAccess.ACCESSIBILITY,
                )
            ) {
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.ACCESSIBILITY, done, total, entry.label,
                    ),
                )
                val result = runOp {
                    ops.setAccessibilityEnabled(
                        pkg, entry.accessibilityComponents, true,
                    )
                }
                items += restoreItem(
                    entry, DangerModeCategory.ACCESSIBILITY, result,
                    permission = SpecialAccess.ACCESSIBILITY,
                )
                if (result !is OpResult.Success) {
                    manualSteps += DangerModeManualStep(
                        pkg, entry.label,
                        DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED,
                        "Accessibility service must be turned back on in Settings",
                    )
                }
                done++
            }
            for (permission in entry.grantedPermissions) {
                if (isCancelled()) {
                    cancelled = true
                    break@entryLoop
                }
                if (resumeDone(DangerModeCategory.PERMISSIONS, pkg, permission)) {
                    continue
                }
                emitNewResults()
                onProgress(
                    DangerModeProgress(
                        DangerModeCategory.PERMISSIONS, done, total, entry.label,
                    ),
                )
                val grant = runOp { ops.grantPermission(pkg, permission) }
                // Readback verify beyond the gateway's own: the
                // permission must read granted now.
                val verified = when (grant) {
                    is OpResult.Success -> {
                        val grantedNow = ops.readGrantedPermissions(pkg)
                        if (grantedNow == null || permission in grantedNow) {
                            grant
                        } else {
                            OpResult.Failed("Permission did not read back as granted")
                        }
                    }
                    else -> grant
                }
                items += restoreItem(
                    entry, DangerModeCategory.PERMISSIONS, verified, permission,
                )
                done++
            }
            // Device admin cannot be re-activated programmatically:
            // honest manual step, never a silent skip.
            if (entry.adminComponents.isNotEmpty()) {
                manualSteps += DangerModeManualStep(
                    pkg, entry.label,
                    DangerModeSkipReason.MANUAL_REACTIVATION_REQUIRED,
                    "Device admin must be turned back on in Settings",
                )
            }
        }

        emitNewResults()

        return DangerModeRestoreReport(
            snapshotId = snapshot.id,
            startedMs = startedMs,
            finishedMs = clock.nowMs(),
            cancelled = cancelled,
            blockedNoShizuku = false,
            items = items.distinctBy {
                "${it.category}|${it.packageName}|${it.permission}"
            },
            deletedApps = deletedApps.distinct(),
            manualSteps = manualSteps.distinctBy { "${it.packageName}|${it.reason}" },
        )
    }

    // -------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------

    private suspend fun runOp(block: suspend () -> OpResult): OpResult =
        runCatching { block() }
            // Plain, localized language only: raw exception
            // text must never reach the report the user reads
            // (v2.1.4 polish H-12).
            .getOrElse {
                OpResult.Failed(
                    ops.failureText(DangerModeFailureText.CHANGE_FAILED),
                )
            }

    private fun item(
        appPlan: DangerModeAppPlan,
        category: DangerModeCategory,
        status: DangerModeItemStatus,
        permission: String? = null,
        detail: String = "",
    ): DangerModeItemResult = DangerModeItemResult(
        packageName = appPlan.app.packageName,
        label = appPlan.app.label,
        category = category,
        status = status,
        permission = permission,
        detail = detail,
    )

    private fun opItem(
        appPlan: DangerModeAppPlan,
        category: DangerModeCategory,
        result: OpResult,
        permission: String? = null,
    ): DangerModeItemResult = when (result) {
        is OpResult.Success -> item(appPlan, category, DangerModeItemStatus.DONE, permission)
        is OpResult.Failed -> item(
            appPlan, category, DangerModeItemStatus.FAILED, permission, result.reason,
        )
        OpResult.Unverified -> item(
            appPlan, category, DangerModeItemStatus.UNVERIFIED, permission,
            "Applied but could not be verified",
        )
    }

    private fun restoreItem(
        entry: DangerModeSnapshotEntry,
        category: DangerModeCategory,
        result: OpResult,
        permission: String? = null,
    ): DangerModeItemResult = when (result) {
        is OpResult.Success -> DangerModeItemResult(
            entry.packageName, entry.label, category,
            DangerModeItemStatus.DONE, permission,
        )
        is OpResult.Failed -> DangerModeItemResult(
            entry.packageName, entry.label, category,
            DangerModeItemStatus.FAILED, permission, result.reason,
        )
        OpResult.Unverified -> DangerModeItemResult(
            entry.packageName, entry.label, category,
            DangerModeItemStatus.UNVERIFIED, permission,
            "Applied but could not be verified",
        )
    }

    private fun malwareOutcome(
        appPlan: DangerModeAppPlan,
        status: DangerModeMalwareStatus,
        detail: String,
    ): DangerModeMalwareOutcome = DangerModeMalwareOutcome(
        packageName = appPlan.app.packageName,
        label = appPlan.app.label,
        dangerId = appPlan.malwareDangerId,
        detectionTitle = appPlan.malwareTitle,
        status = status,
        detail = detail,
        atMs = clock.nowMs(),
        wasSafeListed = appPlan.overriddenExemption ==
            DangerModeExemption.USER_SAFE_LIST,
    )
}

// ---------------------------------------------------------------------------
// JSON codecs (snapshot + reports persist across app restart)
// ---------------------------------------------------------------------------

object DangerModeSnapshotCodec {

    fun encode(snapshot: DangerModeSnapshot): String {
        val entries = JSONArray()
        for (e in snapshot.entries) {
            entries.put(
                JSONObject()
                    .put("pkg", e.packageName)
                    .put("label", e.label)
                    .put("uid", e.uid)
                    .put("sys", e.isSystem)
                    .put("perms", JSONArray(e.grantedPermissions))
                    .put("overlay", e.overlayAllowed)
                    .put("write", e.writeSettingsAllowed)
                    .put("install", e.installPackagesAllowed)
                    .put("admins", JSONArray(e.adminComponents))
                    .put("bgRestricted", e.bgDataRestricted)
                    .put("wasEnabled", e.wasEnabled)
                    .put("malwareAction", e.malwareAction?.name ?: JSONObject.NULL)
                    .put("malwareId", e.malwareDangerId ?: JSONObject.NULL)
                    .put("malwareTitle", e.malwareTitle ?: JSONObject.NULL)
                    .put("appLinks", e.appLinksAllowed ?: JSONObject.NULL)
                    .put("appLinksOff", e.appLinksTurnedOff)
                    .put("a11y", JSONArray(e.accessibilityComponents))
                    .put("listeners", JSONArray(e.notificationListenerComponents))
                    .put("appOps", JSONArray(e.appOpsAllowed)),
            )
        }
        return JSONObject()
            .put("id", snapshot.id)
            .put("created", snapshot.createdMs)
            .put("scanMs", snapshot.malwareScanMs ?: JSONObject.NULL)
            .put("restoredMs", snapshot.restoredMs ?: JSONObject.NULL)
            .put("entries", entries)
            .toString()
    }

    fun decode(json: String?): DangerModeSnapshot? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val root = JSONObject(json)
            val id = root.optString("id").takeIf { it.isNotBlank() } ?: return null
            val entriesArray = root.optJSONArray("entries") ?: JSONArray()
            val entries = buildList {
                for (i in 0 until entriesArray.length()) {
                    val o = entriesArray.optJSONObject(i) ?: continue
                    val pkg = o.optString("pkg").takeIf { it.isNotBlank() } ?: continue
                    add(
                        DangerModeSnapshotEntry(
                            packageName = pkg,
                            label = o.optString("label").ifBlank { pkg },
                            uid = o.optInt("uid"),
                            isSystem = o.optBoolean("sys"),
                            grantedPermissions = o.stringList("perms"),
                            overlayAllowed = o.optBoolean("overlay"),
                            writeSettingsAllowed = o.optBoolean("write"),
                            installPackagesAllowed = o.optBoolean("install"),
                            adminComponents = o.stringList("admins"),
                            bgDataRestricted = o.optBoolean("bgRestricted"),
                            wasEnabled = o.optBoolean("wasEnabled", true),
                            malwareAction = o.nullableString("malwareAction")?.let {
                                runCatching { DangerModeMalwareAction.valueOf(it) }.getOrNull()
                            },
                            malwareDangerId = o.nullableString("malwareId"),
                            malwareTitle = o.nullableString("malwareTitle"),
                            appLinksAllowed = if (o.has("appLinks") &&
                                !o.isNull("appLinks")
                            ) {
                                o.optBoolean("appLinks")
                            } else {
                                null
                            },
                            // Legacy snapshots (written before
                            // this field existed) derive the
                            // turned-off flag from the recorded
                            // link state, matching the old
                            // restore behavior for those offers.
                            appLinksTurnedOff = if (o.has("appLinksOff")) {
                                o.optBoolean("appLinksOff")
                            } else {
                                o.has("appLinks") && !o.isNull("appLinks") &&
                                    o.optBoolean("appLinks")
                            },
                            accessibilityComponents = o.stringList("a11y"),
                            notificationListenerComponents = o.stringList("listeners"),
                            appOpsAllowed = o.stringList("appOps"),
                        ),
                    )
                }
            }
            DangerModeSnapshot(
                id = id,
                createdMs = root.optLong("created"),
                malwareScanMs = root.optLong("scanMs").takeIf { it > 0L },
                entries = entries,
                restoredMs = root.optLong("restoredMs").takeIf { it > 0L },
            )
        }.getOrNull()
    }

    private fun JSONObject.stringList(key: String): List<String> =
        optJSONArray(key)?.let { arr ->
            buildList {
                for (j in 0 until arr.length()) {
                    if (!arr.isNull(j)) {
                        arr.optString(j).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
            }
        } ?: emptyList()

    /**
     * Nullable string field: JSON null (or absent) decodes to
     * null, never to the literal text "null". `optString`
     * alone renders JSONObject.NULL as "null" under some
     * org.json builds, which silently corrupted nullable
     * fields (null became the string "null": identical
     * toString, unequal value) and broke lossless round-trip.
     */
    private fun JSONObject.nullableString(key: String): String? =
        if (isNull(key)) null else optString(key).takeIf { it.isNotBlank() }
}

object DangerModeReportCodec {

    fun encode(report: DangerModeReport): String {
        val items = JSONArray()
        for (item in report.items) items.put(itemJson(item))
        val malware = JSONArray()
        for (m in report.malware) {
            malware.put(
                JSONObject()
                    .put("pkg", m.packageName)
                    .put("label", m.label)
                    .put("dangerId", m.dangerId ?: JSONObject.NULL)
                    .put("title", m.detectionTitle ?: JSONObject.NULL)
                    .put("status", m.status.name)
                    .put("detail", m.detail)
                    .put("at", m.atMs)
                    .put("safe", m.wasSafeListed),
            )
        }
        return JSONObject()
            .put("snapshotId", report.snapshotId)
            .put("started", report.startedMs)
            .put("finished", report.finishedMs)
            .put("cancelled", report.cancelled)
            .put("interrupted", report.interrupted)
            .put("blocked", report.blockedNoShizuku)
            .put("snapshotFailed", report.snapshotFailed)
            .put("counts", countsJson(report.counts))
            .put("items", items)
            .put("malware", malware)
            .put("exemptions", exemptionsJson(report.exemptions))
            .put("skips", skipsJson(report.skipSummaries))
            .toString()
    }

    fun decode(json: String?): DangerModeReport? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val root = JSONObject(json)
            DangerModeReport(
                snapshotId = root.optString("snapshotId"),
                startedMs = root.optLong("started"),
                finishedMs = root.optLong("finished"),
                cancelled = root.optBoolean("cancelled"),
                interrupted = root.optBoolean("interrupted"),
                blockedNoShizuku = root.optBoolean("blocked"),
                snapshotFailed = root.optBoolean("snapshotFailed"),
                counts = countsFrom(root.optJSONObject("counts")),
                items = itemsFrom(root.optJSONArray("items")),
                malware = malwareFrom(root.optJSONArray("malware")),
                exemptions = exemptionsFrom(root.optJSONArray("exemptions")),
                skipSummaries = skipsFrom(root.optJSONArray("skips")),
            )
        }.getOrNull()
    }

    fun encodeRestore(report: DangerModeRestoreReport): String {
        val items = JSONArray()
        for (item in report.items) items.put(itemJson(item))
        val manual = JSONArray()
        for (step in report.manualSteps) {
            manual.put(
                JSONObject()
                    .put("pkg", step.packageName)
                    .put("label", step.label)
                    .put("reason", step.reason.name)
                    .put("detail", step.detail),
            )
        }
        return JSONObject()
            .put("snapshotId", report.snapshotId)
            .put("started", report.startedMs)
            .put("finished", report.finishedMs)
            .put("cancelled", report.cancelled)
            .put("blocked", report.blockedNoShizuku)
            .put("items", items)
            .put("deletedApps", JSONArray(report.deletedApps))
            .put("manualSteps", manual)
            .toString()
    }

    fun decodeRestore(json: String?): DangerModeRestoreReport? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val root = JSONObject(json)
            val manualArray = root.optJSONArray("manualSteps") ?: JSONArray()
            val manual = buildList {
                for (i in 0 until manualArray.length()) {
                    val o = manualArray.optJSONObject(i) ?: continue
                    add(
                        DangerModeManualStep(
                            packageName = o.optString("pkg"),
                            label = o.optString("label"),
                            reason = runCatching {
                                DangerModeSkipReason.valueOf(o.optString("reason"))
                            }.getOrDefault(DangerModeSkipReason.NOT_CHANGEABLE),
                            detail = o.optString("detail"),
                        ),
                    )
                }
            }
            val deletedArray = root.optJSONArray("deletedApps") ?: JSONArray()
            DangerModeRestoreReport(
                snapshotId = root.optString("snapshotId"),
                startedMs = root.optLong("started"),
                finishedMs = root.optLong("finished"),
                cancelled = root.optBoolean("cancelled"),
                blockedNoShizuku = root.optBoolean("blocked"),
                items = itemsFrom(root.optJSONArray("items")),
                deletedApps = buildList {
                    for (i in 0 until deletedArray.length()) {
                        if (!deletedArray.isNull(i)) {
                            deletedArray.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                        }
                    }
                },
                manualSteps = manual,
            )
        }.getOrNull()
    }

    private fun itemJson(item: DangerModeItemResult): JSONObject = JSONObject()
        .put("pkg", item.packageName)
        .put("label", item.label)
        .put("category", item.category.name)
        .put("status", item.status.name)
        .put("perm", item.permission ?: JSONObject.NULL)
        .put("detail", item.detail)
        .put("skipReason", item.skipReason?.name ?: JSONObject.NULL)

    private fun itemsFrom(array: JSONArray?): List<DangerModeItemResult> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val o = array.optJSONObject(i) ?: continue
                val category = runCatching {
                    DangerModeCategory.valueOf(o.optString("category"))
                }.getOrNull() ?: continue
                add(
                    DangerModeItemResult(
                        packageName = o.optString("pkg"),
                        label = o.optString("label"),
                        category = category,
                        status = runCatching {
                            DangerModeItemStatus.valueOf(o.optString("status"))
                        }.getOrDefault(DangerModeItemStatus.FAILED),
                        permission = o.nullableString("perm"),
                        detail = o.optString("detail"),
                        skipReason = o.nullableString("skipReason")?.let {
                            runCatching { DangerModeSkipReason.valueOf(it) }.getOrNull()
                        },
                    ),
                )
            }
        }
    }

    private fun malwareFrom(array: JSONArray?): List<DangerModeMalwareOutcome> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val o = array.optJSONObject(i) ?: continue
                add(
                    DangerModeMalwareOutcome(
                        packageName = o.optString("pkg"),
                        label = o.optString("label"),
                        dangerId = o.nullableString("dangerId"),
                        detectionTitle = o.nullableString("title"),
                        status = runCatching {
                            DangerModeMalwareStatus.valueOf(o.optString("status"))
                        }.getOrDefault(DangerModeMalwareStatus.FAILED),
                        detail = o.optString("detail"),
                        atMs = o.optLong("at"),
                        wasSafeListed = o.optBoolean("safe"),
                    ),
                )
            }
        }
    }

    private fun countsJson(counts: DangerModeCounts): JSONObject = JSONObject()
        .put("totalApps", counts.totalApps)
        .put("affectedApps", counts.affectedApps)
        .put("exemptApps", counts.exemptApps)
        .put("bgDataApps", counts.bgDataApps)
        .put("overlayApps", counts.overlayApps)
        .put("writeSettingsApps", counts.writeSettingsApps)
        .put("installPackagesApps", counts.installPackagesApps)
        .put("deviceAdminApps", counts.deviceAdminApps)
        .put("permissionRevocations", counts.permissionRevocations)
        .put("permissionApps", counts.permissionApps)
        .put("fixedPermissionsSkipped", counts.fixedPermissionsSkipped)
        .put("malwareDeleteApps", counts.malwareDeleteApps)
        .put("malwareContainApps", counts.malwareContainApps)
        .put("malwareNoticeApps", counts.malwareNoticeApps)
        .put("plannedItems", counts.plannedItems)
        .put("safeListApps", counts.safeListApps)
        .put("appLinksApps", counts.appLinksApps)
        .put("usageAccessApps", counts.usageAccessApps)
        .put("notificationListenerApps", counts.notificationListenerApps)
        .put("accessibilityApps", counts.accessibilityApps)
        .put("vpnConsentApps", counts.vpnConsentApps)
        .put("pipApps", counts.pipApps)
        .put("exactAlarmApps", counts.exactAlarmApps)
        .put("allFilesApps", counts.allFilesApps)
        .put("mediaManagementApps", counts.mediaManagementApps)
        .put("wifiControlApps", counts.wifiControlApps)
        .put("appOpsTotal", counts.appOpsTotal)
        .put("premiumSmsApps", counts.premiumSmsApps)

    private fun countsFrom(o: JSONObject?): DangerModeCounts {
        if (o == null) {
            return DangerModeCounts(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        }
        return DangerModeCounts(
            totalApps = o.optInt("totalApps"),
            affectedApps = o.optInt("affectedApps"),
            exemptApps = o.optInt("exemptApps"),
            bgDataApps = o.optInt("bgDataApps"),
            overlayApps = o.optInt("overlayApps"),
            writeSettingsApps = o.optInt("writeSettingsApps"),
            installPackagesApps = o.optInt("installPackagesApps"),
            deviceAdminApps = o.optInt("deviceAdminApps"),
            permissionRevocations = o.optInt("permissionRevocations"),
            permissionApps = o.optInt("permissionApps"),
            fixedPermissionsSkipped = o.optInt("fixedPermissionsSkipped"),
            malwareDeleteApps = o.optInt("malwareDeleteApps"),
            malwareContainApps = o.optInt("malwareContainApps"),
            malwareNoticeApps = o.optInt("malwareNoticeApps"),
            plannedItems = o.optInt("plannedItems"),
            safeListApps = o.optInt("safeListApps"),
            appLinksApps = o.optInt("appLinksApps"),
            usageAccessApps = o.optInt("usageAccessApps"),
            notificationListenerApps = o.optInt("notificationListenerApps"),
            accessibilityApps = o.optInt("accessibilityApps"),
            vpnConsentApps = o.optInt("vpnConsentApps"),
            pipApps = o.optInt("pipApps"),
            exactAlarmApps = o.optInt("exactAlarmApps"),
            allFilesApps = o.optInt("allFilesApps"),
            mediaManagementApps = o.optInt("mediaManagementApps"),
            wifiControlApps = o.optInt("wifiControlApps"),
            appOpsTotal = o.optInt("appOpsTotal"),
            premiumSmsApps = o.optInt("premiumSmsApps"),
        )
    }

    private fun exemptionsJson(exemptions: List<DangerModeExemptionRecord>): JSONArray {
        val array = JSONArray()
        for (e in exemptions) {
            array.put(
                JSONObject()
                    .put("pkg", e.packageName)
                    .put("label", e.label)
                    .put("reason", e.reason.name),
            )
        }
        return array
    }

    private fun exemptionsFrom(array: JSONArray?): List<DangerModeExemptionRecord> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val o = array.optJSONObject(i) ?: continue
                add(
                    DangerModeExemptionRecord(
                        packageName = o.optString("pkg"),
                        label = o.optString("label"),
                        reason = runCatching {
                            DangerModeExemption.valueOf(o.optString("reason"))
                        }.getOrDefault(DangerModeExemption.GOOGLE_PLAY_STORE),
                    ),
                )
            }
        }
    }

    private fun skipsJson(skips: List<DangerModeSkipSummary>): JSONArray {
        val array = JSONArray()
        for (s in skips) {
            array.put(
                JSONObject()
                    .put("category", s.category.name)
                    .put("reason", s.reason.name)
                    .put("count", s.appCount)
                    .put("labels", JSONArray(s.appLabels)),
            )
        }
        return array
    }

    private fun skipsFrom(array: JSONArray?): List<DangerModeSkipSummary> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val o = array.optJSONObject(i) ?: continue
                val category = runCatching {
                    DangerModeCategory.valueOf(o.optString("category"))
                }.getOrNull() ?: continue
                val labelsArray = o.optJSONArray("labels") ?: JSONArray()
                add(
                    DangerModeSkipSummary(
                        category = category,
                        reason = runCatching {
                            DangerModeSkipReason.valueOf(o.optString("reason"))
                        }.getOrDefault(DangerModeSkipReason.NOT_CHANGEABLE),
                        appCount = o.optInt("count"),
                        appLabels = buildList {
                            for (j in 0 until labelsArray.length()) {
                                if (!labelsArray.isNull(j)) {
                                    labelsArray.optString(j)
                                        .takeIf { it.isNotBlank() }?.let(::add)
                                }
                            }
                        },
                    ),
                )
            }
        }
    }

    /**
     * Nullable string field: JSON null (or absent) decodes to
     * null, never to the literal text "null" (see
     * DangerModeSnapshotCodec.nullableString).
     */
    private fun JSONObject.nullableString(key: String): String? =
        if (isNull(key)) null else optString(key).takeIf { it.isNotBlank() }
}
