package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals

// ---------------------------------------------------------------------------
// Changeability enumeration across ALL surfaces (v2.1.4, Worker E
// for Worker H's Danger Mode mass lockdown).
//
// [ChangeabilityEnumerator.enumerate] lists, per app, every
// changeable surface with its real current state and whether it
// can actually be changed on this device:
//
//  - runtime permissions (revocable set from protection levels)
//  - the full special-access set for the Android version
//    ([SpecialAccessCatalog]: overlay, install packages, write
//    settings, usage access, exact alarm, manage external
//    storage, picture-in-picture) — effective state from
//    AppOps modes, never manifest flags
//  - accessibility service binding (declared vs enabled)
//  - notification listener binding (declared vs enabled)
//  - device admin (declared vs active)
//  - VPN consent (AppOps ACTIVATE_VPN)
//  - roles held (RoleManager)
//  - app-ops (raw modes for the enumerated ops)
//
// Changeability signals are real device reads gathered into
// [AppSignals] (AppOpsManager modes, special-access state,
// admin active state, RoleManager holders). System-app special
// access needs positive evidence of a working toggle (Shizuku
// appops path or store-updated app); unconfirmed means not
// changeable — Danger Mode's snapshot/skip logic can rely on
// [SurfaceChangeability.changeable] being honest.
//
// Execution paths: [ExecutionPath.AUTO_SHIZUKU] executes via
// `ExtendedPrivilegedGateway` (`revokePermissions`,
// `setSpecialAccess`, `setAppOpMode`, `removeActiveAdmin`)
// with readback; [ExecutionPath.GUIDED_SETTINGS] opens the
// exact page via `SettingsDeepLinks`. Role removal executes
// via `cmd role` (gateway contract flagged for Worker H:
// `removeRoleHolder` — enumeration reports the surface and
// path; the shell op spec is H's to add if not present).
// ---------------------------------------------------------------------------

/** One changeable surface family. */
enum class ChangeabilitySurface {
    RUNTIME_PERMISSION,
    SPECIAL_ACCESS,
    ACCESSIBILITY_SERVICE,
    NOTIFICATION_LISTENER,
    DEVICE_ADMIN,
    VPN_CONSENT,
    ROLE,
    APP_OP,
}

/**
 * One surface instance for one app: its current state and
 * whether it can actually be changed here.
 *
 * [key] is the permission id, op string, role name, or
 * service-binding permission identifying the instance.
 * [present] = currently granted/effective/active/held.
 * [changeable] = a real path exists to change it now.
 * [path] = how the change executes when [changeable].
 */
data class SurfaceChangeability(
    val surface: ChangeabilitySurface,
    val key: String,
    val present: Boolean,
    val changeable: Boolean,
    val path: ExecutionPath?,
    val reason: String,
)

/** One special-access kind: permission id + AppOps op + introduction. */
data class SpecialAccessSpec(
    val permission: String,
    val opStr: String,
    val minSdk: Int,
    /** Shizuku `appops set` + readback can drive this toggle. */
    val shizukuAuto: Boolean,
)

/** The full special-access set, versioned by introduction SDK. */
object SpecialAccessCatalog {

    const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    const val WRITE_SETTINGS = "android.permission.WRITE_SETTINGS"
    const val USAGE_ACCESS = "android.permission.PACKAGE_USAGE_STATS"
    const val EXACT_ALARM = "android.permission.SCHEDULE_EXACT_ALARM"
    const val MANAGE_EXTERNAL_STORAGE = "android.permission.MANAGE_EXTERNAL_STORAGE"

    val ALL: List<SpecialAccessSpec> = listOf(
        SpecialAccessSpec(USAGE_ACCESS, "android:get_usage_stats", 21, shizukuAuto = true),
        SpecialAccessSpec(OVERLAY, "android:system_alert_window", 23, shizukuAuto = true),
        SpecialAccessSpec(WRITE_SETTINGS, "android:write_settings", 23, shizukuAuto = true),
        SpecialAccessSpec(
            "android.permission.PICTURE_IN_PICTURE", "android:picture_in_picture", 26,
            shizukuAuto = true,
        ),
        SpecialAccessSpec(
            INSTALL_PACKAGES, "android:request_install_packages", 26, shizukuAuto = true,
        ),
        SpecialAccessSpec(
            MANAGE_EXTERNAL_STORAGE, "android:manage_external_storage", 30,
            shizukuAuto = true,
        ),
        SpecialAccessSpec(EXACT_ALARM, "android:schedule_exact_alarm", 31, shizukuAuto = true),
    )

    /** Special accesses that exist on [sdkInt]. */
    fun forSdk(sdkInt: Int): List<SpecialAccessSpec> =
        ALL.filter { sdkInt >= it.minSdk }

    /** AppOps op string for a special-access permission, if catalogued. */
    fun opFor(permission: String): String? =
        ALL.firstOrNull { it.permission == permission }?.opStr
}

/** AppOps modes (mirror of AppOpsManager constants, pure layer). */
object AppOpModes {
    const val ALLOWED = 0
    const val IGNORED = 1
    const val ERRORED = 2
    const val DEFAULT = 3
    const val FOREGROUND = 4
}

/** Enumerates every changeable surface for one app. Pure. */
object ChangeabilityEnumerator {

    const val OP_ACTIVATE_VPN = "android:activate_vpn"
    const val OP_RUN_ANY_IN_BACKGROUND = "android:run_any_in_background"
    const val OP_POST_NOTIFICATION = "android:post_notification"

    /** Ops enumerated as generic app-op surfaces. */
    val ENUMERATED_OPS: List<String> = listOf(
        OP_RUN_ANY_IN_BACKGROUND,
        OP_POST_NOTIFICATION,
        "android:run_in_background",
        "android:start_foreground",
    )

    fun enumerate(
        app: AppRef,
        signals: AppSignals?,
        device: DeviceCapabilities,
        sdkInt: Int,
    ): List<SurfaceChangeability> {
        val out = mutableListOf<SurfaceChangeability>()
        val granted = signals?.grantedPermissions.orEmpty()
        val requested = signals?.requestedPermissions.orEmpty()
        val removable = PermissionRemovability.removableOf(signals)

        // -- Runtime permissions ----------------------------------
        for (permission in granted.filter { !SpecialAccess.isSpecial(it) }.sorted()) {
            val changeable = permission in removable
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.RUNTIME_PERMISSION,
                key = permission,
                present = true,
                changeable = changeable,
                path = if (changeable) {
                    if (device.shizukuConnected) {
                        ExecutionPath.AUTO_SHIZUKU
                    } else {
                        ExecutionPath.GUIDED_SETTINGS
                    }
                } else {
                    null
                },
                reason = if (changeable) {
                    "runtime permission with a working revoke path"
                } else {
                    "fixed permission (no working toggle)"
                },
            )
        }

        // -- Special access (full set for this Android version) ---
        for (spec in SpecialAccessCatalog.forSdk(sdkInt)) {
            val present = specialPresent(spec.permission, signals)
            val changeable = specialChangeable(app, signals, device, spec)
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.SPECIAL_ACCESS,
                key = spec.permission,
                present = present,
                changeable = changeable,
                path = if (changeable) {
                    if (device.shizukuConnected && spec.shizukuAuto) {
                        ExecutionPath.AUTO_SHIZUKU
                    } else {
                        ExecutionPath.GUIDED_SETTINGS
                    }
                } else {
                    null
                },
                reason = when {
                    !present -> "special access currently off"
                    changeable && !app.isSystem -> "special-access toggle is user-changeable"
                    changeable && device.shizukuConnected ->
                        "Shizuku appops path can change it (readback-verified)"
                    changeable -> "store-updated system app: toggle is user-managed"
                    else -> "system app special access with no confirmed change path"
                },
            )
        }

        // -- Service bindings --------------------------------------
        val accessibilityDeclared = SpecialAccess.ACCESSIBILITY in requested
        if (accessibilityDeclared || signals?.isAccessibilityEnabled == true) {
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.ACCESSIBILITY_SERVICE,
                key = SpecialAccess.ACCESSIBILITY,
                present = signals?.isAccessibilityEnabled == true,
                // Binding toggles live on the exact Accessibility
                // page in both tiers (service enablement is a
                // user-consent surface; no silent auto path).
                changeable = true,
                path = ExecutionPath.GUIDED_SETTINGS,
                reason = "accessibility service toggle on the exact Settings page",
            )
        }
        val listenerDeclared = SpecialAccess.NOTIFICATION_LISTENER in requested
        if (listenerDeclared || signals?.isNotificationListenerEnabled == true) {
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.NOTIFICATION_LISTENER,
                key = SpecialAccess.NOTIFICATION_LISTENER,
                present = signals?.isNotificationListenerEnabled == true,
                changeable = true,
                path = ExecutionPath.GUIDED_SETTINGS,
                reason = "notification access toggle on the exact Settings page",
            )
        }
        val adminDeclared = SpecialAccess.DEVICE_ADMIN in requested
        if (adminDeclared || signals?.isDeviceAdminEnabled == true) {
            val active = signals?.isDeviceAdminEnabled == true
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.DEVICE_ADMIN,
                key = SpecialAccess.DEVICE_ADMIN,
                present = active,
                changeable = true,
                path = if (active && device.shizukuConnected) {
                    ExecutionPath.AUTO_SHIZUKU
                } else {
                    ExecutionPath.GUIDED_SETTINGS
                },
                reason = if (active) {
                    "active device admin can be removed"
                } else {
                    "device admin declared but not active"
                },
            )
        }

        // -- VPN consent -------------------------------------------
        val vpnDeclared = "android.permission.BIND_VPN_SERVICE" in requested ||
            signals?.vpnConsentGranted == true
        if (vpnDeclared) {
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.VPN_CONSENT,
                key = OP_ACTIVATE_VPN,
                present = signals?.vpnConsentGranted == true,
                changeable = true,
                path = if (device.shizukuConnected) {
                    ExecutionPath.AUTO_SHIZUKU
                } else {
                    ExecutionPath.GUIDED_SETTINGS
                },
                reason = "VPN consent is an AppOps state (activate_vpn)",
            )
        }

        // -- Roles ---------------------------------------------------
        for (role in signals?.heldRoles.orEmpty().sorted()) {
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.ROLE,
                key = role,
                present = true,
                changeable = true,
                path = if (device.shizukuConnected) {
                    ExecutionPath.AUTO_SHIZUKU
                } else {
                    ExecutionPath.GUIDED_SETTINGS
                },
                reason = "role holder can be reassigned (RoleManager)",
            )
        }

        // -- Generic app-ops -----------------------------------------
        for (op in ENUMERATED_OPS) {
            val mode = signals?.appOpModes?.get(op) ?: continue
            val guidedBattery = op == OP_RUN_ANY_IN_BACKGROUND ||
                op == "android:run_in_background"
            val changeable = device.shizukuConnected || guidedBattery
            out += SurfaceChangeability(
                surface = ChangeabilitySurface.APP_OP,
                key = op,
                present = mode == AppOpModes.ALLOWED || mode == AppOpModes.FOREGROUND,
                changeable = changeable,
                path = when {
                    device.shizukuConnected -> ExecutionPath.AUTO_SHIZUKU
                    guidedBattery -> ExecutionPath.GUIDED_SETTINGS
                    else -> null
                },
                reason = "app-op mode $mode",
            )
        }

        return out
    }

    /** Effective (actually-on) state of one catalogued special access. */
    fun specialPresent(permission: String, signals: AppSignals?): Boolean {
        if (signals == null) return false
        return when (permission) {
            SpecialAccessCatalog.OVERLAY -> signals.hasOverlayAccess
            SpecialAccessCatalog.INSTALL_PACKAGES -> signals.canInstallPackages
            SpecialAccessCatalog.WRITE_SETTINGS -> signals.canWriteSettings
            SpecialAccessCatalog.USAGE_ACCESS -> signals.hasUsageAccess
            SpecialAccessCatalog.EXACT_ALARM -> signals.canScheduleExactAlarm
            SpecialAccessCatalog.MANAGE_EXTERNAL_STORAGE ->
                signals.hasManageExternalStorage
            else -> {
                val op = SpecialAccessCatalog.opFor(permission) ?: return false
                val mode = signals.appOpModes[op] ?: return false
                mode == AppOpModes.ALLOWED || mode == AppOpModes.FOREGROUND
            }
        }
    }

    /**
     * Real changeability of one special access: user apps
     * always; system apps only with positive evidence (Shizuku
     * appops path or store-updated, user-managed toggle).
     */
    fun specialChangeable(
        app: AppRef,
        signals: AppSignals?,
        device: DeviceCapabilities,
        spec: SpecialAccessSpec,
    ): Boolean = when {
        !app.isSystem -> true
        device.shizukuConnected && spec.shizukuAuto -> true
        signals?.isUpdatedSystemApp == true -> true
        else -> false
    }
}
