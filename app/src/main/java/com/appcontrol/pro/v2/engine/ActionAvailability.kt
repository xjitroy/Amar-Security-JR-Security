package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.SystemAppClass

// ---------------------------------------------------------------------------
// Per-app action availability (v2.1.4, Jit 8 Dec 2026 09:25 + 09:27 IST)
//
// Amar Security suggests ONLY actions that can actually be taken
// for that specific app. An action that cannot be taken at all is
// never suggested or shown (a non-disableable system app never
// shows Disable; a system app never shows Uninstall; a permission
// whose toggle is locked never shows "Remove permission").
//
// This file is the ONE source of truth every surface consumes —
// threat cards, Threat Details, OEM warnings, Background Data /
// Apps / Notification controls (Workers A/B/D render from it; the
// scan engine gates listing on it). It is pure: device signals
// arrive as [DeviceCapabilities] + [AppSignals], so every rule is
// unit-tested without Android.
//
// Dual path (Jit 09:27): Shizuku connected → the action executes
// in one click with readback verification ([ExecutionPath.AUTO_SHIZUKU]);
// Shizuku absent → a guided deep link to the EXACT settings page
// for that app ([ExecutionPath.GUIDED_SETTINGS], resolved by
// SettingsDeepLinks — never generic Settings home). Shizuku is
// never mandatory for an action that has a guided path. An action
// is available when at least one path truly works.
//
// Real changeability signals per permission type:
//  - Runtime permissions: revocable when the protection level is
//    dangerous ([AppSignals.removablePermissions], gathered from
//    PermissionInfo; pure fallback in [PermissionRemovability]).
//    Shizuku path = `pm revoke` + readback; guided path = the
//    app's exact Permissions page.
//  - Special access (overlay, install packages, accessibility,
//    device admin, notification listener): scored and acted on
//    ONLY in its effective state (AppOps / enabled-service state,
//    never the manifest grant flag). Changeable for user apps
//    (standard Settings toggles). For system/OEM apps changeable
//    only with positive device evidence: Shizuku connected
//    (`cmd appops set` + readback proves it) or the app is a
//    store-updated system app (user-managed toggles). Where
//    changeability cannot be confirmed for a system app's
//    special access, it is NOT actionable (Jit: "ফালতু ফালতু
//    দেখাবে না" — never shown pointlessly).
//  - Background data OFF: app uid + INTERNET + not persistent +
//    not already restricted. Shizuku netpolicy auto path;
//    guided per-app network page otherwise.
//  - Data network / Wi-Fi OFF: only where the device exposes
//    per-app network toggles (detected by the deep-link resolver
//    chain resolving a per-app network-management page, e.g.
//    Vivo's). Guided path (the toggles live in Settings).
//  - VPN/firewall network block: available while Amar's
//    protection engine runs AND a destination is recorded (the
//    firewall blocks destinations; there is no per-app total
//    block in the engine, so without a destination this action
//    is honestly unavailable).
//  - Disable: non-persistent, not a default-role holder
//    (dialer/SMS/launcher/IME), currently enabled. System apps:
//    guided App-info Disable button + Shizuku auto path. User
//    apps: Shizuku auto path only (App info has no Disable for
//    user apps — Uninstall is their guided path).
//  - Uninstall: user apps only. Never for system apps.
// ---------------------------------------------------------------------------

/** Device-level capabilities the availability rules reason over. */
data class DeviceCapabilities(
    /** Shizuku connected → one-click auto execution with readback. */
    val shizukuConnected: Boolean = false,
    /**
     * The device exposes a per-app network-management page with
     * Data network / Wi-Fi toggles (deep-link resolver probe).
     */
    val perAppNetworkToggles: Boolean = false,
    /** Amar's VPN/firewall protection engine is running. */
    val vpnProtectionRunning: Boolean = false,
) {
    companion object {
        val DEFAULT = DeviceCapabilities()
    }
}

/** Every action Amar can offer for one app. */
enum class ActionKind {
    REVOKE_RUNTIME_PERMISSION,
    SPECIAL_ACCESS_TOGGLE,
    BACKGROUND_DATA_OFF,
    DATA_NETWORK_OFF,
    WIFI_OFF,
    VPN_NETWORK_BLOCK,
    DISABLE_APP,
    UNINSTALL_APP,
    OPEN_EXACT_SETTINGS,
}

/** How an available action executes on this device right now. */
enum class ExecutionPath {
    /** One click: Shizuku executes, readback verifies. */
    AUTO_SHIZUKU,

    /** Guided: deep link to the exact settings page for this app. */
    GUIDED_SETTINGS,

    /** Executes inside Amar Security itself (firewall block). */
    IN_APP,
}

/** One truly-available action for one app. */
data class ActionOption(
    val kind: ActionKind,
    /** Permission this option acts on (permission actions only). */
    val permission: String? = null,
    val path: ExecutionPath,
    /** Why this action is available (evidence / tests / Worker D copy input). */
    val reason: String,
)

/** Whether one permission can actually be changed for one app. */
data class PermissionChangeability(
    val permission: String,
    val changeable: Boolean,
    /** Mechanism when changeable; null when not. */
    val kind: ActionKind? = null,
    val reason: String,
)

/**
 * The complete, honest action set for one app: every option here
 * can really be taken; anything absent cannot. Surfaces render
 * from [options] (via [BestActionSelector]) and never invent
 * actions of their own.
 */
data class AppActionAvailability(
    val packageName: String,
    val options: List<ActionOption>,
    /** Changeability verdict per sensitive permission present. */
    val permissionChangeability: Map<String, PermissionChangeability>,
) {
    fun has(kind: ActionKind): Boolean = options.any { it.kind == kind }

    fun option(kind: ActionKind): ActionOption? = options.firstOrNull { it.kind == kind }

    fun optionForPermission(permission: String): ActionOption? =
        options.firstOrNull { it.permission == permission }

    /** Flagged permissions with a working removal path. */
    fun changeableFlagged(flaggedPermissions: Set<String>): List<String> =
        flaggedPermissions.filter { permissionChangeability[it]?.changeable == true }.sorted()

    /** True when [permission] can actually be changed for this app. */
    fun isChangeable(permission: String): Boolean =
        permissionChangeability[permission]?.changeable == true

    /** Permission-removal options (runtime revoke + special-access toggles). */
    val permissionOptions: List<ActionOption>
        get() = options.filter {
            it.kind == ActionKind.REVOKE_RUNTIME_PERMISSION ||
                it.kind == ActionKind.SPECIAL_ACCESS_TOGGLE
        }

    val backgroundDataOff: ActionOption? get() = option(ActionKind.BACKGROUND_DATA_OFF)
    val dataNetworkOff: ActionOption? get() = option(ActionKind.DATA_NETWORK_OFF)
    val wifiOff: ActionOption? get() = option(ActionKind.WIFI_OFF)
    val vpnBlock: ActionOption? get() = option(ActionKind.VPN_NETWORK_BLOCK)
    val disableApp: ActionOption? get() = option(ActionKind.DISABLE_APP)
    val uninstallApp: ActionOption? get() = option(ActionKind.UNINSTALL_APP)

    /** One-line evidence summary (danger evidence / tests). */
    fun summary(): String = if (options.isEmpty()) {
        "actions: none available"
    } else {
        "actions: " + options.joinToString(", ") { option ->
            val perm = option.permission?.substringAfterLast('.')?.let { " $it" } ?: ""
            "${option.kind.name.lowercase()}$perm (${option.path.name.lowercase()})"
        }
    }
}

/** Special-access permissions: effective state, not manifest flags, decides. */
object SpecialAccess {

    const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    const val ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    const val DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    const val NOTIFICATION_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"

    val PERMISSIONS: Set<String> = setOf(
        OVERLAY, INSTALL_PACKAGES, ACCESSIBILITY, DEVICE_ADMIN, NOTIFICATION_LISTENER,
    )

    fun isSpecial(permission: String): Boolean = permission in PERMISSIONS

    /** Effective (actually-on) state of a special access. */
    fun isEffective(permission: String, signals: AppSignals): Boolean = when (permission) {
        OVERLAY -> signals.hasOverlayAccess
        INSTALL_PACKAGES -> signals.canInstallPackages
        ACCESSIBILITY -> signals.isAccessibilityEnabled
        DEVICE_ADMIN -> signals.isDeviceAdminEnabled
        NOTIFICATION_LISTENER -> signals.isNotificationListenerEnabled
        else -> false
    }

    /** Special accesses currently effective for this app. */
    fun effectiveOf(signals: AppSignals): Set<String> =
        PERMISSIONS.filter { isEffective(it, signals) }.toSet()

    /**
     * Special accesses whose toggle Amar can drive automatically
     * with Shizuku (appops set + readback; device-admin removal).
     * Accessibility and notification-listener toggles stay on
     * their exact Settings pages in both tiers (the guided page
     * is the honest, verifiable path for service enablement).
     */
    val SHIZUKU_AUTO: Set<String> = setOf(OVERLAY, INSTALL_PACKAGES, DEVICE_ADMIN)
}

/** Resolves the honest action set for one app from real signals. Pure. */
object ActionAvailabilityResolver {

    fun resolve(
        app: AppRef,
        signals: AppSignals?,
        systemClass: SystemAppClass,
        device: DeviceCapabilities = DeviceCapabilities.DEFAULT,
        bgDataAlreadyRestricted: Boolean = false,
        hasRecordedDestination: Boolean = false,
    ): AppActionAvailability {
        val options = mutableListOf<ActionOption>()
        val changeability = mutableMapOf<String, PermissionChangeability>()
        val granted = signals?.grantedPermissions.orEmpty()
        val removable = PermissionRemovability.removableOf(signals)
        val persistent = signals?.isPersistent ?: false
        val roleHolder = signals?.let {
            it.isDefaultSms || it.isDefaultDialer || it.isDefaultLauncher || it.isActiveIme
        } ?: false
        val hasInternet = "android.permission.INTERNET" in granted

        // -- Permission changeability -------------------------------------
        // Runtime permissions present (granted ∩ sensitive-or-removable).
        val runtimePresent = granted.filter { !SpecialAccess.isSpecial(it) }
        for (permission in runtimePresent) {
            val changeable = permission in removable
            changeability[permission] = PermissionChangeability(
                permission = permission,
                changeable = changeable,
                kind = if (changeable) ActionKind.REVOKE_RUNTIME_PERMISSION else null,
                reason = if (changeable) {
                    "runtime permission with a working revoke path"
                } else {
                    "fixed permission (no working toggle)"
                },
            )
            if (changeable) {
                options += ActionOption(
                    kind = ActionKind.REVOKE_RUNTIME_PERMISSION,
                    permission = permission,
                    path = if (device.shizukuConnected) {
                        ExecutionPath.AUTO_SHIZUKU
                    } else {
                        ExecutionPath.GUIDED_SETTINGS
                    },
                    reason = "runtime permission can be revoked",
                )
            }
        }
        // Special access: only the effective state counts.
        if (signals != null) {
            for (permission in SpecialAccess.effectiveOf(signals)) {
                val changeable = specialAccessChangeable(app, signals, device)
                changeability[permission] = PermissionChangeability(
                    permission = permission,
                    changeable = changeable,
                    kind = if (changeable) ActionKind.SPECIAL_ACCESS_TOGGLE else null,
                    reason = when {
                        changeable && !app.isSystem ->
                            "special-access toggle is user-changeable"
                        changeable && device.shizukuConnected ->
                            "Shizuku appops path can change it (readback-verified)"
                        changeable ->
                            "store-updated system app: toggle is user-managed"
                        else ->
                            "system app special access with no confirmed change path"
                    },
                )
                if (changeable) {
                    options += ActionOption(
                        kind = ActionKind.SPECIAL_ACCESS_TOGGLE,
                        permission = permission,
                        path = if (device.shizukuConnected &&
                            permission in SpecialAccess.SHIZUKU_AUTO
                        ) {
                            ExecutionPath.AUTO_SHIZUKU
                        } else {
                            ExecutionPath.GUIDED_SETTINGS
                        },
                        reason = "special-access toggle can be changed",
                    )
                }
            }
        }

        // -- Network containment ------------------------------------------
        if (app.uid >= 10_000 && hasInternet && !persistent && !bgDataAlreadyRestricted) {
            options += ActionOption(
                kind = ActionKind.BACKGROUND_DATA_OFF,
                path = if (device.shizukuConnected) {
                    ExecutionPath.AUTO_SHIZUKU
                } else {
                    ExecutionPath.GUIDED_SETTINGS
                },
                reason = "background data can be restricted for this app",
            )
        }
        if (device.perAppNetworkToggles && hasInternet && app.uid >= 10_000) {
            options += ActionOption(
                kind = ActionKind.DATA_NETWORK_OFF,
                path = ExecutionPath.GUIDED_SETTINGS,
                reason = "device exposes per-app Data network toggle",
            )
            options += ActionOption(
                kind = ActionKind.WIFI_OFF,
                path = ExecutionPath.GUIDED_SETTINGS,
                reason = "device exposes per-app Wi-Fi toggle",
            )
        }
        if (device.vpnProtectionRunning && hasRecordedDestination) {
            options += ActionOption(
                kind = ActionKind.VPN_NETWORK_BLOCK,
                path = ExecutionPath.IN_APP,
                reason = "protection engine running and a destination is recorded",
            )
        }

        // -- App lifecycle --------------------------------------------------
        val disableable = app.uid >= 10_000 && !persistent && !roleHolder &&
            (signals?.isEnabled ?: true)
        if (disableable) {
            when {
                app.isSystem -> options += ActionOption(
                    kind = ActionKind.DISABLE_APP,
                    path = if (device.shizukuConnected) {
                        ExecutionPath.AUTO_SHIZUKU
                    } else {
                        ExecutionPath.GUIDED_SETTINGS
                    },
                    reason = "system app can be disabled (App info / pm disable-user)",
                )
                device.shizukuConnected -> options += ActionOption(
                    kind = ActionKind.DISABLE_APP,
                    path = ExecutionPath.AUTO_SHIZUKU,
                    reason = "Shizuku can disable this user app",
                )
                // User app without Shizuku: no guided Disable page
                // exists — Uninstall below is the guided path.
            }
        }
        if (!app.isSystem) {
            options += ActionOption(
                kind = ActionKind.UNINSTALL_APP,
                path = if (device.shizukuConnected) {
                    ExecutionPath.AUTO_SHIZUKU
                } else {
                    ExecutionPath.GUIDED_SETTINGS
                },
                reason = "user-installed app can be uninstalled",
            )
        }

        // App info always exists for an installed app: the closest
        // exact page, and the terminal deep-link fallback.
        options += ActionOption(
            kind = ActionKind.OPEN_EXACT_SETTINGS,
            path = ExecutionPath.GUIDED_SETTINGS,
            reason = "App info page for this app",
        )

        return AppActionAvailability(
            packageName = app.packageName,
            options = options,
            permissionChangeability = changeability,
        )
    }

    /**
     * System-app special access needs positive evidence of a
     * working toggle; unconfirmed means not actionable.
     */
    fun specialAccessChangeable(
        app: AppRef,
        signals: AppSignals,
        device: DeviceCapabilities,
    ): Boolean = when {
        !app.isSystem -> true
        device.shizukuConnected -> true
        signals.isUpdatedSystemApp -> true
        else -> false
    }
}

/** What a finding is about — drives best-action ordering. */
enum class FindingDriver { PERMISSIONS, NETWORK, BACKGROUND, MALWARE }

/**
 * Picks the best available action for a finding, and the full
 * ordered ladder behind it. Returns null when no action can
 * address the finding — the caller then does not list the
 * warning at all (malware excepted: it always lists, with
 * [ActionKind.OPEN_EXACT_SETTINGS] as the honest floor).
 *
 * PERMISSIONS rule (Jit 09:25): a warning whose only anomalies
 * are unchangeable special accesses on a system app has NO
 * addressing action and is not listed. Containment actions
 * (background-data off, network toggles, VPN block, disable)
 * address a permission finding only when the risk goes beyond
 * a lone unchangeable special-access grant — an anomalous
 * runtime permission or a dangerous combo (exfiltration path).
 */
object BestActionSelector {

    fun best(
        driver: FindingDriver,
        availability: AppActionAvailability,
        flaggedPermissions: Set<String> = emptySet(),
        hasComboHit: Boolean = false,
        hasAnomalousRuntime: Boolean = false,
        oemProtectedSpecialAccess: Boolean = false,
    ): ActionOption? = ordered(
        driver, availability, flaggedPermissions, hasComboHit,
        hasAnomalousRuntime, oemProtectedSpecialAccess,
    ).firstOrNull()

    fun ordered(
        driver: FindingDriver,
        availability: AppActionAvailability,
        flaggedPermissions: Set<String> = emptySet(),
        hasComboHit: Boolean = false,
        hasAnomalousRuntime: Boolean = false,
        oemProtectedSpecialAccess: Boolean = false,
    ): List<ActionOption> {
        val out = mutableListOf<ActionOption>()
        fun add(kind: ActionKind) {
            availability.option(kind)?.let { if (it !in out) out += it }
        }
        fun addFlagged(kind: ActionKind) {
            // Permission actions for flagged permissions first.
            availability.options
                .filter { it.kind == kind && it.permission in flaggedPermissions }
                .forEach { if (it !in out) out += it }
        }
        when (driver) {
            FindingDriver.PERMISSIONS -> {
                // #14 (Libra class): phone makers protect their
                // own apps' special-access app-ops — the write
                // reads back DEFAULT and removal fails. When an
                // OEM app's flagged set is special-access only
                // and Disable is available, Disable leads: it is
                // the action that actually works (app stops
                // entirely; re-enable restores it). Removal
                // stays available after it.
                val oemSpecialOnly = oemProtectedSpecialAccess &&
                    flaggedPermissions.isNotEmpty() &&
                    flaggedPermissions.all { SpecialAccess.isSpecial(it) }
                // Disable leads only as the verified one-click
                // system-level kill (Shizuku). A guided App-info
                // trip never outranks the working mitigation
                // (Albums rule, v2.1.4).
                if (oemSpecialOnly &&
                    availability.option(ActionKind.DISABLE_APP)?.path ==
                    ExecutionPath.AUTO_SHIZUKU
                ) {
                    add(ActionKind.DISABLE_APP)
                }
                addFlagged(ActionKind.REVOKE_RUNTIME_PERMISSION)
                addFlagged(ActionKind.SPECIAL_ACCESS_TOGGLE)
                if (out.isEmpty() && flaggedPermissions.isEmpty()) {
                    // No flagged set supplied (legacy callers):
                    // any changeable sensitive permission addresses it.
                    availability.options
                        .filter {
                            it.kind == ActionKind.REVOKE_RUNTIME_PERMISSION ||
                                it.kind == ActionKind.SPECIAL_ACCESS_TOGGLE
                        }
                        .forEach { if (it !in out) out += it }
                }
                // Audit §G.3 (seam resolution): unchangeable
                // special-access anomalies still list with a
                // verified containment mitigation when the risk
                // is more than a lone grant — two or more
                // distinct special accesses, or install-packages
                // access (a genuine install vector). A single
                // lone unchangeable special access (e.g. AI
                // Captions overlay-only) stays silent.
                val flaggedSpecial = flaggedPermissions.filter { SpecialAccess.isSpecial(it) }
                val containmentAddresses = hasAnomalousRuntime || hasComboHit ||
                    flaggedPermissions.any { !SpecialAccess.isSpecial(it) } ||
                    flaggedSpecial.size >= 2 ||
                    "android.permission.REQUEST_INSTALL_PACKAGES" in flaggedSpecial
                if (containmentAddresses) {
                    add(ActionKind.BACKGROUND_DATA_OFF)
                    add(ActionKind.DATA_NETWORK_OFF)
                    add(ActionKind.WIFI_OFF)
                    add(ActionKind.VPN_NETWORK_BLOCK)
                    add(ActionKind.DISABLE_APP)
                    add(ActionKind.UNINSTALL_APP)
                }
            }
            FindingDriver.NETWORK -> {
                add(ActionKind.BACKGROUND_DATA_OFF)
                add(ActionKind.DATA_NETWORK_OFF)
                add(ActionKind.WIFI_OFF)
                add(ActionKind.VPN_NETWORK_BLOCK)
                addFlagged(ActionKind.REVOKE_RUNTIME_PERMISSION)
                addFlagged(ActionKind.SPECIAL_ACCESS_TOGGLE)
                add(ActionKind.DISABLE_APP)
                add(ActionKind.UNINSTALL_APP)
            }
            FindingDriver.BACKGROUND -> {
                add(ActionKind.BACKGROUND_DATA_OFF)
                add(ActionKind.DATA_NETWORK_OFF)
                add(ActionKind.WIFI_OFF)
                add(ActionKind.DISABLE_APP)
                add(ActionKind.UNINSTALL_APP)
            }
            FindingDriver.MALWARE -> {
                add(ActionKind.DISABLE_APP)
                add(ActionKind.UNINSTALL_APP)
                add(ActionKind.VPN_NETWORK_BLOCK)
                add(ActionKind.BACKGROUND_DATA_OFF)
                add(ActionKind.DATA_NETWORK_OFF)
                add(ActionKind.WIFI_OFF)
                // Malware always lists: App info is the honest floor.
                add(ActionKind.OPEN_EXACT_SETTINGS)
            }
        }
        return out
    }
}
