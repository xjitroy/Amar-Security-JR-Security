package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory

/**
 * How one threat action actually executes when tapped (v2.1.4).
 *
 * [DIRECT] — one tap completes the action inside Amar Security
 * (Shizuku connected: execute + readback; in-app firewall
 * actions; the system uninstall confirmation).
 *
 * [GUIDED_SETTINGS] — one tap opens the exact system Settings
 * page where the change is made (the shared deep-link resolver
 * lands on the precise part, never Settings home). Button
 * labels say so honestly ("Open settings to turn off
 * background data").
 */
enum class ActionPath { DIRECT, GUIDED_SETTINGS }

/**
 * One truly-available action for a threat card / Threat Details
 * (v2.1.4, Jit 09:27): cards render ONLY actions that can
 * actually be taken for that app, with the best available one
 * marked [suggested]. [labelKey] is the path-honest plain label
 * (resolved to [label] at mapping time in the in-app language).
 */
data class ThreatActionOption(
    val action: DangerAction,
    val path: ActionPath,
    val suggested: Boolean,
    val labelKey: String,
    /** Template args for [labelKey] (named-permission labels). */
    val labelArgs: List<PlainThreatLanguage.PlainArg> = emptyList(),
    /** Localized label, resolved by the mapping; "" until then. */
    val label: String = "",
)

/**
 * Resolves the available actions for one danger (v2.1.4 Worker D).
 *
 * Consumes Worker E's shared action-availability verdict stamped
 * on the danger's PermissionRiskInfo: [eAvailableActionKeys]
 * (every truly-available engine action, best first),
 * [eBestActionKey] (the suggested one) and
 * [eActionablePermissions] (driving permissions with a working
 * removal path). When that verdict is present
 * ([hasVerifiedRisk]) it governs: an action E verified is
 * offered, an action E did not verify is not — the UI never
 * invents actions. Findings without E's stamp (legacy records)
 * fall back to the same rules derived from stamped facts
 * (targetPermissions, system/OEM class, destination presence,
 * Shizuku state) and the vetted [DangerGuidance] ladders.
 *
 * Rules enforced here regardless of source:
 *  - UNINSTALL is never offered for system apps.
 *  - REMOVE_PERMISSION only with a verified removable path
 *    (audit B5); its label names the exact access in plain
 *    words ("Remove: draw over other apps").
 *  - TURN_OFF_DATA_NETWORK / TURN_OFF_WIFI only when E verified
 *    the device exposes per-app network toggles; their path is
 *    always the guided per-app Network management page.
 *  - BLOCK_DESTINATION / ALLOW_DESTINATION only with a
 *    recorded destination IP (the firewall block needs it).
 *  - DEVICE_POSTURE offers only its guided settings action.
 *
 * Suggestion: E's best action when stamped; otherwise the
 * guidance primary when available, else the strongest real fix
 * by category ladder.
 */
object ThreatActionOptions {

    fun resolve(
        kind: DangerKind,
        dangerId: String,
        category: ThreatCategory,
        isSystemApp: Boolean,
        isOemApp: Boolean,
        shizukuConnected: Boolean,
        hasRemovablePermissions: Boolean,
        hasBlockableDestination: Boolean,
        primary: DangerAction,
        secondary: DangerAction?,
        additional: List<DangerAction>,
        settingsTarget: DangerSettingsTarget,
        /** Worker E verdict (PermissionRiskInfo), when stamped. */
        hasVerifiedRisk: Boolean = false,
        eBestActionKey: String? = null,
        eAvailableActionKeys: List<String> = emptyList(),
        eActionablePermissions: List<String> = emptyList(),
        /** Permissions the remove action acts on (path + naming). */
        removablePermissions: List<String> = emptyList(),
        /** Button phrase keys naming [removablePermissions]. */
        removablePhraseKeys: List<String> = emptyList(),
    ): List<ThreatActionOption> {
        val eAvailable = eAvailableActionKeys.mapNotNull { actionKindToUi(it) }
        val candidates = buildList {
            if (primary != DangerAction.NONE) add(primary)
            secondary?.takeIf { it != DangerAction.NONE }?.let(::add)
            addAll(additional)
            addAll(eAvailable)
            // Flagged-country reviews (Jit, 9 Dec 2026): the
            // decision trio is always a candidate so the card
            // shortcuts + details carry Allow once / Always
            // allow / Keep blocked.
            if (kind == DangerKind.FLAGGED_COUNTRY) {
                add(DangerAction.BLOCK_DESTINATION)
                add(DangerAction.ALLOW_DESTINATION)
                add(DangerAction.ALLOW_ONCE_DESTINATION)
            }
        }.distinct()

        val available = candidates.filter { action ->
            isAvailable(
                action = action,
                kind = kind,
                isSystemApp = isSystemApp,
                isOemApp = isOemApp,
                shizukuConnected = shizukuConnected,
                hasRemovablePermissions = hasRemovablePermissions,
                hasBlockableDestination = hasBlockableDestination,
                hasVerifiedRisk = hasVerifiedRisk,
                eAvailable = eAvailable.toSet(),
                eActionablePermissions = eActionablePermissions,
            )
        }
        if (available.isEmpty()) return emptyList()

        val eBest = eBestActionKey?.let { actionKindToUi(it) }
        val suggested = if (eBest != null && eBest in available) {
            eBest
        } else {
            suggestedAction(
                kind = kind,
                category = category,
                available = available,
                primary = primary,
            )
        }
        // Suggested first (card face), then E's verified order,
        // then the remaining guidance candidates.
        val ordered = buildList {
            add(suggested)
            eAvailable.filter { it in available && it != suggested }.forEach(::add)
            available.filter { it != suggested && it !in this }.forEach(::add)
        }
        return ordered.map { action ->
            val path = pathFor(action, shizukuConnected, removablePermissions)
            ThreatActionOption(
                action = action,
                path = path,
                suggested = action == suggested,
                labelKey = labelKeyFor(
                    action, path, kind, settingsTarget, removablePhraseKeys,
                ),
                labelArgs = labelArgsFor(action, removablePhraseKeys),
            )
        }
    }

    /** Engine ActionKind name → UI action (Worker E contract). */
    fun actionKindToUi(key: String): DangerAction? = when (key) {
        "REVOKE_RUNTIME_PERMISSION", "SPECIAL_ACCESS_TOGGLE" ->
            DangerAction.REMOVE_PERMISSION
        "BACKGROUND_DATA_OFF" -> DangerAction.RESTRICT_DATA
        "DATA_NETWORK_OFF" -> DangerAction.TURN_OFF_DATA_NETWORK
        "WIFI_OFF" -> DangerAction.TURN_OFF_WIFI
        "VPN_NETWORK_BLOCK" -> DangerAction.BLOCK_DESTINATION
        "DISABLE_APP" -> DangerAction.DISABLE_APP
        "UNINSTALL_APP" -> DangerAction.UNINSTALL
        "OPEN_EXACT_SETTINGS" -> DangerAction.OPEN_SETTINGS
        else -> null
    }

    /** True when [action] can actually be taken for this app. */
    fun isAvailable(
        action: DangerAction,
        kind: DangerKind,
        isSystemApp: Boolean,
        isOemApp: Boolean,
        shizukuConnected: Boolean,
        hasRemovablePermissions: Boolean,
        hasBlockableDestination: Boolean,
        hasVerifiedRisk: Boolean = false,
        eAvailable: Set<DangerAction> = emptySet(),
        eActionablePermissions: List<String> = emptyList(),
    ): Boolean = when (action) {
        DangerAction.NONE -> false
        DangerAction.UNINSTALL -> !isSystemApp && kind != DangerKind.DEVICE_POSTURE
        DangerAction.DISABLE_APP ->
            if (kind == DangerKind.DEVICE_POSTURE) {
                false
            } else if (hasVerifiedRisk) {
                DangerAction.DISABLE_APP in eAvailable
            } else {
                shizukuConnected || isSystemApp
            }
        DangerAction.REMOVE_PERMISSION ->
            if (hasVerifiedRisk) {
                eActionablePermissions.isNotEmpty()
            } else {
                hasRemovablePermissions ||
                    (kind == DangerKind.SENSITIVE_COMBO && !isSystemApp && !isOemApp)
            }
        DangerAction.TURN_OFF_DATA_NETWORK,
        DangerAction.TURN_OFF_WIFI -> action in eAvailable
        DangerAction.BLOCK_DESTINATION,
        DangerAction.ALLOW_DESTINATION -> hasBlockableDestination
        // Allow-once is the flagged-country review decision
        // (Jit, 9 Dec 2026) — never offered for threat-feed
        // destinations.
        DangerAction.ALLOW_ONCE_DESTINATION ->
            hasBlockableDestination && kind == DangerKind.FLAGGED_COUNTRY
        DangerAction.RETRY_DB_UPDATE -> true
        DangerAction.OPEN_SETTINGS -> true
        DangerAction.RESTRICT_DATA,
        DangerAction.DISABLE_NOTIFICATIONS,
        DangerAction.RESTRICT_BACKGROUND -> kind != DangerKind.DEVICE_POSTURE
    }

    /**
     * The best available action: guidance primary when available,
     * else the strongest real fix by category ladder.
     */
    fun suggestedAction(
        kind: DangerKind,
        category: ThreatCategory,
        available: List<DangerAction>,
        primary: DangerAction,
    ): DangerAction {
        if (primary in available) return primary
        val ladder = when {
            category == ThreatCategory.MALWARE -> listOf(
                DangerAction.DISABLE_APP,
                DangerAction.UNINSTALL,
                DangerAction.BLOCK_DESTINATION,
                DangerAction.RESTRICT_DATA,
                DangerAction.TURN_OFF_DATA_NETWORK,
                DangerAction.TURN_OFF_WIFI,
                DangerAction.OPEN_SETTINGS,
            )
            kind == DangerKind.SENSITIVE_COMBO ||
                kind == DangerKind.ACCESSIBILITY_ACTIVE ||
                kind == DangerKind.DEVICE_ADMIN_ACTIVE ||
                kind == DangerKind.SIDELOADED_RISK -> listOf(
                DangerAction.REMOVE_PERMISSION,
                DangerAction.RESTRICT_DATA,
                DangerAction.TURN_OFF_DATA_NETWORK,
                DangerAction.TURN_OFF_WIFI,
                DangerAction.DISABLE_APP,
                DangerAction.UNINSTALL,
                DangerAction.OPEN_SETTINGS,
            )
            else -> listOf(
                DangerAction.BLOCK_DESTINATION,
                DangerAction.REMOVE_PERMISSION,
                DangerAction.RESTRICT_DATA,
                DangerAction.TURN_OFF_DATA_NETWORK,
                DangerAction.TURN_OFF_WIFI,
                DangerAction.DISABLE_NOTIFICATIONS,
                DangerAction.RESTRICT_BACKGROUND,
                DangerAction.DISABLE_APP,
                DangerAction.UNINSTALL,
                DangerAction.OPEN_SETTINGS,
            )
        }
        return ladder.firstOrNull { it in available } ?: available.first()
    }

    /**
     * Execution path, mirroring DashboardViewModel.onDangerAction
     * and Worker E's ExecutionPath rules: Shizuku connected
     * executes directly where the mechanism truly works
     * (runtime-permission revoke and the appops-driven special
     * accesses — overlay, install-packages, device admin);
     * accessibility / notification-listener toggles stay on
     * their exact Settings pages in both tiers, as do the
     * per-app data-network / Wi-Fi toggles. UNINSTALL always
     * lands on the system uninstall confirmation — that dialog
     * IS the uninstall flow, so its label stays the direct
     * "Uninstall".
     */
    fun pathFor(
        action: DangerAction,
        shizukuConnected: Boolean,
        removablePermissions: List<String> = emptyList(),
    ): ActionPath = when (action) {
        DangerAction.OPEN_SETTINGS,
        DangerAction.TURN_OFF_DATA_NETWORK,
        DangerAction.TURN_OFF_WIFI -> ActionPath.GUIDED_SETTINGS
        DangerAction.BLOCK_DESTINATION,
        DangerAction.ALLOW_DESTINATION,
        DangerAction.ALLOW_ONCE_DESTINATION,
        DangerAction.RETRY_DB_UPDATE,
        DangerAction.UNINSTALL,
        DangerAction.NONE -> ActionPath.DIRECT
        DangerAction.REMOVE_PERMISSION -> {
            val allAuto = removablePermissions.all { permission ->
                !com.appcontrol.pro.v2.engine.SpecialAccess.isSpecial(permission) ||
                    permission in com.appcontrol.pro.v2.engine.SpecialAccess.SHIZUKU_AUTO
            }
            if (shizukuConnected && allAuto) {
                ActionPath.DIRECT
            } else {
                ActionPath.GUIDED_SETTINGS
            }
        }
        DangerAction.RESTRICT_DATA,
        DangerAction.DISABLE_APP,
        DangerAction.DISABLE_NOTIFICATIONS,
        DangerAction.RESTRICT_BACKGROUND ->
            if (shizukuConnected) ActionPath.DIRECT else ActionPath.GUIDED_SETTINGS
    }

    /** Template args for named labels (audit B5). */
    fun labelArgsFor(
        action: DangerAction,
        removablePhraseKeys: List<String>,
    ): List<PlainThreatLanguage.PlainArg> =
        if (action == DangerAction.REMOVE_PERMISSION &&
            removablePhraseKeys.isNotEmpty()
        ) {
            listOf(
                PlainThreatLanguage.PlainArg.Joined(
                    removablePhraseKeys.distinct(),
                    maxShown = 2,
                ),
            )
        } else {
            emptyList()
        }

    /**
     * Path-honest plain label key. Guided labels name the
     * settings trip ("Open settings to turn off background
     * data"); direct labels are the plain verb ("Turn off
     * background data"). REMOVE_PERMISSION names the exact
     * access when phrase keys are known (audit B5).
     * OPEN_SETTINGS labels name the exact page family the
     * deep link opens.
     */
    fun labelKeyFor(
        action: DangerAction,
        path: ActionPath,
        kind: DangerKind,
        settingsTarget: DangerSettingsTarget,
        removablePhraseKeys: List<String> = emptyList(),
    ): String = when (action) {
        DangerAction.REMOVE_PERMISSION -> when {
            removablePhraseKeys.isNotEmpty() && path == ActionPath.DIRECT ->
                "v214_action_remove_permission_named_fmt"
            removablePhraseKeys.isNotEmpty() ->
                "v214_action_remove_permission_named_guided_fmt"
            path == ActionPath.DIRECT -> "v214_action_remove_permission"
            else -> "v214_action_guided_remove_permission"
        }
        DangerAction.RESTRICT_DATA -> if (path == ActionPath.DIRECT) {
            "v214_action_turn_off_bg_data"
        } else {
            "v214_action_guided_turn_off_bg_data"
        }
        DangerAction.TURN_OFF_DATA_NETWORK ->
            "v214_action_guided_turn_off_data_network"
        DangerAction.TURN_OFF_WIFI ->
            "v214_action_guided_turn_off_wifi"
        DangerAction.DISABLE_APP -> if (path == ActionPath.DIRECT) {
            "v214_action_disable_app"
        } else {
            "v214_action_guided_disable_app"
        }
        DangerAction.DISABLE_NOTIFICATIONS -> if (path == ActionPath.DIRECT) {
            "v214_action_turn_off_notifications"
        } else {
            "v214_action_guided_turn_off_notifications"
        }
        DangerAction.RESTRICT_BACKGROUND -> if (path == ActionPath.DIRECT) {
            "v214_action_restrict_bg_battery"
        } else {
            "v214_action_guided_restrict_bg_battery"
        }
        DangerAction.UNINSTALL -> "v214_action_uninstall"
        DangerAction.BLOCK_DESTINATION -> "v214_action_block_destination"
        DangerAction.ALLOW_DESTINATION -> "v214_action_allow_destination"
        DangerAction.ALLOW_ONCE_DESTINATION -> "v214_action_allow_once_destination"
        DangerAction.RETRY_DB_UPDATE -> "db_warning_retry"
        DangerAction.OPEN_SETTINGS -> when {
            kind == DangerKind.ACCESSIBILITY_ACTIVE ->
                "v214_action_guided_accessibility_off"
            kind == DangerKind.DEVICE_ADMIN_ACTIVE ->
                "v214_action_guided_device_admin_off"
            else -> when (settingsTarget) {
                DangerSettingsTarget.APP_PERMISSIONS ->
                    "v214_action_open_permission_settings"
                DangerSettingsTarget.ACCESSIBILITY ->
                    "v214_action_open_accessibility_settings"
                DangerSettingsTarget.DEVICE_ADMIN ->
                    "v214_action_open_device_admin_settings"
                DangerSettingsTarget.NOTIFICATION_SETTINGS ->
                    "v214_action_open_notification_settings"
                DangerSettingsTarget.SECURITY ->
                    "v214_action_open_security_settings"
                DangerSettingsTarget.DEVELOPER_OPTIONS ->
                    "v214_action_open_developer_options"
                DangerSettingsTarget.SYSTEM_UPDATE ->
                    "v214_action_open_system_update"
                DangerSettingsTarget.WIFI -> "v214_action_open_wifi_settings"
                DangerSettingsTarget.VPN -> "v214_action_open_vpn_settings"
                DangerSettingsTarget.NETWORK -> "v214_action_open_network_settings"
                DangerSettingsTarget.ABOUT_PHONE -> "v214_action_open_about_phone"
                DangerSettingsTarget.APP_DETAILS -> "v214_action_open_app_settings"
                DangerSettingsTarget.OVERLAY_ACCESS ->
                    "v214_action_open_overlay_settings"
                DangerSettingsTarget.INSTALL_PACKAGES_ACCESS ->
                    "v214_action_open_install_settings"
                DangerSettingsTarget.NOTIFICATION_LISTENER_ACCESS ->
                    "v214_action_open_notification_access_settings"
                DangerSettingsTarget.APP_NETWORK_MANAGEMENT ->
                    "v214_action_open_network_management"
                DangerSettingsTarget.APP_BATTERY ->
                    "v214_action_open_battery_settings"
            }
        }
        DangerAction.NONE -> "v2_action_none"
    }

    /** Every label key this resolver can emit (parity tests). */
    fun allLabelKeys(): Set<String> {
        val keys = mutableSetOf<String>()
        for (action in DangerAction.entries) {
            for (path in ActionPath.entries) {
                for (kind in DangerKind.entries) {
                    for (target in DangerSettingsTarget.entries) {
                        keys += labelKeyFor(action, path, kind, target)
                        keys += labelKeyFor(
                            action, path, kind, target,
                            removablePhraseKeys = listOf("v214_btn_overlay"),
                        )
                    }
                }
            }
        }
        return keys
    }
}
