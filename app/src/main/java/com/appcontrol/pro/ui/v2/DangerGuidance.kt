package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DangerAction as DomainDangerAction
import com.appcontrol.pro.v2.engine.ThreatCategory

/**
 * Amar Security v2.1 — danger guidance registry (Jit, 7 Dec 2026 20:00
 * refinement #4).
 *
 * Every [DangerKind] maps to:
 *  - [GuidanceSpec.guidanceKey]: a `v21_guidance_*` string key with EN + BN
 *    plain-language safety guidance ("what it is + how to stay safe"),
 *  - a primary action executed by `DashboardViewModel.onDangerAction`,
 *  - an optional secondary action (second button in the detail sheet),
 *  - for OPEN_SETTINGS, the exact settings screen to open,
 *  - [GuidanceSpec.manualSteps] when no direct fix exists and the guidance
 *    text itself carries the exact manual steps (device-posture findings).
 *
 * The registry is pure JVM logic (no Android resources): guidance is keyed
 * by string-resource NAME and resolved by the ViewModel, so the coverage
 * test (`DangerGuidanceTest`) can enumerate every kind and assert guidance
 * + action coverage, and verify EN/BN key parity against the strings.xml
 * files. No kind may ship without guidance and an action.
 *
 * Sub-case keying:
 *  - DEVICE_POSTURE dangers encode their sub-case in the danger id
 *    (`posture-adb`, `posture-patch`, … — see ScanThresholds.postureDangers).
 *  - BEHAVIOR_ANOMALY dangers encode their rule in the id
 *    (`behavior-<rule>-<pkg>`, `raredest-…`, `doh-…`, `oddhour-…` — see
 *    BehaviorRules / NetworkSuspicion); the producer action is the
 *    evidence-type fallback when an id is unrecognized.
 *  - OFFLINE_MALWARE / FLAGGED_COUNTRY / NETWORK_THREAT_FEED
 *    guidance varies by severity (1 engine vs many; escalated combos).
 */
object DangerGuidance {

    data class GuidanceSpec(
        /** `v21_guidance_*` string key (EN + BN). */
        val guidanceKey: String,
        /** Primary action button in the detail sheet (and the row button). */
        val primaryAction: DangerAction,
        /** Optional second action button in the detail sheet. */
        val secondaryAction: DangerAction? = null,
        /** Settings screen opened when an action is OPEN_SETTINGS. */
        val settingsTarget: DangerSettingsTarget = DangerSettingsTarget.APP_DETAILS,
        /**
         * True when no direct one-tap fix exists: the guidance text gives
         * the exact manual steps and the primary action only navigates to
         * the relevant settings screen.
         */
        val manualSteps: Boolean = false,
    )

    /**
     * Resolves the guidance spec for one danger. [producerAction] is the
     * domain action the producer set (used as the evidence-type signal for
     * BEHAVIOR_ANOMALY); the registry's mapping wins where the v2.1
     * contract requires a stronger/different primary action.
     */
    fun specFor(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        producerAction: DomainDangerAction?,
        isSystemApp: Boolean,
        /**
         * v2.1.2 OEM handling: origin class of the danger's app.
         * OEM warnings get calm wording and the permission →
         * background-data action path. Null keeps the pre-OEM
         * system/user behavior (existing callers/tests).
         */
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass? = null,
        /** v2.1.2: the OEM app has revocable sensitive permissions. */
        hasRemovablePermissions: Boolean = false,
        /**
         * v2.1.4 action-availability (Worker E): when present,
         * primary/secondary actions come from the per-app
         * availability — only actions that can actually be
         * taken for this app are ever suggested, best first.
         * Null preserves the legacy registry behavior.
         */
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability? = null,
        /** v2.1.4: permission-risk detail driving availability ranking. */
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo? = null,
    ): GuidanceSpec {
        val legacy = legacySpecFor(
            kind, dangerId, severity, producerAction, isSystemApp,
            systemClass, hasRemovablePermissions,
        )
        if (availability == null) {
            // Seam #6: even without a live availability object,
            // the stamped v2.1.4 verdict (when present) governs —
            // the legacy ladder must never offer an action the
            // engine proved unchangeable for this app.
            return if (permissionRisk != null) {
                stampedVerdictSpec(legacy, permissionRisk)
            } else {
                legacy
            }
        }
        return availabilitySpec(
            kind, dangerId, severity, legacy, availability, permissionRisk,
            systemClass ?: com.appcontrol.pro.v2.domain.SystemAppClass.USER,
        )
    }

    /** Finding driver for best-action ranking (v2.1.4). */
    fun driverFor(kind: DangerKind, category: ThreatCategory): com.appcontrol.pro.v2.engine.FindingDriver =
        when {
            category == ThreatCategory.MALWARE ->
                com.appcontrol.pro.v2.engine.FindingDriver.MALWARE
            kind == DangerKind.SENSITIVE_COMBO ||
                kind == DangerKind.SIDELOADED_RISK ||
                kind == DangerKind.ACCESSIBILITY_ACTIVE ||
                kind == DangerKind.DEVICE_ADMIN_ACTIVE ->
                com.appcontrol.pro.v2.engine.FindingDriver.PERMISSIONS
            kind == DangerKind.FLAGGED_COUNTRY ||
                kind == DangerKind.NETWORK_THREAT_FEED ->
                com.appcontrol.pro.v2.engine.FindingDriver.NETWORK
            else -> com.appcontrol.pro.v2.engine.FindingDriver.BACKGROUND
        }

    /** Ordered availability options for one finding (best first). */
    fun orderedOptions(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability,
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo?,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
            com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    ): List<com.appcontrol.pro.v2.engine.ActionOption> {
        val category = com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
            .categoryFor(kind, dangerId, severity)
        val flagged = permissionRisk?.drivingPermissions.orEmpty()
        val anomalousRuntime = flagged.any {
            !com.appcontrol.pro.v2.engine.SpecialAccess.isSpecial(it)
        }
        return com.appcontrol.pro.v2.engine.BestActionSelector.ordered(
            driverFor(kind, category),
            availability,
            flagged.toSet(),
            hasComboHit = permissionRisk?.comboKeys?.isNotEmpty() == true,
            hasAnomalousRuntime = anomalousRuntime,
            oemProtectedSpecialAccess = systemClass ==
                com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
        )
    }

    /** Maps an engine action option to the UI action + settings target. */
    fun uiActionFor(
        option: com.appcontrol.pro.v2.engine.ActionOption,
    ): Pair<DangerAction, DangerSettingsTarget> = when (option.kind) {
        com.appcontrol.pro.v2.engine.ActionKind.REVOKE_RUNTIME_PERMISSION ->
            DangerAction.REMOVE_PERMISSION to DangerSettingsTarget.APP_PERMISSIONS
        com.appcontrol.pro.v2.engine.ActionKind.SPECIAL_ACCESS_TOGGLE -> when (option.permission) {
            "android.permission.SYSTEM_ALERT_WINDOW" ->
                DangerAction.REMOVE_PERMISSION to DangerSettingsTarget.OVERLAY_ACCESS
            "android.permission.REQUEST_INSTALL_PACKAGES" ->
                DangerAction.REMOVE_PERMISSION to DangerSettingsTarget.INSTALL_PACKAGES_ACCESS
            "android.permission.BIND_ACCESSIBILITY_SERVICE" ->
                DangerAction.OPEN_SETTINGS to DangerSettingsTarget.ACCESSIBILITY
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" ->
                DangerAction.OPEN_SETTINGS to DangerSettingsTarget.NOTIFICATION_LISTENER_ACCESS
            else ->
                DangerAction.OPEN_SETTINGS to DangerSettingsTarget.DEVICE_ADMIN
        }
        com.appcontrol.pro.v2.engine.ActionKind.BACKGROUND_DATA_OFF ->
            DangerAction.RESTRICT_DATA to DangerSettingsTarget.APP_NETWORK_MANAGEMENT
        com.appcontrol.pro.v2.engine.ActionKind.DATA_NETWORK_OFF ->
            DangerAction.TURN_OFF_DATA_NETWORK to DangerSettingsTarget.APP_NETWORK_MANAGEMENT
        com.appcontrol.pro.v2.engine.ActionKind.WIFI_OFF ->
            DangerAction.TURN_OFF_WIFI to DangerSettingsTarget.APP_NETWORK_MANAGEMENT
        com.appcontrol.pro.v2.engine.ActionKind.VPN_NETWORK_BLOCK ->
            DangerAction.BLOCK_DESTINATION to DangerSettingsTarget.APP_DETAILS
        com.appcontrol.pro.v2.engine.ActionKind.DISABLE_APP ->
            DangerAction.DISABLE_APP to DangerSettingsTarget.APP_DETAILS
        com.appcontrol.pro.v2.engine.ActionKind.UNINSTALL_APP ->
            DangerAction.UNINSTALL to DangerSettingsTarget.APP_DETAILS
        com.appcontrol.pro.v2.engine.ActionKind.OPEN_EXACT_SETTINGS ->
            DangerAction.OPEN_SETTINGS to DangerSettingsTarget.APP_DETAILS
    }

    private fun availabilitySpec(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        legacy: GuidanceSpec,
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability,
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo?,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
            com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    ): GuidanceSpec {
        // Battery/notification findings address through their own
        // exact controls; keep the legacy primary, filter the rest.
        if (kind == DangerKind.EXCESS_BG_BATTERY ||
            kind == DangerKind.EXCESS_NOTIFICATIONS ||
            kind == DangerKind.DEVICE_POSTURE
        ) {
            return legacy.copy(
                secondaryAction = legacy.secondaryAction?.takeIf {
                    isActionAvailable(it, availability)
                },
            )
        }
        val options = orderedOptions(
            kind, dangerId, severity, availability, permissionRisk, systemClass,
        )
        if (options.isEmpty()) {
            // No addressing action: the engine suppresses such
            // permission findings; a rehydrated one degrades to
            // the exact App info page, never a dead action.
            return legacy.copy(
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = null,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
                manualSteps = true,
            )
        }
        val mapped = options.map { uiActionFor(it) }
        val primary = mapped.first()
        val secondary = mapped.drop(1).firstOrNull { it.first != primary.first }
        return legacy.copy(
            primaryAction = primary.first,
            secondaryAction = secondary?.first,
            settingsTarget = primary.second,
        )
    }

    /**
     * True when [action] is allowed by the engine's stamped
     * availability verdict. REMOVE_PERMISSION needs a changeable
     * flagged permission; containment/disable/uninstall need
     * their ActionKind key in the stamped available set. An
     * empty stamped set means the producer stamped no verdict —
     * legacy behavior stands.
     */
    fun isStampedActionAllowed(
        action: DangerAction,
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo,
    ): Boolean {
        if (action == DangerAction.REMOVE_PERMISSION) {
            return permissionRisk.actionablePermissions.isNotEmpty()
        }
        val keys = permissionRisk.availableActionKeys
        if (keys.isEmpty()) return true
        return when (action) {
            DangerAction.RESTRICT_DATA -> "BACKGROUND_DATA_OFF" in keys
            DangerAction.TURN_OFF_DATA_NETWORK -> "DATA_NETWORK_OFF" in keys
            DangerAction.TURN_OFF_WIFI -> "WIFI_OFF" in keys
            DangerAction.BLOCK_DESTINATION -> "VPN_NETWORK_BLOCK" in keys
            DangerAction.DISABLE_APP -> "DISABLE_APP" in keys
            DangerAction.UNINSTALL -> "UNINSTALL_APP" in keys
            else -> true
        }
    }

    /** Legacy spec filtered through the stamped verdict. */
    private fun stampedVerdictSpec(
        legacy: GuidanceSpec,
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo,
    ): GuidanceSpec {
        val primaryAllowed = isStampedActionAllowed(legacy.primaryAction, permissionRisk)
        val secondary = legacy.secondaryAction?.takeIf {
            isStampedActionAllowed(it, permissionRisk)
        }
        return if (primaryAllowed) {
            legacy.copy(secondaryAction = secondary)
        } else {
            // Primary cannot be taken: promote a stamped-allowed
            // secondary, else degrade to the exact App info page.
            val promoted = secondary
            legacy.copy(
                primaryAction = promoted ?: DangerAction.OPEN_SETTINGS,
                secondaryAction = null,
                settingsTarget = if (promoted == null) {
                    DangerSettingsTarget.APP_DETAILS
                } else {
                    legacy.settingsTarget
                },
                manualSteps = if (promoted == null) true else legacy.manualSteps,
            )
        }
    }

    /** True when [action] has a real path for this app. */
    fun isActionAvailable(
        action: DangerAction,
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability,
    ): Boolean = when (action) {
        DangerAction.REMOVE_PERMISSION ->
            availability.permissionOptions.isNotEmpty()
        DangerAction.RESTRICT_DATA -> availability.backgroundDataOff != null
        DangerAction.TURN_OFF_DATA_NETWORK -> availability.dataNetworkOff != null
        DangerAction.TURN_OFF_WIFI -> availability.wifiOff != null
        DangerAction.BLOCK_DESTINATION -> availability.vpnBlock != null
        DangerAction.DISABLE_APP -> availability.disableApp != null
        DangerAction.UNINSTALL -> availability.uninstallApp != null
        DangerAction.OPEN_SETTINGS -> true
        DangerAction.RESTRICT_BACKGROUND,
        DangerAction.DISABLE_NOTIFICATIONS,
        DangerAction.ALLOW_DESTINATION,
        DangerAction.ALLOW_ONCE_DESTINATION,
        DangerAction.RETRY_DB_UPDATE,
        DangerAction.NONE,
        -> true
    }

    private fun legacySpecFor(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        producerAction: DomainDangerAction?,
        isSystemApp: Boolean,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass?,
        hasRemovablePermissions: Boolean,
    ): GuidanceSpec {
        val isOem = systemClass == com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED
        if (isOem) {
            oemSpec(kind, dangerId, severity, producerAction, hasRemovablePermissions)
                ?.let { return it }
        }
        return when (kind) {
        DangerKind.OFFLINE_MALWARE -> if (isSystemApp) {
            // System-app malware notice (v2.1.1): cannot be removed;
            // Disable (Shizuku) + settings guidance, never Uninstall.
            GuidanceSpec(
                guidanceKey = "v21_guidance_system_malware",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
                manualSteps = true,
            )
        } else if (severity == DangerSeverity.MEDIUM) {
            // Single weak signal (YARA pattern only): review the app
            // first, disable as secondary (v2.1 contract).
            GuidanceSpec(
                guidanceKey = "v21_guidance_offline_malware",
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = DangerAction.DISABLE_APP,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
        } else {
            GuidanceSpec(
                // CRITICAL = exact hash match on a known-malware set;
                // HIGH = strong YARA/indicator match.
                guidanceKey = if (severity == DangerSeverity.CRITICAL) {
                    "v21_guidance_offline_malware_critical"
                } else {
                    "v21_guidance_offline_malware"
                },
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
        }

        DangerKind.KNOWN_SPYWARE -> if (isSystemApp) {
            GuidanceSpec(
                guidanceKey = "v21_guidance_system_malware",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
                manualSteps = true,
            )
        } else {
            GuidanceSpec(
                guidanceKey = "v21_guidance_known_spyware",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
        }

        DangerKind.KNOWN_STALKERWARE -> if (isSystemApp) {
            GuidanceSpec(
                guidanceKey = "v21_guidance_system_malware",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
                manualSteps = true,
            )
        } else {
            GuidanceSpec(
            // CRITICAL = secret stalkerware; HIGH = Échap watchware
            // (overt parental-control tools) — consent-framed guidance
            // so a legitimate, consented tool is not described as secret
            // tracking (audit G2).
            guidanceKey = if (severity == DangerSeverity.CRITICAL) {
                "v21_guidance_known_stalkerware"
            } else {
                "v21_guidance_known_watchware"
            },
            primaryAction = DangerAction.DISABLE_APP,
            secondaryAction = DangerAction.UNINSTALL,
            )
        }

        DangerKind.FLAGGED_COUNTRY -> when {
            // Escalated: flagged destination + sensitive combo.
            severity == DangerSeverity.CRITICAL -> GuidanceSpec(
                guidanceKey = "v21_guidance_flagged_country_critical",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
            isSystemApp -> GuidanceSpec(
                guidanceKey = "v21_guidance_flagged_country_system",
                primaryAction = DangerAction.RESTRICT_DATA,
                secondaryAction = DangerAction.DISABLE_APP,
            )
            else -> GuidanceSpec(
                guidanceKey = "v21_guidance_flagged_country",
                primaryAction = DangerAction.RESTRICT_DATA,
                secondaryAction = DangerAction.DISABLE_APP,
            )
        }

        DangerKind.NETWORK_THREAT_FEED -> when {
            // Banking app → suspicious destination (v2.1.1): stop, verify
            // the app is genuine, check transactions, contact the bank.
            dangerId.startsWith("banking-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_banking",
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = DangerAction.DISABLE_APP,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
                manualSteps = true,
            )
            // Amar already blocked the destination (firewall enforce):
            // primary action allows it again (coordinator wires the
            // ALLOW_DESTINATION execution; registry references it now).
            dangerId.startsWith("feedmatch-blocked-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_network_threat_feed_blocked",
                primaryAction = DangerAction.ALLOW_DESTINATION,
                secondaryAction = DangerAction.DISABLE_APP,
            )
            // Amnesty/Échap spyware-C2 match: safety-first guidance
            // (removal can be noticed), same actions as feedmatch.
            dangerId.startsWith("feedmatch-spy-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_network_threat_feed_monitoring",
                primaryAction = if (severity == DangerSeverity.CRITICAL) {
                    DangerAction.DISABLE_APP
                } else {
                    DangerAction.RESTRICT_DATA
                },
                secondaryAction = if (severity == DangerSeverity.CRITICAL) {
                    DangerAction.UNINSTALL
                } else {
                    DangerAction.DISABLE_APP
                },
            )
            severity == DangerSeverity.CRITICAL -> GuidanceSpec(
                guidanceKey = "v21_guidance_network_threat_feed_critical",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
            else -> GuidanceSpec(
                guidanceKey = "v21_guidance_network_threat_feed",
                primaryAction = DangerAction.RESTRICT_DATA,
                secondaryAction = DangerAction.DISABLE_APP,
            )
        }

        DangerKind.SENSITIVE_COMBO -> GuidanceSpec(
            guidanceKey = "v21_guidance_sensitive_combo",
            // v2.1.3 (Jit): the action removes the risky
            // permissions — Shizuku one-tap revoke with readback,
            // else the app's exact Permissions page (VM Tier-0
            // routing). Background-data off is the alternative.
            primaryAction = DangerAction.REMOVE_PERMISSION,
            secondaryAction = DangerAction.RESTRICT_DATA,
            settingsTarget = DangerSettingsTarget.APP_PERMISSIONS,
        )

        DangerKind.HIDDEN_APP -> GuidanceSpec(
            guidanceKey = "v21_guidance_hidden_app",
            primaryAction = DangerAction.DISABLE_APP,
            secondaryAction = DangerAction.UNINSTALL,
        )

        // SIDELOADED_RISK is overloaded by the Rust mapping (audit G1):
        // five distinct findings share the kind, so guidance + actions
        // key on the danger-id prefix. Cert-drift/threat-list are strong
        // signals (disable first); debuggable/exported/old-SDK are
        // review-first (App details primary, disable secondary).
        DangerKind.SIDELOADED_RISK -> when {
            // Trusted-apps rule (v2.1.2): package name of a trusted
            // app, wrong signer — an impostor. Disable first, then
            // uninstall (user apps); never sign in.
            dangerId.startsWith("spoof-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_spoofed_app",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = if (isSystemApp) null else DangerAction.UNINSTALL,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
            dangerId.startsWith("certdrift-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_certdrift",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
            dangerId.startsWith("threat-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_threat_list",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
            dangerId.startsWith("debuggable-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_debuggable",
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = DangerAction.DISABLE_APP,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
            dangerId.startsWith("exported-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_exported",
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = DangerAction.DISABLE_APP,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
            dangerId.startsWith("oldsdk-") -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_oldsdk",
                primaryAction = DangerAction.OPEN_SETTINGS,
                secondaryAction = DangerAction.DISABLE_APP,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
            else -> GuidanceSpec(
                guidanceKey = "v21_guidance_sideloaded_risk",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.UNINSTALL,
            )
        }

        DangerKind.ACCESSIBILITY_ACTIVE -> GuidanceSpec(
            guidanceKey = "v21_guidance_accessibility_active",
            primaryAction = DangerAction.OPEN_SETTINGS,
            secondaryAction = DangerAction.DISABLE_APP,
            settingsTarget = DangerSettingsTarget.ACCESSIBILITY,
        )

        DangerKind.DEVICE_ADMIN_ACTIVE -> GuidanceSpec(
            guidanceKey = "v21_guidance_device_admin_active",
            primaryAction = DangerAction.OPEN_SETTINGS,
            // Uninstall only succeeds after admin is deactivated; the
            // guidance says so and OpResult failures surface honestly.
            secondaryAction = DangerAction.UNINSTALL,
            settingsTarget = DangerSettingsTarget.DEVICE_ADMIN,
        )

        DangerKind.EXCESS_NOTIFICATIONS -> GuidanceSpec(
            guidanceKey = "v21_guidance_excess_notifications",
            primaryAction = DangerAction.DISABLE_NOTIFICATIONS,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.NOTIFICATION_SETTINGS,
        )

        DangerKind.EXCESS_BG_DATA -> GuidanceSpec(
            guidanceKey = "v21_guidance_excess_bg_data",
            primaryAction = DangerAction.RESTRICT_DATA,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )

        DangerKind.EXCESS_BG_BATTERY -> GuidanceSpec(
            // Behavior rule h produces estimate-based findings (id prefix
            // "behavior-excess-bg-battery-est-"); their guidance must say
            // the number is an estimate.
            guidanceKey = if (dangerId.startsWith("behavior-excess-bg-battery-est")) {
                "v21_guidance_excess_bg_battery_estimate"
            } else {
                "v21_guidance_excess_bg_battery"
            },
            primaryAction = DangerAction.RESTRICT_BACKGROUND,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )

        DangerKind.BEHAVIOR_ANOMALY -> behaviorSpec(dangerId, producerAction)

        DangerKind.DEVICE_POSTURE -> postureSpec(dangerId)
        }
    }

    /**
     * OEM warning specs (v2.1.2): calm guidance, one primary
     * action on the permission → background-data path. Returns
     * null for kinds with no OEM variant (caller falls through to
     * the standard spec). Malware kinds keep the system-malware
     * guidance with Disable first and background-data restriction
     * as the network-block secondary — never Uninstall.
     */
    private fun oemSpec(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        producerAction: DomainDangerAction?,
        hasRemovablePermissions: Boolean,
    ): GuidanceSpec? = when (kind) {
        DangerKind.OFFLINE_MALWARE,
        DangerKind.KNOWN_SPYWARE,
        DangerKind.KNOWN_STALKERWARE,
        -> GuidanceSpec(
            guidanceKey = "v21_guidance_system_malware",
            primaryAction = DangerAction.DISABLE_APP,
            secondaryAction = DangerAction.RESTRICT_DATA,
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
            manualSteps = true,
        )

        DangerKind.FLAGGED_COUNTRY -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_flagged",
            primaryAction = DangerAction.RESTRICT_DATA,
            secondaryAction = if (hasRemovablePermissions) {
                DangerAction.REMOVE_PERMISSION
            } else {
                null
            },
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )

        DangerKind.NETWORK_THREAT_FEED -> when {
            dangerId.startsWith("banking-") ||
                dangerId.startsWith("feedmatch-blocked-") -> null // standard spec
            severity == DangerSeverity.CRITICAL ||
                (dangerId.startsWith("feedmatch-") && severity == DangerSeverity.HIGH) ->
                GuidanceSpec(
                    guidanceKey = "v21_guidance_system_malware",
                    primaryAction = DangerAction.DISABLE_APP,
                    secondaryAction = DangerAction.RESTRICT_DATA,
                    settingsTarget = DangerSettingsTarget.APP_DETAILS,
                    manualSteps = true,
                )
            else -> GuidanceSpec(
                guidanceKey = "v21_guidance_oem_flagged",
                primaryAction = DangerAction.RESTRICT_DATA,
                secondaryAction = if (hasRemovablePermissions) {
                    DangerAction.REMOVE_PERMISSION
                } else {
                    null
                },
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
        }

        DangerKind.SENSITIVE_COMBO -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_permissions",
            primaryAction = DangerAction.REMOVE_PERMISSION,
            secondaryAction = DangerAction.RESTRICT_DATA,
            settingsTarget = DangerSettingsTarget.APP_PERMISSIONS,
        )

        DangerKind.ACCESSIBILITY_ACTIVE -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_permissions",
            primaryAction = DangerAction.OPEN_SETTINGS,
            secondaryAction = DangerAction.RESTRICT_DATA,
            settingsTarget = DangerSettingsTarget.ACCESSIBILITY,
        )

        DangerKind.DEVICE_ADMIN_ACTIVE -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_permissions",
            primaryAction = DangerAction.OPEN_SETTINGS,
            secondaryAction = DangerAction.RESTRICT_DATA,
            settingsTarget = DangerSettingsTarget.DEVICE_ADMIN,
        )

        DangerKind.EXCESS_BG_DATA -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_background",
            primaryAction = DangerAction.RESTRICT_DATA,
            secondaryAction = if (hasRemovablePermissions) {
                DangerAction.REMOVE_PERMISSION
            } else {
                DangerAction.OPEN_SETTINGS
            },
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )

        DangerKind.EXCESS_BG_BATTERY -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_background",
            primaryAction = DangerAction.RESTRICT_BACKGROUND,
            secondaryAction = if (hasRemovablePermissions) {
                DangerAction.REMOVE_PERMISSION
            } else {
                DangerAction.OPEN_SETTINGS
            },
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )

        DangerKind.EXCESS_NOTIFICATIONS -> GuidanceSpec(
            guidanceKey = "v21_guidance_oem_background",
            primaryAction = DangerAction.DISABLE_NOTIFICATIONS,
            secondaryAction = if (hasRemovablePermissions) {
                DangerAction.REMOVE_PERMISSION
            } else {
                DangerAction.OPEN_SETTINGS
            },
            settingsTarget = DangerSettingsTarget.NOTIFICATION_SETTINGS,
        )

        DangerKind.BEHAVIOR_ANOMALY -> behaviorSpec(dangerId, producerAction).copy(
            guidanceKey = "v21_guidance_oem_background",
            secondaryAction = if (hasRemovablePermissions) {
                DangerAction.REMOVE_PERMISSION
            } else {
                behaviorSpec(dangerId, producerAction).secondaryAction
            },
        )

        else -> null
    }

    /**
     * BEHAVIOR_ANOMALY: the action follows the evidence type (v2.1
     * contract): background-data evidence → RESTRICT_DATA, battery →
     * RESTRICT_BACKGROUND, notifications → DISABLE_NOTIFICATIONS, anything
     * else → DISABLE_APP. Sub-case guidance is keyed by the danger id
     * (BehaviorRules rule keys + NetworkSuspicion id prefixes).
     */
    private fun behaviorSpec(
        dangerId: String,
        producerAction: DomainDangerAction?,
    ): GuidanceSpec = when {
        dangerId.contains("notif-burst") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_notif_burst",
            primaryAction = DangerAction.DISABLE_NOTIFICATIONS,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.NOTIFICATION_SETTINGS,
        )
        dangerId.contains("frequent-wakeups") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_wakeups",
            primaryAction = DangerAction.RESTRICT_BACKGROUND,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )
        dangerId.contains("permission-change-activity") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_permission_change",
            primaryAction = DangerAction.DISABLE_APP,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.APP_PERMISSIONS,
        )
        dangerId.startsWith("doh-") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_doh",
            primaryAction = DangerAction.DISABLE_APP,
            secondaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.APP_DETAILS,
        )
        dangerId.contains("active-before-first-open") ||
            dangerId.contains("bg-active-unused") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_bg_active_unused",
            primaryAction = DangerAction.RESTRICT_DATA,
            secondaryAction = DangerAction.DISABLE_APP,
        )
        dangerId.contains("bg-upload-heavy") ||
            dangerId.contains("spike-vs-baseline") ||
            dangerId.startsWith("raredest-") ||
            dangerId.startsWith("oddhour-") -> GuidanceSpec(
            guidanceKey = "v21_guidance_behavior_bg_upload",
            primaryAction = DangerAction.RESTRICT_DATA,
            secondaryAction = DangerAction.DISABLE_APP,
        )
        // Unrecognized id: fall back to the producer's evidence-type action.
        else -> when (producerAction) {
            DomainDangerAction.RESTRICT_BG_DATA -> GuidanceSpec(
                guidanceKey = "v21_guidance_behavior_bg_upload",
                primaryAction = DangerAction.RESTRICT_DATA,
                secondaryAction = DangerAction.DISABLE_APP,
            )
            DomainDangerAction.DISABLE_BG_BATTERY -> GuidanceSpec(
                guidanceKey = "v21_guidance_behavior_wakeups",
                primaryAction = DangerAction.RESTRICT_BACKGROUND,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
            DomainDangerAction.DISABLE_NOTIFICATIONS -> GuidanceSpec(
                guidanceKey = "v21_guidance_behavior_notif_burst",
                primaryAction = DangerAction.DISABLE_NOTIFICATIONS,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.NOTIFICATION_SETTINGS,
            )
            else -> GuidanceSpec(
                guidanceKey = "v21_guidance_behavior_generic",
                primaryAction = DangerAction.DISABLE_APP,
                secondaryAction = DangerAction.OPEN_SETTINGS,
                settingsTarget = DangerSettingsTarget.APP_DETAILS,
            )
        }
    }

    /**
     * DEVICE_POSTURE: no direct one-tap fix exists for device settings, so
     * the primary action opens the exact settings screen and the guidance
     * carries the manual steps ([GuidanceSpec.manualSteps] = true).
     * Sub-case is the danger id from ScanThresholds.postureDangers.
     */
    private fun postureSpec(dangerId: String): GuidanceSpec = when (dangerId) {
        "posture-adb" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_adb",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.DEVELOPER_OPTIONS,
            manualSteps = true,
        )
        "posture-patch" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_patch",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.SYSTEM_UPDATE,
            manualSteps = true,
        )
        "posture-testkeys" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_testkeys",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.ABOUT_PHONE,
            manualSteps = true,
        )
        "posture-proxy" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_proxy",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.WIFI,
            manualSteps = true,
        )
        "posture-other-vpn" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_other_vpn",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.VPN,
            manualSteps = true,
        )
        "posture-dns-off" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_dns_off",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.NETWORK,
            manualSteps = true,
        )
        "posture-screen-lock" -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_screen_lock",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.SECURITY,
            manualSteps = true,
        )
        "vpn-wrong-country" -> GuidanceSpec(
            guidanceKey = "v21_guidance_vpn_wrong_country",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.VPN,
            manualSteps = true,
        )
        // Protection-database failure (v2.1.2): the database could
        // not be verified and automatic repair failed. The primary
        // action retries the database update now.
        "posture-db-unverified" -> GuidanceSpec(
            guidanceKey = "v21_guidance_db_unverified",
            primaryAction = DangerAction.RETRY_DB_UPDATE,
            manualSteps = false,
        )
        else -> GuidanceSpec(
            guidanceKey = "v21_guidance_posture_generic",
            primaryAction = DangerAction.OPEN_SETTINGS,
            settingsTarget = DangerSettingsTarget.NETWORK,
            manualSteps = true,
        )
    }

    /**
     * Additional detail-sheet actions beyond primary/secondary
     * (v2.1.3, Jit): real containment/alternative rungs only,
     * chosen by category and what can actually work for this app.
     *
     *  - MALWARE containment: block the malicious destination
     *    (when one is recorded and not already blocked), turn off
     *    background data, disable the app (Shizuku, or system
     *    apps via App info), uninstall (user apps only).
     *  - Permission warnings: remove permissions → background
     *    data off → disable where changeable → uninstall (user
     *    apps). Accessibility/device-admin fixes stay on their
     *    exact settings screens (primary); the ladder adds the
     *    containment rungs around them.
     *  - Network/behavior warnings: block destination when one is
     *    recorded, then the same containment rungs.
     *
     * The primary/secondary actions are filtered out, so the
     * sheet never shows the same action twice. Device-posture
     * findings have no app to act on and get none.
     */
    fun additionalActionsFor(
        kind: DangerKind,
        dangerId: String,
        category: ThreatCategory,
        isSystemApp: Boolean,
        shizukuConnected: Boolean,
        hasRemovablePermissions: Boolean,
        hasDestination: Boolean,
        primary: DangerAction,
        secondary: DangerAction?,
        /**
         * v2.1.4: when present, the ladder is the availability
         * order (best first) — an action that cannot be taken
         * for this app never renders.
         */
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability? = null,
        severity: DangerSeverity = DangerSeverity.MEDIUM,
        permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo? = null,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
            com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    ): List<DangerAction> {
        if (kind == DangerKind.DEVICE_POSTURE) return emptyList()
        if (availability != null) {
            return orderedOptions(
                kind, dangerId, severity, availability, permissionRisk, systemClass,
            )
                .map { uiActionFor(it).first }
                .filter { it != primary && it != secondary && it != DangerAction.NONE }
                .distinct()
        }
        val canDisable = shizukuConnected || isSystemApp
        val canUninstall = !isSystemApp
        val destinationBlockable = hasDestination &&
            !dangerId.startsWith("feedmatch-blocked-")
        val ladder = mutableListOf<DangerAction>()
        when {
            category == ThreatCategory.MALWARE -> {
                if (destinationBlockable) ladder += DangerAction.BLOCK_DESTINATION
                ladder += DangerAction.RESTRICT_DATA
                if (canDisable) ladder += DangerAction.DISABLE_APP
                if (canUninstall) ladder += DangerAction.UNINSTALL
            }
            kind == DangerKind.SENSITIVE_COMBO ||
                kind == DangerKind.ACCESSIBILITY_ACTIVE ||
                kind == DangerKind.DEVICE_ADMIN_ACTIVE -> {
                if (kind == DangerKind.SENSITIVE_COMBO || hasRemovablePermissions) {
                    ladder += DangerAction.REMOVE_PERMISSION
                }
                ladder += DangerAction.RESTRICT_DATA
                if (canDisable) ladder += DangerAction.DISABLE_APP
                if (canUninstall) ladder += DangerAction.UNINSTALL
            }
            kind == DangerKind.FLAGGED_COUNTRY ||
                kind == DangerKind.NETWORK_THREAT_FEED ||
                kind == DangerKind.BEHAVIOR_ANOMALY -> {
                if (destinationBlockable) ladder += DangerAction.BLOCK_DESTINATION
                if (hasRemovablePermissions) ladder += DangerAction.REMOVE_PERMISSION
                ladder += DangerAction.RESTRICT_DATA
                if (canDisable) ladder += DangerAction.DISABLE_APP
                if (canUninstall) ladder += DangerAction.UNINSTALL
            }
            else -> {
                if (hasRemovablePermissions) ladder += DangerAction.REMOVE_PERMISSION
                if (canDisable) ladder += DangerAction.DISABLE_APP
                if (canUninstall) ladder += DangerAction.UNINSTALL
            }
        }
        return ladder
            .filter { it != primary && it != secondary && it != DangerAction.NONE }
            // Seam #6: stamped verdict filters the legacy ladder.
            .filter { permissionRisk == null || isStampedActionAllowed(it, permissionRisk) }
            .distinct()
    }

    /**
     * Canonical enumeration of every spec the registry can produce (all
     * kinds × severities × sub-case ids × system flag). The coverage test
     * asserts guidance/action validity and EN/BN key parity over this set.
     */
    fun everySpec(): List<GuidanceSpec> {
        val specs = mutableListOf<GuidanceSpec>()
        val severities = DangerSeverity.entries
        for (kind in DangerKind.entries) {
            for (severity in severities) {
                for (isSystem in listOf(false, true)) {
                    specs += specFor(kind, sampleIdFor(kind), severity, null, isSystem)
                }
            }
        }
        // Sub-case ids that select different guidance/actions.
        val subCaseIds = listOf(
            "posture-adb", "posture-patch", "posture-testkeys", "posture-proxy",
            "posture-other-vpn", "posture-dns-off", "posture-screen-lock",
            "vpn-wrong-country", "posture-unknown", "posture-db-unverified",
            "behavior-bg-active-unused-com.example.app",
            "behavior-bg-upload-heavy-com.example.app",
            "behavior-spike-vs-baseline-com.example.app",
            "behavior-active-before-first-open-com.example.app",
            "behavior-frequent-wakeups-com.example.app",
            "behavior-notif-burst-com.example.app",
            "behavior-permission-change-activity-com.example.app",
            "behavior-excess-bg-battery-est-com.example.app",
            "raredest-com.example.app", "doh-com.example.app", "oddhour-com.example.app",
            "behavior-unknown-rule-com.example.app",
            // Audit G1/G6 sub-cases.
            "certdrift-com.example.app", "threat-com.example.app",
            "debuggable-com.example.app", "exported-com.example.app",
            "oldsdk-com.example.app",
            // Trusted-apps rule (v2.1.2): impostor sub-case.
            "spoof-com.example.app",
            "feedmatch-spy-com.example.app", "feedmatch-blocked-com.example.app",
            "banking-com.example.app",
        )
        for (id in subCaseIds) {
            val kind = when {
                id.startsWith("posture-") || id == "vpn-wrong-country" -> DangerKind.DEVICE_POSTURE
                id.contains("excess-bg-battery-est") -> DangerKind.EXCESS_BG_BATTERY
                id.startsWith("certdrift-") || id.startsWith("threat-") ||
                    id.startsWith("debuggable-") || id.startsWith("exported-") ||
                    id.startsWith("oldsdk-") || id.startsWith("spoof-") ->
                    DangerKind.SIDELOADED_RISK
                id.startsWith("feedmatch-") || id.startsWith("banking-") ->
                    DangerKind.NETWORK_THREAT_FEED
                else -> DangerKind.BEHAVIOR_ANOMALY
            }
            specs += specFor(kind, id, DangerSeverity.MEDIUM, null, isSystemApp = false)
        }
        // v2.1.2 OEM variants (calm warnings + OEM malware path).
        val oemKinds = listOf(
            DangerKind.FLAGGED_COUNTRY, DangerKind.SENSITIVE_COMBO,
            DangerKind.EXCESS_BG_DATA, DangerKind.EXCESS_BG_BATTERY,
            DangerKind.EXCESS_NOTIFICATIONS, DangerKind.BEHAVIOR_ANOMALY,
            DangerKind.NETWORK_THREAT_FEED, DangerKind.OFFLINE_MALWARE,
            DangerKind.KNOWN_SPYWARE, DangerKind.KNOWN_STALKERWARE,
            DangerKind.ACCESSIBILITY_ACTIVE, DangerKind.DEVICE_ADMIN_ACTIVE,
        )
        for (kind in oemKinds) {
            for (severity in severities) {
                for (removable in listOf(false, true)) {
                    specs += specFor(
                        kind, sampleIdFor(kind), severity, null,
                        isSystemApp = true,
                        systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
                        hasRemovablePermissions = removable,
                    )
                }
            }
        }
        // Producer-action fallbacks for unrecognized behavior ids.
        for (producerAction in DomainDangerAction.entries) {
            specs += specFor(
                DangerKind.BEHAVIOR_ANOMALY,
                "behavior-unknown-rule-com.example.app",
                DangerSeverity.MEDIUM,
                producerAction,
                isSystemApp = false,
            )
        }
        return specs.distinct()
    }

    /** Every guidance string key the registry can reference. */
    fun everyGuidanceKey(): Set<String> = everySpec().map { it.guidanceKey }.toSet()

    private fun sampleIdFor(kind: DangerKind): String = when (kind) {
        DangerKind.FLAGGED_COUNTRY -> "flagged-com.example.app"
        DangerKind.SENSITIVE_COMBO -> "combo-com.example.app"
        DangerKind.HIDDEN_APP -> "hidden-com.example.app"
        DangerKind.EXCESS_NOTIFICATIONS -> "notif-com.example.app"
        DangerKind.EXCESS_BG_DATA -> "bgdata-com.example.app"
        DangerKind.EXCESS_BG_BATTERY -> "bgbattery-com.example.app"
        DangerKind.SIDELOADED_RISK -> "sideload-com.example.app"
        DangerKind.ACCESSIBILITY_ACTIVE -> "accessibility-com.example.app"
        DangerKind.DEVICE_ADMIN_ACTIVE -> "device-admin-com.example.app"
        DangerKind.DEVICE_POSTURE -> "posture-adb"
        DangerKind.BEHAVIOR_ANOMALY -> "behavior-bg-upload-heavy-com.example.app"
        DangerKind.NETWORK_THREAT_FEED -> "feedmatch-com.example.app"
        DangerKind.OFFLINE_MALWARE -> "offline-com.example.app"
        DangerKind.KNOWN_SPYWARE -> "spyware-com.example.app"
        DangerKind.KNOWN_STALKERWARE -> "stalkerware-com.example.app"
    }
}
