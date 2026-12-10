package com.appcontrol.pro.v2.platform

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.PrivilegedGateway
import com.appcontrol.pro.v2.data.SystemClock
import com.appcontrol.pro.v2.data.db.RemovalStore
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.OpResult

/**
 * Executes [DangerAction]s from the UI and Smart Run auto-removal
 * (feasibility-android.md §8).
 *
 * Auto-removal policy: ONLY CRITICAL dangers, automatic step =
 * `pm disable-user` (fully reversible) for every app, plus a removal
 * record offering one-tap full uninstall. When disabling fails (device
 * admin, OEM non-disableable package), the starvation fallback contains
 * the app instead: battery DISABLE + metered bg-data restrict +
 * notifications OFF + force-stop, reported honestly as "contained".
 *
 * Protected packages are never auto-removed: core system set, role
 * holders (home/dialer/SMS/IME), UID < 10000, Shizuku, Amar itself.
 */
class RemovalActions(
    private val gateway: PrivilegedGateway,
    private val removalStore: RemovalStore,
    private val signalsProvider: AppSignalsProvider?,
    private val clock: Clock = SystemClock,
) {

    /** Outcome of executing one danger action. */
    sealed interface ActionOutcome {
        data class Done(val message: String) : ActionOutcome
        data class Failed(val reason: String) : ActionOutcome
        data object Unverified : ActionOutcome

        /** The UI must launch [intent] (system settings screen). */
        data class NeedsIntent(val intent: Intent) : ActionOutcome
    }

    /** Executes [danger]'s suggested action. Never throws. */
    suspend fun execute(danger: Danger): ActionOutcome {
        val app = danger.app ?: return ActionOutcome.NeedsIntent(settingsIntentFor(null))
        val action = danger.action ?: return ActionOutcome.Done("No action needed")
        return runCatching {
            when (action) {
                DangerAction.DISABLE_NOTIFICATIONS ->
                    gateway.setNotifications(app.packageName, enabled = false).toOutcome("Notifications off for ${app.label}")
                DangerAction.RESTRICT_BG_DATA ->
                    gateway.setBgDataRestricted(app.uid, restricted = true).toOutcome("Background data restricted for ${app.label}")
                DangerAction.DISABLE_BG_BATTERY ->
                    gateway.setBatteryMode(app.packageName, BatteryMode.DISABLE).toOutcome("Background running disabled for ${app.label}")
                DangerAction.DISABLE_APP -> disableWithRecord(danger, auto = false)
                DangerAction.UNINSTALL_APP -> uninstallWithRecord(danger)
                DangerAction.OPEN_SETTINGS -> ActionOutcome.NeedsIntent(settingsIntentFor(app.packageName))
                // OEM permission removal is a user-tap action (dashboard
                // executes it via the extended gateway with readback);
                // the removal pipeline never revokes silently.
                DangerAction.REVOKE_PERMISSIONS -> ActionOutcome.NeedsIntent(
                    com.appcontrol.pro.v2.data.Tier0Actions.appPermissionsIntent(app.packageName),
                )
                // Per-app network toggles are a guided action: the
                // exact network-management page for this app.
                DangerAction.TURN_OFF_DATA_NETWORK, DangerAction.TURN_OFF_WIFI ->
                    ActionOutcome.NeedsIntent(
                        com.appcontrol.pro.v2.data.Tier0Actions.dataSettingsIntent(app.packageName),
                    )
            }
        }.getOrElse { ActionOutcome.Failed(it.message ?: "Action failed") }
    }

    /** Disables the app and writes a removal record (reversible). */
    suspend fun disableWithRecord(danger: Danger, auto: Boolean): ActionOutcome {
        val app = danger.app ?: return ActionOutcome.Failed("No app attached to this danger")
        val result = gateway.disableApp(app.packageName)
        return when (result) {
            is OpResult.Success -> {
                removalStore.record(
                    packageName = app.packageName,
                    label = app.label,
                    kind = KIND_DISABLED,
                    detail = "${if (auto) "Auto-removed" else "Disabled"}: ${danger.title}. ${danger.evidence}",
                    removedAtMs = clock.nowMs(),
                )
                ActionOutcome.Done("${app.label} disabled (reversible)")
            }
            is OpResult.Failed -> ActionOutcome.Failed(result.reason)
            OpResult.Unverified -> ActionOutcome.Unverified
        }
    }

    /** Full uninstall (keeps data with -k at the gateway layer) + record. */
    suspend fun uninstallWithRecord(danger: Danger): ActionOutcome {
        val app = danger.app ?: return ActionOutcome.Failed("No app attached to this danger")
        val result = gateway.uninstallApp(app.packageName)
        return when (result) {
            is OpResult.Success -> {
                removalStore.record(
                    packageName = app.packageName,
                    label = app.label,
                    kind = KIND_UNINSTALLED,
                    detail = "Uninstalled: ${danger.title}. ${danger.evidence}",
                    removedAtMs = clock.nowMs(),
                )
                ActionOutcome.Done("${app.label} uninstalled")
            }
            is OpResult.Failed -> ActionOutcome.Failed(result.reason)
            OpResult.Unverified -> ActionOutcome.Unverified
        }
    }

    /** Re-enables a previously disabled app and marks its records reversed. */
    suspend fun undoRemoval(packageName: String): ActionOutcome {
        val result = gateway.enableApp(packageName)
        return when (result) {
            is OpResult.Success -> {
                removalStore.markReversed(packageName)
                ActionOutcome.Done("$packageName restored")
            }
            is OpResult.Failed -> ActionOutcome.Failed(result.reason)
            OpResult.Unverified -> ActionOutcome.Unverified
        }
    }

    // -----------------------------------------------------------------------
    // Auto-removal (Smart Run)
    // -----------------------------------------------------------------------

    /** One auto-removal attempt result, for notifications + history. */
    data class AutoRemovalResult(
        val danger: Danger,
        val outcome: String, // DISABLED, CONTAINED, FAILED, SKIPPED
        val detail: String,
        val removalId: Long?,
    )

    /**
     * Auto-removes every eligible CRITICAL danger in [dangers].
     * Eligibility is decided by [isAutoRemovalEligible] with live role
     * data from the signals provider when available.
     */
    suspend fun autoRemoveCritical(dangers: List<Danger>): List<AutoRemovalResult> {
        val critical = dangers.filter { it.severity == DangerSeverity.CRITICAL && it.app != null }
        if (critical.isEmpty()) return emptyList()
        val rolePkgs = resolveRolePackages(critical.mapNotNull { it.app })
        val results = mutableListOf<AutoRemovalResult>()
        for (danger in critical) {
            val app = danger.app ?: continue
            if (!isAutoRemovalEligible(danger, rolePkgs)) {
                results += AutoRemovalResult(
                    danger, KIND_SKIPPED,
                    "Protected package — auto-removal skipped; review manually.",
                    null,
                )
                continue
            }
            results += autoRemoveOne(danger)
        }
        return results
    }

    private suspend fun autoRemoveOne(danger: Danger): AutoRemovalResult {
        val app = danger.app!!
        // Tier-0 honesty: without Shizuku nothing can be disabled silently.
        // Record a removal request and let the notification offer the system
        // uninstall confirmation instead of pretending removal happened.
        val shizukuReady = runCatching {
            gateway.status.value is com.appcontrol.pro.privileged.ShizukuStatus.Connected
        }.getOrDefault(false)
        if (!shizukuReady) {
            val id = removalStore.record(
                packageName = app.packageName,
                label = app.label,
                kind = KIND_NEEDS_CONFIRMATION,
                detail = "Auto-removal needs your confirmation (Shizuku is not connected): " +
                    "${danger.title}. Tap Uninstall in the notification to remove ${app.label}.",
                removedAtMs = clock.nowMs(),
            )
            return AutoRemovalResult(
                danger, KIND_NEEDS_CONFIRMATION,
                "Removal needs your confirmation: ${app.label}", id,
            )
        }
        val disableResult = runCatching { gateway.disableApp(app.packageName) }
            .getOrElse { OpResult.Failed(it.message ?: "disable failed") }
        if (disableResult is OpResult.Success) {
            val id = removalStore.record(
                packageName = app.packageName,
                label = app.label,
                kind = KIND_DISABLED,
                detail = "Auto-removed (critical): ${danger.title}. ${danger.evidence} " +
                    "The app is disabled, not deleted — undo restores it instantly.",
                removedAtMs = clock.nowMs(),
            )
            return AutoRemovalResult(danger, KIND_DISABLED, "Disabled ${app.label}", id)
        }
        // Starvation fallback: contain the app when it cannot be disabled.
        val failureReason = (disableResult as? OpResult.Failed)?.reason ?: "disable unverified"
        val steps = mutableListOf<String>()
        val battery = runCatching { gateway.setBatteryMode(app.packageName, BatteryMode.DISABLE) }.getOrNull()
        steps += "battery-disable: ${describe(battery)}"
        val data = runCatching { gateway.setBgDataRestricted(app.uid, restricted = true) }.getOrNull()
        steps += "bg-data restrict: ${describe(data)}"
        val notif = runCatching { gateway.setNotifications(app.packageName, enabled = false) }.getOrNull()
        steps += "notifications off: ${describe(notif)}"
        val stop = runCatching { gateway.forceStop(app.packageName) }.getOrNull()
        steps += "force-stop: ${describe(stop)}"
        val contained = listOf(battery, data, notif).any { it is OpResult.Success }
        val kind = if (contained) KIND_CONTAINED else KIND_FAILED
        val id = removalStore.record(
            packageName = app.packageName,
            label = app.label,
            kind = kind,
            detail = "Could not disable (${failureReason}). " +
                if (contained) {
                    "Contained instead: background running disabled, metered background data " +
                        "restricted, notifications off, app force-stopped. Steps: ${steps.joinToString("; ")}"
                } else {
                    "Containment also failed. Steps: ${steps.joinToString("; ")}"
                },
            removedAtMs = clock.nowMs(),
        )
        return AutoRemovalResult(
            danger, kind,
            if (contained) "Contained ${app.label} (could not disable: $failureReason)"
            else "Failed to remove ${app.label}: $failureReason",
            id,
        )
    }

    private fun describe(result: OpResult?): String = when (result) {
        is OpResult.Success -> "ok"
        is OpResult.Failed -> "failed (${result.reason})"
        OpResult.Unverified -> "unverified"
        null -> "error"
    }

    private suspend fun resolveRolePackages(apps: List<com.appcontrol.pro.v2.domain.AppRef>): Set<String> {
        val provider = signalsProvider ?: return emptySet()
        val signals = runCatching { provider.signalsFor(apps) }.getOrDefault(emptyMap())
        return signals.values
            .filter { it.isDefaultSms || it.isDefaultDialer || it.isDefaultLauncher || it.isActiveIme }
            .map { it.packageName }
            .toSet()
    }

    private fun OpResult.toOutcome(successMessage: String): ActionOutcome = when (this) {
        is OpResult.Success -> ActionOutcome.Done(successMessage)
        is OpResult.Failed -> ActionOutcome.Failed(reason)
        OpResult.Unverified -> ActionOutcome.Unverified
    }

    companion object {
        const val KIND_DISABLED = "DISABLED"
        const val KIND_CONTAINED = "CONTAINED"
        const val KIND_UNINSTALLED = "UNINSTALLED"
        const val KIND_FAILED = "FAILED"
        const val KIND_SKIPPED = "SKIPPED"
        const val KIND_NEEDS_CONFIRMATION = "NEEDS_CONFIRMATION"

        /** Core packages that must never be auto-removed (feasibility §4/§8). */
        val PROTECTED_PACKAGES: Set<String> = setOf(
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
            "com.google.android.gms",
            "com.android.vending",
            "moe.shizuku.privileged.api",
            "com.appcontrol.pro",
        )

        const val MIN_AUTO_REMOVAL_UID = 10_000

        /**
         * Auto-removal eligibility (pure, unit-tested): CRITICAL severity
         * only, app attached, UID ≥ 10000, not a protected package, not a
         * current role holder (home/dialer/SMS/IME).
         */
        fun isAutoRemovalEligible(danger: Danger, rolePackages: Set<String> = emptySet()): Boolean {
            if (danger.severity != DangerSeverity.CRITICAL) return false
            val app = danger.app ?: return false
            if (app.uid < MIN_AUTO_REMOVAL_UID) return false
            if (app.packageName in PROTECTED_PACKAGES) return false
            if (app.packageName in rolePackages) return false
            return true
        }

        /**
         * Settings intent for a danger action: the exact App
         * info page for an app danger; Security settings (the
         * closest exact page for device-wide dangers) when no
         * app is attached. Settings home is never used
         * (Worker M).
         */
        fun settingsIntentFor(packageName: String?): Intent {
            return if (packageName == null) {
                com.appcontrol.pro.v2.data.SettingsDeepLinks.firstIntent(
                    com.appcontrol.pro.v2.data.DeepLinkTarget.SECURITY,
                )
            } else {
                com.appcontrol.pro.v2.data.SettingsDeepLinks.firstIntent(
                    com.appcontrol.pro.v2.data.DeepLinkTarget.APP_DETAILS,
                    packageName,
                )
            }
        }

        /** Device-admin list intent (for admin apps that resist disable). */
        fun deviceAdminIntent(): Intent =
            com.appcontrol.pro.v2.data.SettingsDeepLinks.firstIntent(
                com.appcontrol.pro.v2.data.DeepLinkTarget.SPECIAL_DEVICE_ADMIN,
            )

        /**
         * Handles Smart Run notification deep links delivered to MainActivity:
         * `uninstall_fully` and `undo_removal` extras. Returns a human
         * result message, or null when the intent carries no removal action.
         * The UI layer calls this from onCreate/onNewIntent.
         */
        suspend fun handleDeepLink(
            intent: Intent?,
            removalActions: RemovalActions,
            labelOf: suspend (String) -> String,
        ): String? {
            if (intent == null) return null
            val action = intent.getStringExtra(EXTRA_SMART_RUN_ACTION) ?: return null
            val pkg = intent.getStringExtra(EXTRA_PACKAGE) ?: return null
            return when (action) {
                ACTION_UNINSTALL_FULLY -> {
                    val label = runCatching { labelOf(pkg) }.getOrDefault(pkg)
                    val danger = Danger(
                        id = "deeplink-uninstall-$pkg",
                        app = com.appcontrol.pro.v2.domain.AppRef(
                            packageName = pkg, label = label, uid = -1, isSystem = false,
                            versionCode = 0, installer = null, firstInstallMs = 0,
                            lastUpdateMs = 0, hasLauncher = true,
                        ),
                        kind = com.appcontrol.pro.v2.domain.DangerKind.OFFLINE_MALWARE,
                        severity = DangerSeverity.CRITICAL,
                        title = "Full uninstall from Smart Run",
                        reason = "You chose to fully uninstall this app from the removal notification.",
                        evidence = "Removal deep link",
                        action = DangerAction.UNINSTALL_APP,
                    )
                    when (val outcome = removalActions.uninstallWithRecord(danger)) {
                        is ActionOutcome.Done -> outcome.message
                        is ActionOutcome.Failed -> "Uninstall failed: ${outcome.reason}"
                        ActionOutcome.Unverified -> "Uninstall sent, but could not be verified"
                        is ActionOutcome.NeedsIntent -> null
                    }
                }
                ACTION_UNDO_REMOVAL -> {
                    when (val outcome = removalActions.undoRemoval(pkg)) {
                        is ActionOutcome.Done -> outcome.message
                        is ActionOutcome.Failed -> "Restore failed: ${outcome.reason}"
                        ActionOutcome.Unverified -> "Restore sent, but could not be verified"
                        is ActionOutcome.NeedsIntent -> null
                    }
                }
                else -> null
            }
        }

        const val EXTRA_SMART_RUN_ACTION = "com.appcontrol.pro.extra.SMART_RUN_ACTION"
        const val EXTRA_PACKAGE = "com.appcontrol.pro.extra.PACKAGE"
        const val EXTRA_OPEN_DANGERS = "com.appcontrol.pro.extra.OPEN_DANGERS"
        const val ACTION_UNINSTALL_FULLY = "uninstall_fully"
        const val ACTION_UNDO_REMOVAL = "undo_removal"

        /** Builds the MainActivity deep-link intent used by notifications. */
        fun mainActivityIntent(
            context: Context,
            smartRunAction: String? = null,
            packageName: String? = null,
            openDangers: Boolean = false,
        ): Intent {
            val intent = Intent(context, com.appcontrol.pro.MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                if (smartRunAction != null) putExtra(EXTRA_SMART_RUN_ACTION, smartRunAction)
                if (packageName != null) putExtra(EXTRA_PACKAGE, packageName)
                if (openDangers) putExtra(EXTRA_OPEN_DANGERS, true)
            }
            return intent
        }
    }
}
