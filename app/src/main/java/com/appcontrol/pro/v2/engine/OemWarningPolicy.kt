package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import com.appcontrol.pro.v2.domain.SystemAppClass
import java.time.Instant
import java.time.ZoneId

/**
 * OEM preinstalled-app warning policy (v2.1.2, Jit 8 Dec 2026
 * 01:28). OEM apps (Vivo & co.) are monitored like user apps, but
 * every warning must be calm (WARNING category) and actionable:
 *
 *  - Triggers: repeated flagged-country / DB-listed connections,
 *    repeated/excessive background activity, excessive sensitive
 *    permissions.
 *  - Action path: FIRST remove the sensitive permission(s)
 *    (Shizuku one-tap revoke with readback, else the exact
 *    Permissions settings page); when the permission cannot be
 *    removed, turn off background data (Shizuku netpolicy, else
 *    App info → Mobile data & Wi-Fi).
 *  - Actionability gate: a warning with no effective action is
 *    not listed at all (same honesty rule as core system apps).
 *  - A malware database match is never a warning: it stays in the
 *    MALWARE category ([ThreatCategoryClassifier]) with Disable
 *    (Shizuku, when changeable) / network-block actions and no
 *    fake Uninstall.
 *  - A verified trusted app keeps its permission exemption
 *    (trusted-apps worker owns the list; this policy only consumes
 *    the [OemInputs.trustedPermissionExempt] verdict). OEM bloat
 *    is not trusted by default; the malware exception is absolute.
 *
 * "Regularly" (flagged-country): within a 7-day window, at least
 * [MIN_FLAGGED_SESSIONS] distinct destination sessions OR activity
 * on at least [MIN_FLAGGED_DAYS] distinct days. Flow rows merge
 * repeat connections to one destination, so a session is one
 * destination flow row active in the window and distinct days are
 * the union of the rows' first..last spans clamped to the window
 * (documented approximation, same as the odd-hour rule). A single
 * stray connection never warns.
 *
 * Pure: no Android, no I/O, fully unit-tested.
 */
object OemWarningPolicy {

    /** Flagged-country look-back window for the "regularly" test. */
    const val FLAGGED_WINDOW_MS: Long = 7L * 24 * 60 * 60 * 1000

    /** Distinct destination sessions in the window that count as "regularly". */
    const val MIN_FLAGGED_SESSIONS = 3

    /** Distinct active days in the window that count as "regularly". */
    const val MIN_FLAGGED_DAYS = 2

    /** Granted sensitive permissions at/above this count as "excessive" on their own. */
    const val EXCESSIVE_SENSITIVE_COUNT = 3

    /** What the OEM warning is about — drives wording and the primary action. */
    enum class OemDriver { NETWORK, PERMISSIONS, BACKGROUND, MALWARE }

    /** The one primary action an OEM warning card offers. */
    enum class OemPrimaryAction {
        REMOVE_PERMISSION,
        TURN_OFF_BG_DATA,
        TURN_OFF_DATA_NETWORK,
        TURN_OFF_WIFI,
        DISABLE_APP,
        NONE,
    }

    /**
     * Which fixes can actually work for one OEM app right now.
     * Computed from signals (pure defaults) and refined by the
     * engine with live reads (e.g. background data already off).
     */
    data class OemActionability(
        /** Granted sensitive permissions that can be revoked. */
        val removableSensitivePermissions: Set<String> = emptySet(),
        /** Background-data restriction can take effect (app uid + INTERNET + not persistent). */
        val canRestrictBgData: Boolean = false,
        /** Background data is already restricted — the bg-data fix would change nothing. */
        val bgDataAlreadyRestricted: Boolean = false,
        /** `pm disable-user` can stop the app (not persistent, not a default-role holder). */
        val canDisableApp: Boolean = false,
        /** Battery background restriction can take effect. */
        val canRestrictBattery: Boolean = true,
        /** Notification switch can take effect. */
        val canDisableNotifications: Boolean = true,
    ) {
        /** Effective background-data fix (possible and not already done). */
        val bgDataActionEffective: Boolean
            get() = canRestrictBgData && !bgDataAlreadyRestricted

        val permissionActionEffective: Boolean
            get() = removableSensitivePermissions.isNotEmpty()

        /** Any effective fix for a warning driven by [driver]. */
        fun hasEffectiveAction(driver: OemDriver): Boolean = when (driver) {
            // v2.1.3 action ladder (Jit): remove permission →
            // background data off → disable where changeable. A
            // warning is listed only when at least one rung works.
            OemDriver.PERMISSIONS ->
                permissionActionEffective || bgDataActionEffective || canDisableApp
            OemDriver.NETWORK ->
                bgDataActionEffective || permissionActionEffective || canDisableApp
            OemDriver.BACKGROUND ->
                bgDataActionEffective || canRestrictBattery || canDisableNotifications
            OemDriver.MALWARE ->
                canDisableApp || bgDataActionEffective
        }
    }

    /** Aggregated flagged-country evidence for one app (7-day window). */
    data class OemNetworkEvidence(
        val countries: Set<String>,
        val destinations: List<String>,
        /** Distinct destination flow rows active in the window. */
        val sessions: Int,
        /** Distinct active days in the window (span union, capped at 7). */
        val distinctDays: Int,
        val totalBytes: Long,
    ) {
        /** The "regularly" test: repeated sessions or repeated days. */
        val isRegular: Boolean
            get() = sessions >= MIN_FLAGGED_SESSIONS || distinctDays >= MIN_FLAGGED_DAYS

        companion object {
            /**
             * Builds evidence from [flows] (the app's flagged-country
             * flows). Rows outside the 7-day window are ignored.
             */
            fun fromFlows(
                flows: List<FlowRecord>,
                nowMs: Long,
                zone: ZoneId = ZoneId.systemDefault(),
            ): OemNetworkEvidence {
                val windowStart = nowMs - FLAGGED_WINDOW_MS
                val active = flows.filter { it.lastSeenMs >= windowStart }
                val days = mutableSetOf<java.time.LocalDate>()
                for (flow in active) {
                    val from = Instant.ofEpochMilli(maxOf(flow.firstSeenMs, windowStart))
                        .atZone(zone).toLocalDate()
                    val to = Instant.ofEpochMilli(minOf(flow.lastSeenMs, nowMs))
                        .atZone(zone).toLocalDate()
                    var day = from
                    // Spans are short (7-day window); cap the walk defensively.
                    var guard = 0
                    while (!day.isAfter(to) && guard < 8) {
                        days += day
                        day = day.plusDays(1)
                        guard++
                    }
                }
                return OemNetworkEvidence(
                    countries = active.mapNotNull { it.country?.uppercase() }.toSet(),
                    destinations = active.map { it.host ?: it.ip }.distinct(),
                    sessions = active.size,
                    distinctDays = days.size,
                    totalBytes = active.sumOf { it.txBytes + it.rxBytes },
                )
            }
        }
    }

    /** Inputs for one OEM app's warning decisions. */
    data class OemInputs(
        val app: AppRef,
        val signals: AppSignals?,
        val actionability: OemActionability,
        /** Flagged-country evidence; null when tracking has no data for the app. */
        val network: OemNetworkEvidence? = null,
        /**
         * Verified-trusted permission exemption (trusted-apps worker
         * verdict; false until that list verifies this app).
         */
        val trustedPermissionExempt: Boolean = false,
        /**
         * v2.1.4: the app's honest action set (real changeability
         * per permission + containment availability). When present
         * it is the listing gate; null derives it from signals.
         */
        val availability: AppActionAvailability? = null,
        /** Permissions driving the permission finding (assessment-flagged). */
        val flaggedPermissions: Set<String> = emptySet(),
        /**
         * True when [flaggedPermissions] came from a real
         * purpose assessment (an empty set then honestly means
         * "nothing anomalous"). False = legacy/test callers
         * that supplied no assessment.
         */
        val assessmentSupplied: Boolean = false,
        /** A dangerous combination pattern fired for this app. */
        val hasComboHit: Boolean = false,
        /** An anomalous runtime permission drives the finding. */
        val hasAnomalousRuntime: Boolean = false,
        /** Device capabilities behind [availability] (derivation fallback). */
        val device: DeviceCapabilities = DeviceCapabilities.DEFAULT,
    ) {
        /** Availability, derived from signals when the engine did not supply it. */
        fun availabilityOrDerived(hasRecordedDestination: Boolean = false): AppActionAvailability =
            availability ?: ActionAvailabilityResolver.resolve(
                app = app,
                signals = signals,
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                device = device,
                bgDataAlreadyRestricted = actionability.bgDataAlreadyRestricted,
                hasRecordedDestination = hasRecordedDestination,
            )

        /**
         * Flagged permissions for the gate: engine-supplied, else
         * the danger's stamped targets + sensitive grants (legacy
         * and test callers).
         */
        fun flaggedOrDerived(danger: Danger): Set<String> = flaggedPermissions.ifEmpty {
            (danger.targetPermissions +
                signals?.grantedPermissions.orEmpty()
                    .intersect(ScanThresholds.SENSITIVE_PERMISSIONS) +
                signals?.let { SpecialAccess.effectiveOf(it) }.orEmpty()).toSet()
        }

        fun anomalousRuntimeOrDerived(danger: Danger): Boolean =
            hasAnomalousRuntime ||
                flaggedOrDerived(danger).any { !SpecialAccess.isSpecial(it) }
    }

    /** Outcome for one danger (or one generated warning). */
    sealed interface OemDecision {
        /** List this (possibly rewritten) danger. */
        data class List(val danger: Danger) : OemDecision

        /** Do not list; [reason] is for notes/tests, never shown as a threat. */
        data class Suppress(val reason: String) : OemDecision
    }

    // -----------------------------------------------------------------------
    // Actionability from signals (pure defaults)
    // -----------------------------------------------------------------------

    /**
     * Signal-derived actionability. Background-data control needs
     * an app uid (≥10000) and INTERNET access; disabling needs a
     * non-persistent app that is not a default-role holder
     * (disabling the default SMS/dialer/launcher/keyboard breaks
     * the phone). The engine refines [OemActionability.bgDataAlreadyRestricted]
     * with a live netpolicy read when Shizuku is connected.
     */
    fun actionabilityOf(app: AppRef, signals: AppSignals?): OemActionability {
        val granted = signals?.grantedPermissions.orEmpty()
        val persistent = signals?.isPersistent ?: false
        val roleHolder = signals?.let {
            it.isDefaultSms || it.isDefaultDialer || it.isDefaultLauncher || it.isActiveIme
        } ?: false
        return OemActionability(
            removableSensitivePermissions = PermissionRemovability.removableSensitiveOf(signals),
            canRestrictBgData = app.uid >= 10_000 && !persistent &&
                "android.permission.INTERNET" in granted,
            canDisableApp = app.uid >= 10_000 && !persistent && !roleHolder,
        )
    }

    // -----------------------------------------------------------------------
    // Primary-action choice
    // -----------------------------------------------------------------------

    /**
     * The card's one primary action. Permission-driven warnings
     * remove permissions first (background data when removal is
     * impossible); network-driven warnings turn off background
     * data first (permission removal stays the detail-sheet
     * secondary); malware disables when changeable, else blocks
     * its network path.
     */
    fun primaryAction(driver: OemDriver, actionability: OemActionability): OemPrimaryAction =
        when (driver) {
            OemDriver.PERMISSIONS -> when {
                actionability.permissionActionEffective -> OemPrimaryAction.REMOVE_PERMISSION
                actionability.bgDataActionEffective -> OemPrimaryAction.TURN_OFF_BG_DATA
                // Last rung (v2.1.3): permissions cannot be removed
                // and background data cannot be restricted, but the
                // app can be stopped entirely.
                actionability.canDisableApp -> OemPrimaryAction.DISABLE_APP
                else -> OemPrimaryAction.NONE
            }
            OemDriver.NETWORK -> when {
                actionability.bgDataActionEffective -> OemPrimaryAction.TURN_OFF_BG_DATA
                actionability.permissionActionEffective -> OemPrimaryAction.REMOVE_PERMISSION
                actionability.canDisableApp -> OemPrimaryAction.DISABLE_APP
                else -> OemPrimaryAction.NONE
            }
            OemDriver.BACKGROUND -> when {
                actionability.bgDataActionEffective -> OemPrimaryAction.TURN_OFF_BG_DATA
                actionability.canRestrictBattery -> OemPrimaryAction.TURN_OFF_BG_DATA
                actionability.canDisableNotifications -> OemPrimaryAction.TURN_OFF_BG_DATA
                else -> OemPrimaryAction.NONE
            }
            OemDriver.MALWARE -> when {
                actionability.canDisableApp -> OemPrimaryAction.DISABLE_APP
                actionability.bgDataActionEffective -> OemPrimaryAction.TURN_OFF_BG_DATA
                else -> OemPrimaryAction.NONE
            }
        }

    /** Domain action for a chosen primary action. */
    fun domainAction(primary: OemPrimaryAction): DangerAction? = when (primary) {
        OemPrimaryAction.REMOVE_PERMISSION -> DangerAction.REVOKE_PERMISSIONS
        OemPrimaryAction.TURN_OFF_BG_DATA -> DangerAction.RESTRICT_BG_DATA
        OemPrimaryAction.TURN_OFF_DATA_NETWORK -> DangerAction.TURN_OFF_DATA_NETWORK
        OemPrimaryAction.TURN_OFF_WIFI -> DangerAction.TURN_OFF_WIFI
        OemPrimaryAction.DISABLE_APP -> DangerAction.DISABLE_APP
        OemPrimaryAction.NONE -> null
    }

    /** Primary action for a chosen best [ActionOption] (v2.1.4). */
    fun primaryActionOf(best: ActionOption?): OemPrimaryAction = when (best?.kind) {
        ActionKind.REVOKE_RUNTIME_PERMISSION,
        ActionKind.SPECIAL_ACCESS_TOGGLE -> OemPrimaryAction.REMOVE_PERMISSION
        ActionKind.BACKGROUND_DATA_OFF -> OemPrimaryAction.TURN_OFF_BG_DATA
        ActionKind.DATA_NETWORK_OFF -> OemPrimaryAction.TURN_OFF_DATA_NETWORK
        ActionKind.WIFI_OFF -> OemPrimaryAction.TURN_OFF_WIFI
        ActionKind.DISABLE_APP -> OemPrimaryAction.DISABLE_APP
        // VPN block / uninstall / App info are detail-sheet
        // actions for OEM warnings, never the card primary.
        ActionKind.VPN_NETWORK_BLOCK,
        ActionKind.UNINSTALL_APP,
        ActionKind.OPEN_EXACT_SETTINGS,
        null -> OemPrimaryAction.NONE
    }

    /** Finding driver for the shared best-action selector. */
    fun findingDriverOf(driver: OemDriver): FindingDriver = when (driver) {
        OemDriver.PERMISSIONS -> FindingDriver.PERMISSIONS
        OemDriver.NETWORK -> FindingDriver.NETWORK
        OemDriver.BACKGROUND -> FindingDriver.BACKGROUND
        OemDriver.MALWARE -> FindingDriver.MALWARE
    }

    // -----------------------------------------------------------------------
    // Per-danger decisions
    // -----------------------------------------------------------------------

    /** Which OEM driver a danger belongs to (malware via the shared classifier). */
    fun driverOf(danger: Danger): OemDriver = when {
        ThreatCategoryClassifier.isMalware(danger) -> OemDriver.MALWARE
        danger.kind == DangerKind.FLAGGED_COUNTRY ||
            danger.kind == DangerKind.NETWORK_THREAT_FEED -> OemDriver.NETWORK
        danger.kind == DangerKind.SENSITIVE_COMBO ||
            danger.kind == DangerKind.ACCESSIBILITY_ACTIVE ||
            danger.kind == DangerKind.DEVICE_ADMIN_ACTIVE -> OemDriver.PERMISSIONS
        else -> OemDriver.BACKGROUND
    }

    /**
     * Decides one existing danger for an OEM app: rewrite it as a
     * calm, actionable OEM warning (or keep malware treatment), or
     * suppress it when no effective action exists / the evidence
     * does not meet the OEM trigger.
     */
    fun decide(danger: Danger, inputs: OemInputs): OemDecision {
        val app = inputs.app
        val driver = driverOf(danger)
        val actionability = inputs.actionability

        if (driver == OemDriver.MALWARE) {
            // Malware exception is absolute: trusted exemption never
            // applies. Listed even when no fix is effective (the
            // system-notice honesty rule) — guidance carries the
            // factory-reset / maker-support path.
            val primary = primaryAction(driver, actionability)
            return OemDecision.List(
                danger.copy(
                    systemClass = SystemAppClass.OEM_PREINSTALLED,
                    action = domainAction(primary) ?: DangerAction.OPEN_SETTINGS,
                    targetPermissions = emptyList(),
                ),
            )
        }

        if (driver == OemDriver.PERMISSIONS && inputs.trustedPermissionExempt) {
            return OemDecision.Suppress("verified trusted app keeps its permission exemption")
        }

        // v2.1.4 real-actionability gate: the warning lists only
        // when a truly-available action addresses it. A permission
        // finding whose only anomalies are unchangeable special
        // accesses has no addressing action and is not listed at
        // all (no card, no score deduction, no notification).
        val availability = inputs.availabilityOrDerived(
            hasRecordedDestination = !danger.destinationIp.isNullOrBlank() ||
                !danger.destinationHost.isNullOrBlank(),
        )
        val flagged = inputs.flaggedOrDerived(danger)
        val best = BestActionSelector.best(
            findingDriverOf(driver),
            availability,
            flaggedPermissions = flagged,
            hasComboHit = inputs.hasComboHit ||
                (danger.kind == DangerKind.SENSITIVE_COMBO &&
                    danger.permissionRisk?.comboKeys?.isNotEmpty() == true),
            hasAnomalousRuntime = inputs.anomalousRuntimeOrDerived(danger),
            oemProtectedSpecialAccess = true,
        )

        if (danger.kind == DangerKind.FLAGGED_COUNTRY) {
            val network = inputs.network
            if (network == null || !network.isRegular) {
                return OemDecision.Suppress(
                    "single/stray flagged-country connection is not an OEM warning",
                )
            }
            if (best == null) {
                return OemDecision.Suppress("no effective action for OEM network warning")
            }
            return OemDecision.List(oemFlaggedDanger(danger, inputs, network))
        }

        // Background warnings keep their specific controls
        // (battery / notifications) as addressing actions even
        // when the generic ladder is empty.
        val backgroundSpecific = when (danger.kind) {
            DangerKind.EXCESS_BG_BATTERY -> actionability.canRestrictBattery
            DangerKind.EXCESS_NOTIFICATIONS -> actionability.canDisableNotifications
            else -> false
        }
        if (best == null && !backgroundSpecific) {
            return OemDecision.Suppress(
                "no available action addresses this OEM ${driver.name.lowercase()} warning",
            )
        }

        val primary = primaryActionOf(best)
        // Background warnings keep their specific control when it is
        // effective (battery → restrict background running,
        // notifications → turn off notifications); the generic
        // background-data fix is the fallback.
        val resolvedAction = when {
            danger.kind == DangerKind.EXCESS_BG_BATTERY &&
                actionability.canRestrictBattery -> DangerAction.DISABLE_BG_BATTERY
            danger.kind == DangerKind.EXCESS_NOTIFICATIONS &&
                actionability.canDisableNotifications -> DangerAction.DISABLE_NOTIFICATIONS
            else -> domainAction(primary) ?: danger.action
        }
        return OemDecision.List(
            danger.copy(
                systemClass = SystemAppClass.OEM_PREINSTALLED,
                // Calm warning: an escalated CRITICAL flagged/combo
                // stays WARNING category; cap OEM warning severity
                // at HIGH so presentation stays calm.
                severity = if (danger.severity == DangerSeverity.CRITICAL) {
                    DangerSeverity.HIGH
                } else {
                    danger.severity
                },
                action = resolvedAction,
                // v2.1.4: targets are the flagged permissions with
                // a working removal path (never an unchangeable
                // toggle). Network/background warnings keep their
                // removable sensitive permissions as the detail
                // sheet's alternative action.
                targetPermissions = if (driver == OemDriver.PERMISSIONS) {
                    availability.changeableFlagged(flagged)
                } else {
                    actionability.removableSensitivePermissions.sorted()
                },
                // Stamp the availability verdict even when the
                // producer carried no PermissionRiskInfo, so the
                // UI never falls back to an unfiltered ladder.
                permissionRisk = (danger.permissionRisk ?: PermissionRiskInfo(
                    purposeKey = "UNKNOWN",
                    drivingPermissions = flagged.sorted(),
                    comboKeys = emptyList(),
                )).copy(
                    actionablePermissions = availability.changeableFlagged(flagged),
                    bestActionKey = best?.kind?.name,
                    // v2.1.4 (Worker D): all truly available
                    // actions, best first (Threat Details list).
                    availableActionKeys = BestActionSelector.ordered(
                        findingDriverOf(driver),
                        availability,
                        flaggedPermissions = flagged,
                        hasComboHit = inputs.hasComboHit ||
                            (danger.kind == DangerKind.SENSITIVE_COMBO &&
                                danger.permissionRisk?.comboKeys?.isNotEmpty() == true),
                        hasAnomalousRuntime = inputs.anomalousRuntimeOrDerived(danger),
                        oemProtectedSpecialAccess = true,
                    ).map { it.kind.name }.distinct(),
                ),
            ),
        )
    }

    /**
     * Excessive-sensitive-permissions warning for OEM apps whose
     * permissions are individually sensitive but form no combo:
     * ≥[EXCESSIVE_SENSITIVE_COUNT] granted sensitive permissions.
     * Returns null when a combo danger already covers the app
     * (caller checks), when trusted-exempt, or when no effective
     * action exists.
     */
    fun excessivePermissionsDanger(inputs: OemInputs): Danger? {
        if (inputs.trustedPermissionExempt) return null
        val signals = inputs.signals ?: return null
        val sensitive = signals.grantedPermissions
            .intersect(ScanThresholds.SENSITIVE_PERMISSIONS)
        if (sensitive.size < EXCESSIVE_SENSITIVE_COUNT) return null
        val actionability = inputs.actionability
        // v2.1.4: sensitive special access counts only when
        // effective; the warning lists only when an available
        // action addresses it. Purpose-fit permissions never
        // count: when the engine supplied the assessment's
        // flagged set, only permissions that actually scored
        // (anomalous for this app's purpose) are flagged — a
        // dialer's telephony permissions are its function, not
        // excess (10:50 set).
        val flagged = sensitive.filter {
            (!SpecialAccess.isSpecial(it) || SpecialAccess.isEffective(it, signals)) &&
                (!inputs.assessmentSupplied || it in inputs.flaggedPermissions)
        }.toSet()
        if (flagged.size < EXCESSIVE_SENSITIVE_COUNT) return null
        val availability = inputs.availabilityOrDerived()
        val best = BestActionSelector.best(
            FindingDriver.PERMISSIONS,
            availability,
            flaggedPermissions = flagged,
            hasAnomalousRuntime = flagged.any { !SpecialAccess.isSpecial(it) },
            oemProtectedSpecialAccess = true,
        ) ?: return null
        val primary = primaryActionOf(best)
        // Plain permission phrases (v2.1.4): the names reach the
        // reason and evidence the user reads — never raw ids.
        // Only effective access is named: a special access that
        // is granted on paper but off is never claimed as "can".
        val names = flagged.sorted().joinToString(", ") {
            PurposePermissions.permissionPhrase(it)
        }
        val changeableCount = availability.changeableFlagged(flagged).size
        val app = inputs.app
        return Danger(
            id = "oem-perms-${app.packageName}",
            app = app,
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.MEDIUM,
            title = "Phone-maker app holds many sensitive permissions",
            reason = "${app.label} came preinstalled with your phone and can $names. " +
                "Preinstalled apps rarely need this much access.",
            evidence = "Sensitive access: it can $names. " +
                "Amar can remove $changeableCount " +
                "of these ${flagged.size} permissions.",
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                sensitivePermissionIds = flagged.sorted(),
                changeableCount = changeableCount,
                flaggedCount = flagged.size,
            ),
            action = domainAction(primary),
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            // v2.1.4: only flagged permissions with a working
            // removal path ride along as targets.
            targetPermissions = availability.changeableFlagged(flagged),
            permissionRisk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                purposeKey = "UNKNOWN",
                drivingPermissions = flagged.sorted(),
                comboKeys = emptyList(),
                actionablePermissions = availability.changeableFlagged(flagged),
                bestActionKey = best.kind.name,
                availableActionKeys = BestActionSelector.ordered(
                    FindingDriver.PERMISSIONS,
                    availability,
                    flaggedPermissions = flagged,
                    hasAnomalousRuntime = flagged.any { !SpecialAccess.isSpecial(it) },
                ).map { it.kind.name }.distinct(),
                inactivePermissions = SpecialAccess.PERMISSIONS.filter { permission ->
                    permission in signals.grantedPermissions &&
                        !SpecialAccess.isEffective(permission, signals)
                },
            ),
        )
    }

    /** Plain-words flagged-country OEM warning with real counts. */
    private fun oemFlaggedDanger(
        original: Danger,
        inputs: OemInputs,
        network: OemNetworkEvidence,
    ): Danger {
        val app = inputs.app
        val actionability = inputs.actionability
        val availability = inputs.availabilityOrDerived(
            hasRecordedDestination = !original.destinationIp.isNullOrBlank() ||
                !original.destinationHost.isNullOrBlank(),
        )
        val best = BestActionSelector.best(
            FindingDriver.NETWORK,
            availability,
            flaggedPermissions = inputs.flaggedOrDerived(original),
        )
        val primary = primaryActionOf(best)
        val countryText = network.countries.sorted().joinToString(", ") { countryName(it) }
        val whenText = when {
            network.distinctDays >= MIN_FLAGGED_DAYS ->
                "on ${network.distinctDays} different days this week"
            else -> "${network.sessions} times this week"
        }
        return original.copy(
            id = "oem-flagged-${app.packageName}",
            severity = DangerSeverity.MEDIUM,
            title = "Phone-maker app connects to flagged countries",
            reason = "${app.label} connected to servers in $countryText $whenText. " +
                "This app came preinstalled with your phone, so its servers may be " +
                "part of the phone maker's services — but repeated connections " +
                "deserve a check.",
            evidence = "Connected to: ${network.destinations.take(4).joinToString(", ")}. " +
                "Countries: $countryText. " +
                "In the last 7 days: ${network.sessions} connections on " +
                "${network.distinctDays} different days. " +
                "Data exchanged: ${ScanThresholds.formatBytes(network.totalBytes)}.",
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                destinations = network.destinations.take(4),
                countries = network.countries.sorted().map { countryName(it) },
                totalBytes = network.totalBytes,
                connectionCount = network.sessions,
                distinctDays = network.distinctDays,
                windowDays = 7,
            ),
            action = domainAction(primary),
            systemClass = SystemAppClass.OEM_PREINSTALLED,
            // v2.1.3: always carry removable permissions (detail-sheet ladder).
            targetPermissions = actionability.removableSensitivePermissions.sorted(),
        )
    }

    /**
     * One warning card per OEM app (v2.1.2 presentation): multiple
     * OEM warnings for the same app merge into a single card —
     * permission-driven first (the action path removes permissions
     * before restricting data), then network, then background —
     * with the other findings folded into its reason/evidence. An
     * OEM malware finding supersedes the app's warnings entirely
     * (the malware card is the card).
     */
    fun mergeWarnings(dangers: List<Danger>): List<Danger> {
        val oemWarnings = dangers.filter {
            it.systemClass.isOem && !ThreatCategoryClassifier.isMalware(it)
        }
        if (oemWarnings.isEmpty()) return dangers
        val malwarePkgs = dangers
            .filter { it.systemClass.isOem && ThreatCategoryClassifier.isMalware(it) }
            .mapNotNull { it.app?.packageName }
            .toSet()
        val kept = dangers.filterNot { it in oemWarnings }.toMutableList()
        val byPkg = oemWarnings.groupBy { it.app?.packageName }
        for ((pkg, warnings) in byPkg) {
            if (pkg != null && pkg in malwarePkgs) continue
            if (warnings.size == 1) {
                kept += warnings.first()
                continue
            }
            fun priority(danger: Danger): Int = when (driverOf(danger)) {
                OemDriver.PERMISSIONS -> 0
                OemDriver.NETWORK -> 1
                OemDriver.BACKGROUND -> 2
                OemDriver.MALWARE -> 3
            }
            val sorted = warnings.sortedWith(
                compareBy<Danger>({ priority(it) }, { it.severity.ordinal }, { it.id }),
            )
            val primary = sorted.first()
            val others = sorted.drop(1)
            kept += primary.copy(
                reason = primary.reason + others.joinToString("") { " Also: ${it.reason}" },
                evidence = (listOf(primary.evidence) + others.map { it.evidence })
                    .filter { it.isNotBlank() }.joinToString("; "),
                targetPermissions = (
                    primary.targetPermissions + others.flatMap { it.targetPermissions }
                    ).distinct(),
                severity = sorted.minByOrNull { it.severity.ordinal }?.severity
                    ?: primary.severity,
            )
        }
        return kept
    }

    /** Display name for the default flagged countries; code otherwise. */
    fun countryName(code: String): String = when (code.uppercase()) {
        "CN" -> "China"
        "RU" -> "Russia"
        "KP" -> "North Korea"
        "IR" -> "Iran"
        else -> code.uppercase()
    }
}
