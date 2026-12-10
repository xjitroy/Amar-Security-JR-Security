package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger

/**
 * Install-scan contract (v2.1.4, Worker M): every fresh install,
 * update and permission change gets a complete targeted check
 * whose result is ALWAYS surfaced — a calm Safe notification, a
 * risky-permission warning, or the malware extreme path — plus
 * a run-history record and an island result event for Worker
 * K's island systems.
 *
 * This file is pure (no Android types) so the classification,
 * notification decision and island priority rules are
 * unit-tested; the Android layer (PackageScanWorker,
 * SmartRunNotifications, InstallIslandEvents) only executes
 * these decisions.
 */

/**
 * v2.1.8 Problem 4 (Jit, 22:32 IST): per-app "X is safe"
 * notifications must never flood the shade during a full
 * scan. A single targeted check (one install / update /
 * permission change) keeps its one quiet Safe report. But
 * when a full scan is running, the scan's own progress +
 * completion summary cover every app — targeted Safe
 * reports are suppressed (danger alerts still post). A
 * mass diff (dozens of "changed" packages at once) is
 * baseline drift, not dozens of installs: its checks still
 * run for danger alerting, but their Safe reports are
 * suppressed too.
 */
object SafeReportPolicy {

    /** Above this many changed packages, Safe reports coalesce away. */
    const val MASS_CHANGE_THRESHOLD = 12

    fun suppressSafeReports(changedCount: Int, fullScanActive: Boolean): Boolean =
        fullScanActive || changedCount > MASS_CHANGE_THRESHOLD
}

/** Why a targeted check ran. */
enum class InstallKind {
    /** The package was not in the previous snapshot. */
    FRESH_INSTALL,

    /** A known package changed version / update time. */
    UPDATE,

    /** Granted permissions or special-access flags changed. */
    PERMISSION_CHANGE,

    /** Trigger did not say; the worker derives from the snapshot. */
    UNKNOWN,
    ;

    companion object {
        fun fromStored(value: String?): InstallKind =
            entries.firstOrNull { it.name == value } ?: UNKNOWN
    }
}

/** The user-facing verdict of one install check. */
enum class InstallOutcome {
    /** No visible danger: calm Safe result. */
    SAFE,

    /** Risky permission/behavior warning(s), no malware match. */
    RISKY_WARNING,

    /** At least one MALWARE-category match (extreme path). */
    MALWARE,
}

/**
 * Island result event emitted on install-scan completion
 * (Worker M → Worker K contract).
 *
 * Priority rules K applies (mirroring [IslandStateMachine]
 * constants without depending on the platform layer):
 * - [InstallOutcome.MALWARE] → priority [PRIORITY_MALWARE]:
 *   preempts any showing standard/safe island, extreme
 *   styling, tap opens [primaryDangerId]'s Threat Details.
 *   The tiered malware notification + alarm always post
 *   separately and instantly; the island never gates them.
 * - [InstallOutcome.RISKY_WARNING] → priority
 *   [PRIORITY_WARNING]: standard island eligibility (THREAT
 *   tier / CRITICAL preempt nothing malware); tap opens
 *   [primaryDangerId]'s Threat Details.
 * - [InstallOutcome.SAFE] → priority [PRIORITY_SAFE]: a brief
 *   calm transient only. It NEVER preempts a showing threat
 *   island, never uses alarm styling/sound, and yields to any
 *   danger event. Tap opens the app's history/run record
 *   ([primaryDangerId] is null — there is no finding).
 *
 * [dangerIds] carries every visible finding id for the app so
 * K can badge/count without re-reading the report; the
 * persisted report remains the source of truth for details.
 */
data class InstallScanIslandEvent(
    val packageName: String,
    val appLabel: String,
    val kind: InstallKind,
    val outcome: InstallOutcome,
    /** Most important finding (malware first); null when SAFE. */
    val primaryDangerId: String?,
    /** Every visible finding id for this package, primary first. */
    val dangerIds: List<String>,
    val threatsFound: Int,
    val checkedAtMs: Long,
) {
    /** Island priority: malware > warning > safe transient. */
    val islandPriority: Int
        get() = when (outcome) {
            InstallOutcome.MALWARE -> PRIORITY_MALWARE
            InstallOutcome.RISKY_WARNING -> PRIORITY_WARNING
            InstallOutcome.SAFE -> PRIORITY_SAFE
        }

    companion object {
        /** Matches IslandStateMachine.PRIORITY_MALWARE. */
        const val PRIORITY_MALWARE = 2

        /** Matches IslandStateMachine.PRIORITY_STANDARD. */
        const val PRIORITY_WARNING = 1

        /** Safe transients rank below every danger surface. */
        const val PRIORITY_SAFE = 0
    }
}

/** Pure install-scan decisions (unit-tested). */
object InstallScanLogic {

    /**
     * Verdict from the POLICY-VISIBLE dangers (trusted-app,
     * safe-list, system-app and non-threat suppression already
     * applied): any MALWARE-category match is MALWARE, any
     * other visible danger is a risky warning, none is SAFE.
     */
    fun classify(visibleDangers: List<Danger>): InstallOutcome = when {
        visibleDangers.any { ThreatCategoryClassifier.isMalware(it) } ->
            InstallOutcome.MALWARE
        visibleDangers.isNotEmpty() -> InstallOutcome.RISKY_WARNING
        else -> InstallOutcome.SAFE
    }

    /**
     * The finding an install notification/island tap should
     * open: malware first, then most severe, then id (stable).
     */
    fun primaryDanger(visibleDangers: List<Danger>): Danger? =
        visibleDangers.sortedWith(
            compareBy<Danger>(
                { if (ThreatCategoryClassifier.isMalware(it)) 0 else 1 },
                { it.severity.ordinal },
                { it.id },
            ),
        ).firstOrNull()

    /** Ordered finding ids, primary first (island badge input). */
    fun orderedDangerIds(visibleDangers: List<Danger>): List<String> =
        visibleDangers.sortedWith(
            compareBy<Danger>(
                { if (ThreatCategoryClassifier.isMalware(it)) 0 else 1 },
                { it.severity.ordinal },
                { it.id },
            ),
        ).map { it.id }

    fun islandEvent(
        packageName: String,
        appLabel: String,
        kind: InstallKind,
        visibleDangers: List<Danger>,
        checkedAtMs: Long,
    ): InstallScanIslandEvent = InstallScanIslandEvent(
        packageName = packageName,
        appLabel = appLabel,
        kind = kind,
        outcome = classify(visibleDangers),
        primaryDangerId = primaryDanger(visibleDangers)?.id,
        dangerIds = orderedDangerIds(visibleDangers),
        threatsFound = visibleDangers.size,
        checkedAtMs = checkedAtMs,
    )

    /**
     * Kind from snapshot knowledge: an unseen package is a
     * fresh install, a seen package whose version/update moved
     * is an update, a seen unchanged package re-checked for
     * permission/flag drift is a permission change.
     */
    fun deriveKind(
        hadPreviousSnapshot: Boolean,
        versionChanged: Boolean,
        permissionOnly: Boolean,
    ): InstallKind = when {
        permissionOnly -> InstallKind.PERMISSION_CHANGE
        !hadPreviousSnapshot -> InstallKind.FRESH_INSTALL
        versionChanged -> InstallKind.UPDATE
        else -> InstallKind.PERMISSION_CHANGE
    }

    /** Kind from a package broadcast (ADDED/REPLACED + EXTRA_REPLACING). */
    fun kindForBroadcast(action: String?, replacing: Boolean): InstallKind = when {
        replacing -> InstallKind.UPDATE
        action == PackageChangeDecision.ACTION_PACKAGE_REPLACED -> InstallKind.UPDATE
        action == PackageChangeDecision.ACTION_PACKAGE_ADDED -> InstallKind.FRESH_INSTALL
        else -> InstallKind.UNKNOWN
    }
}

/** What the install worker must post so the result is never silent. */
enum class InstallNotifyDecision {
    /** Calm Safe notification (no visible danger). */
    POST_SAFE,

    /** Danger notification(s) already posted by the notifier. */
    DANGER_ALREADY_POSTED,

    /**
     * Dangers exist but every one was deduped (unchanged
     * findings from before this install/update): post one calm
     * "still needs attention" summary instead of silence.
     */
    POST_STILL_NEEDS_ATTENTION,

    /** Notifications are off by the user's master switch. */
    SUPPRESSED_BY_USER_SETTING,
}

object InstallNotifyPolicy {

    /**
     * Always-notify rule (Jit, 8 Dec 2026): with notifications
     * on, every install check ends in exactly one user-visible
     * result — Safe, the danger alert(s), or the still-needs-
     * attention summary when dedupe suppressed re-alerts. With
     * the master switch off, nothing posts (history + island
     * event still record the result).
     */
    fun decide(
        outcome: InstallOutcome,
        notifiedCount: Int,
        notificationsActive: Boolean,
    ): InstallNotifyDecision = when {
        !notificationsActive -> InstallNotifyDecision.SUPPRESSED_BY_USER_SETTING
        outcome == InstallOutcome.SAFE -> InstallNotifyDecision.POST_SAFE
        notifiedCount > 0 -> InstallNotifyDecision.DANGER_ALREADY_POSTED
        else -> InstallNotifyDecision.POST_STILL_NEEDS_ATTENTION
    }
}
