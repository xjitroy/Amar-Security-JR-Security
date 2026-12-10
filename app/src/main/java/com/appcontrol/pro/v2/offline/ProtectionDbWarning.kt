package com.appcontrol.pro.v2.offline

import android.content.Context
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerReportMerger
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.ScanGate
import com.appcontrol.pro.v2.platform.DangerNotifier
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Protection-database integrity policy (v2.1.2, Jit 8 Dec 2026):
 * database verification and rollback are silent engine behavior.
 * A corrupt live pack is repaired automatically (previous pack →
 * bundled seed → re-download) with no user-facing warning. Only a
 * genuine unrecoverable failure — the database cannot be verified
 * AND rollback/re-download fails — surfaces, as one plain warning
 * with a retry-update action ([ProtectionDbWarning]).
 *
 * Pure JVM logic: every decision is unit-tested without Android.
 */
enum class DbIntegrityDecision {
    /** Live pack verifies; nothing was repaired. */
    VERIFIED,

    /** Live pack was corrupt and rollback/seed restored a verified pack. Silent. */
    RECOVERED_SILENTLY,

    /** Live pack does not verify yet; a re-download attempt is still owed. No warning yet. */
    PENDING_REDOWNLOAD,

    /** Cannot verify AND rollback/re-download failed. Show the plain warning. */
    UNRECOVERABLE,
}

object DbIntegrityPolicy {

    /**
     * @param liveVerified the live pack manifest verifies (SHA-256) and
     *   the engine loaded a non-empty signature set.
     * @param recoveredByRollbackOrSeed a verified pack was restored by
     *   the previous-pack rollback or the bundled seed during recovery.
     * @param redownloadFailed a re-download/update attempt ran and did
     *   not produce a verified pack.
     */
    fun decide(
        liveVerified: Boolean,
        recoveredByRollbackOrSeed: Boolean,
        redownloadFailed: Boolean,
    ): DbIntegrityDecision = when {
        liveVerified && recoveredByRollbackOrSeed -> DbIntegrityDecision.RECOVERED_SILENTLY
        liveVerified -> DbIntegrityDecision.VERIFIED
        redownloadFailed -> DbIntegrityDecision.UNRECOVERABLE
        else -> DbIntegrityDecision.PENDING_REDOWNLOAD
    }

    /** Only an unrecoverable failure may warn the user. */
    fun shouldWarn(decision: DbIntegrityDecision): Boolean =
        decision == DbIntegrityDecision.UNRECOVERABLE
}

/**
 * The one plain warning for an unrecoverable protection-database
 * failure. It is a normal WARNING-category danger (moderate score
 * deduction, calm notification tier) — never a self-check danger,
 * never infection wording. The UI re-renders title/reason from
 * localized resources; these English forms serve notifications and
 * any raw surface.
 */
object ProtectionDbWarning {

    const val DANGER_ID = "posture-db-unverified"

    fun build(
        lastUpdatedMs: Long,
        nowMs: Long,
        locale: Locale = Locale.getDefault(),
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Danger {
        val updatedLabel = if (lastUpdatedMs > 0) {
            val format = DateFormat.getDateInstance(DateFormat.MEDIUM, locale)
            format.timeZone = timeZone
            format.format(Date(lastUpdatedMs))
        } else {
            "never"
        }
        return Danger(
            id = DANGER_ID,
            app = null,
            kind = DangerKind.DEVICE_POSTURE,
            // HIGH = moderate warning deduction (−8); the calm
            // WARNING notification tier keeps it a plain warning.
            severity = DangerSeverity.HIGH,
            title = "Protection database could not be verified — tap to retry update",
            reason = "Amar Security could not verify its protection " +
                "database, and automatic repair did not succeed, so " +
                "virus detection may be incomplete until the database " +
                "is restored. This does not mean your phone is " +
                "infected. Tap \"Retry update\" with an internet " +
                "connection to download the database again.",
            evidence = "Protection database last updated $updatedLabel; " +
                "verification failed and automatic repair did not succeed.",
            action = DangerAction.OPEN_SETTINGS,
            // Checker D-7 residual: structured facts for localized details.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                dbLastUpdatedMs = lastUpdatedMs.takeIf { it > 0 },
                dbUnrecoverable = true,
            ),
        )
    }

    /** The warning for [state], or null when the database is healthy/recovering. */
    fun dangerFor(state: OfflineDbState, nowMs: Long): Danger? =
        if (state.unrecoverable) build(state.lastUpdatedMs, nowMs) else null
}

/**
 * Surfaces/resolves [ProtectionDbWarning] through the normal danger
 * system. Called by [OfflineDbUpdater] after every update attempt
 * (the re-download authority): an unrecoverable state upserts the
 * warning and notifies once (dedupe in the notifier); a healthy or
 * silently recovered state removes it and resolves the notification
 * so a recurrence notifies afresh. No-op when the persisted report
 * already matches, so routine update checks never churn scan state.
 */
object ProtectionDbWarningSurfacing {

    suspend fun apply(context: Context) {
        val appContext = context.applicationContext
        runCatching {
            AppGraph.init(appContext)
            val danger = ProtectionDbWarning.dangerFor(
                AppGraph.offlineDbManager.state.value,
                System.currentTimeMillis(),
            )
            val present = AppGraph.db.latestScanReport()?.dangers
                ?.any { it.id == ProtectionDbWarning.DANGER_ID } == true
            when {
                danger != null && !present -> {
                    ScanGate.withLock {
                        DangerReportMerger.upsert(AppGraph.db, listOf(danger))
                    }
                    DangerNotifier.onDangers(
                        appContext, listOf(danger), DangerSource.SCAN_STREAM,
                    )
                }
                danger == null && present -> {
                    ScanGate.withLock {
                        DangerReportMerger.removeIds(
                            AppGraph.db, setOf(ProtectionDbWarning.DANGER_ID),
                        )
                    }
                    DangerNotifier.onDangers(
                        appContext, emptyList(), DangerSource.SCAN_STREAM,
                        ResolveScope.DangerIds(setOf(ProtectionDbWarning.DANGER_ID)),
                    )
                }
                else -> Unit // already in the right state
            }
        }
    }
}
