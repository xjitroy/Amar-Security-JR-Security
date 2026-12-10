package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import com.appcontrol.pro.v2.engine.ScoreEngine
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
import java.util.Calendar
import java.util.TimeZone

/**
 * Amar Security v2.1.4 (Worker I) — History presentation model.
 *
 * Jit's v2.1.3 finding: "History has become messy/odd". This
 * pure model turns the recorded [DangerHistoryEntry] list into
 * the clean structure the redesigned History screen renders:
 *
 *  - newest first, grouped under local-calendar-day headers
 *    (Today / Yesterday / a specific date),
 *  - one event timestamp per record (the detection time while
 *    active; the resolution time once resolved/deleted/marked),
 *    shown once — the date lives in the group header, the row
 *    shows the time. No relative-time strings, no duplicated
 *    full dates,
 *  - a plain status per record (Active / Resolved / Deleted /
 *    Marked non-threat / Ignored / Contained),
 *  - the score effect in simple terms ("−60 points" while
 *    active, "points restored" once the deduction is gone) —
 *    never the dashboard's "Fix N issues to reach 100" copy and
 *    never a technical scoring breakdown,
 *  - simple filters (All / Malware / Warnings / Resolved).
 *
 * Everything here is pure JVM logic (timezone injected) so
 * grouping across day boundaries, filter membership, status
 * mapping and points are unit-tested without Compose. The
 * screen only resolves string keys and formats the one
 * timestamp; the plain finding words come from Worker D's
 * [PlainThreatLanguage] (shared, not duplicated).
 */

/** History filter chips (v2.1.4 Worker I). */
enum class HistoryFilter {
    ALL, MALWARE, WARNINGS, RESOLVED;

    /** True when [entry] belongs under this filter. */
    fun matches(entry: DangerHistoryEntry): Boolean = when (this) {
        ALL -> true
        MALWARE -> ThreatCategoryClassifier.categoryFor(
            entry.kind, entry.id, entry.severity,
        ) == ThreatCategory.MALWARE
        WARNINGS -> entry.outcome != DangerOutcome.CHECKED_SAFE &&
            ThreatCategoryClassifier.categoryFor(
                entry.kind, entry.id, entry.severity,
            ) == ThreatCategory.WARNING
        // Everything that was a danger and no longer is:
        // solved, deleted by Danger Mode, contained, marked
        // non-threat, ignored, allowed. KEPT_SAFE and
        // CHECKED_SAFE info records were never dangers, so
        // they are not "resolved" — kept-safe rows stay
        // visible under All/Warnings, checked-safe rows
        // under All only, both as calm info rows.
        RESOLVED -> entry.outcome != DangerOutcome.ACTIVE &&
            entry.outcome != DangerOutcome.KEPT_SAFE &&
            entry.outcome != DangerOutcome.CHECKED_SAFE
    }
}

/** Plain status shown as the row chip (v2.1.4 Worker I). */
enum class HistoryStatus {
    ACTIVE, RESOLVED, DELETED, NON_THREAT, IGNORED, CONTAINED,

    /**
     * Safe-list info record (Worker J): a permission finding
     * on an app the user safe-listed — information only, no
     * danger status, no score deduction.
     */
    KEPT_SAFE,

    /**
     * The user allowed this risky destination (Live Island
     * allow-decision): rendered as "Allowed risky connection
     * · <domain>" with a revoke affordance.
     */
    ALLOWED,

    /**
     * Clean install/update check (Worker M): rendered as
     * "New app checked · Safe" / "App update checked ·
     * Safe" — an info record, never a danger.
     */
    CHECKED_SAFE;

    companion object {
        fun of(outcome: DangerOutcome): HistoryStatus = when (outcome) {
            DangerOutcome.ACTIVE -> ACTIVE
            DangerOutcome.SOLVED -> RESOLVED
            DangerOutcome.DELETED -> DELETED
            DangerOutcome.NON_THREAT -> NON_THREAT
            DangerOutcome.IGNORED -> IGNORED
            DangerOutcome.CONTAINED -> CONTAINED
            DangerOutcome.KEPT_SAFE -> KEPT_SAFE
            DangerOutcome.ALLOWED -> ALLOWED
            DangerOutcome.CHECKED_SAFE -> CHECKED_SAFE
        }
    }
}

/** Simple score effect of one record (v2.1.4 Worker I). */
sealed interface HistoryPoints {
    /** Still costing the score this many points right now. */
    data class Deducted(val points: Int) : HistoryPoints

    /** The deduction this record caused has been given back. */
    data object Restored : HistoryPoints

    /** No honest simple points statement (contained / ignored / capped at 0). */
    data object None : HistoryPoints
}

/** One date group: a day header plus its records, newest first. */
data class HistoryDayGroup(
    /** Local midnight (epoch ms) of the group's calendar day. */
    val dayStartMs: Long,
    /** 0 = today, 1 = yesterday, ≥2 = an older specific date. */
    val daysAgo: Int,
    val entries: List<DangerHistoryEntry>,
)

object HistoryPresentation {

    /**
     * The one timestamp a record is filed and shown under: its
     * resolution time once it has one (solved / deleted /
     * contained / marked / ignored), otherwise its detection
     * time. History is chronological by what last happened to
     * the record — a threat solved today belongs under Today
     * even when it was first detected last week.
     */
    /**
     * Marginal deduction [entry] would carry if it were active
     * again alongside [activeDangers] (0 when the warning cap
     * is already saturated by the active set).
     */
    fun marginalIfActive(
        entry: DangerHistoryEntry,
        activeDangers: List<Danger>,
    ): Int = ScoreEngine.marginalDeductions(
        activeDangers + entry.toDanger(),
    )[entry.id] ?: 0

    fun eventMsOf(entry: DangerHistoryEntry): Long =
        entry.resolvedMs ?: entry.firstSeenMs

    /** Local midnight (epoch ms) of the calendar day containing [ms]. */
    fun dayStartMs(ms: Long, timeZone: TimeZone): Long {
        val cal = Calendar.getInstance(timeZone)
        cal.timeInMillis = ms
        cal.set(Calendar.HOUR_OF_DAY, 0)
        cal.set(Calendar.MINUTE, 0)
        cal.set(Calendar.SECOND, 0)
        cal.set(Calendar.MILLISECOND, 0)
        return cal.timeInMillis
    }

    /**
     * Whole calendar days between the day containing [ms] and
     * the day containing [nowMs] (0 = same day). Calendar-based,
     * so DST and timezone offsets never shift a record into
     * the wrong group.
     */
    fun daysAgo(ms: Long, nowMs: Long, timeZone: TimeZone): Int {
        val day = Calendar.getInstance(timeZone).apply {
            timeInMillis = dayStartMs(ms, timeZone)
        }
        val today = Calendar.getInstance(timeZone).apply {
            timeInMillis = dayStartMs(nowMs, timeZone)
        }
        // Both are local midnights; the millisecond gap is a
        // whole number of days ± a DST hour, so round to nearest.
        val gapMs = today.timeInMillis - day.timeInMillis
        return Math.round(gapMs / 86_400_000.0).toInt()
    }

    /**
     * Newest-first records grouped by local calendar day.
     * Input order is ignored: records sort by [eventMsOf]
     * descending (ties: last seen descending, then id — stable
     * across recompositions), groups come out newest day first.
     */
    fun groupByDay(
        entries: List<DangerHistoryEntry>,
        nowMs: Long,
        timeZone: TimeZone,
    ): List<HistoryDayGroup> {
        if (entries.isEmpty()) return emptyList()
        val sorted = entries.sortedWith(
            compareByDescending<DangerHistoryEntry> { eventMsOf(it) }
                .thenByDescending { it.lastSeenMs }
                .thenBy { it.id },
        )
        return sorted
            .groupBy { dayStartMs(eventMsOf(it), timeZone) }
            .entries
            .sortedByDescending { it.key }
            .map { (dayStart, dayEntries) ->
                HistoryDayGroup(
                    dayStartMs = dayStart,
                    daysAgo = daysAgo(dayStart, nowMs, timeZone),
                    entries = dayEntries,
                )
            }
    }

    /** Records under [filter], input order preserved. */
    fun filter(
        entries: List<DangerHistoryEntry>,
        filter: HistoryFilter,
    ): List<DangerHistoryEntry> = entries.filter { filter.matches(it) }

    /** How many records each filter would show (chip counts). */
    fun counts(entries: List<DangerHistoryEntry>): Map<HistoryFilter, Int> =
        HistoryFilter.entries.associateWith { f -> entries.count { f.matches(it) } }

    /**
     * Active problems, pinned above the chronological list
     * (Jit, 9 Dec 2026): an unresolved problem must never sit
     * buried among routine safe-check rows. Malware first,
     * then severity, then newest.
     */
    fun activeEntries(entries: List<DangerHistoryEntry>): List<DangerHistoryEntry> =
        entries
            .filter { it.outcome == DangerOutcome.ACTIVE }
            .sortedWith(
                compareByDescending<DangerHistoryEntry> {
                    ThreatCategoryClassifier.categoryFor(
                        it.kind, it.id, it.severity,
                    ) == ThreatCategory.MALWARE
                }.thenBy { it.severity.ordinal }
                    .thenByDescending { eventMsOf(it) }
                    .thenBy { it.id },
            )

    /** Routine clean checks (never dangers): grouped per day. */
    fun isSafeCheck(entry: DangerHistoryEntry): Boolean =
        entry.outcome == DangerOutcome.CHECKED_SAFE ||
            entry.outcome == DangerOutcome.KEPT_SAFE

    /**
     * One day split for display: problem/history rows in
     * chronological order, then the day's routine safe checks
     * as one collapsible group (Jit, 9 Dec 2026).
     */
    fun daySections(group: HistoryDayGroup): Pair<List<DangerHistoryEntry>, List<DangerHistoryEntry>> =
        group.entries.filterNot { isSafeCheck(it) } to
            group.entries.filter { isSafeCheck(it) }

    /**
     * Score effect per record id. Active records carry their
     * honest marginal deduction (leave-one-out, caps included —
     * the same number the threat card shows); solved, deleted
     * and marked-non-threat records have given their points
     * back. Contained and ignored records make no simple
     * points claim: containment cuts the exposure without
     * removing the app, and an ignored record's points depend
     * on the suppression still holding — the status chip
     * already tells that story honestly.
     */
    fun pointsById(entries: List<DangerHistoryEntry>): Map<String, HistoryPoints> {
        if (entries.isEmpty()) return emptyMap()
        val activeDangers = entries
            .filter { it.outcome == DangerOutcome.ACTIVE }
            .map { it.toDanger() }
        val marginals = ScoreEngine.marginalDeductions(activeDangers)
        return entries.associate { entry ->
            entry.id to when (entry.outcome) {
                DangerOutcome.ACTIVE -> {
                    val points = marginals[entry.id] ?: 0
                    if (points > 0) HistoryPoints.Deducted(points) else HistoryPoints.None
                }
                DangerOutcome.SOLVED,
                DangerOutcome.DELETED,
                DangerOutcome.NON_THREAT,
                // Allowed by the user: the danger is
                // suppressed by their own decision, so its
                // deduction is gone — points restored, with
                // the Allowed chip telling why.
                DangerOutcome.ALLOWED,
                // Score truth (Role 5 I-2): claim restoration
                // only when this entry's marginal deduction —
                // recomputed inside the current active set —
                // is above 0. A warning closed while the
                // warning cap was saturated by others had a
                // marginal of 0 and restored nothing.
                -> if (marginalIfActive(entry, activeDangers) > 0) {
                    HistoryPoints.Restored
                } else {
                    HistoryPoints.None
                }
                DangerOutcome.IGNORED,
                DangerOutcome.CONTAINED,
                // Kept safe: never deducted anything, so there
                // is nothing to restore and nothing to show.
                DangerOutcome.KEPT_SAFE,
                // Checked safe: a clean check deducts nothing.
                DangerOutcome.CHECKED_SAFE,
                -> HistoryPoints.None
            }
        }
    }

    /**
     * The plain row model: everything a history row may show,
     * and nothing else. Finding words are string KEYS from
     * Worker D's [PlainThreatLanguage] (label + first plain
     * capability phrase, e.g. "Risky permissions: draw over
     * other apps") — the recorded evidence/reason text never
     * enters the row, so no technical breakdown can leak onto
     * it. Technical detail stays behind the tap-through
     * recorded-details sheet.
     */
    data class RowData(
        val entryId: String,
        val appName: String,
        /**
         * True when [appName] is really a package name (no label
         * recorded): the row renders it on ONE line with clean
         * ellipsis — package names must never wrap mid-word
         * (Jit, 9 Dec 2026).
         */
        val appNameIsPackage: Boolean = false,
        val packageName: String?,
        /** Plain finding label key, e.g. "v214_label_malware". */
        val labelKey: String,
        /** First plain capability phrase key, when the finding has one. */
        val capabilityKey: String?,
        val status: HistoryStatus,
        /** The one timestamp the row shows (see [eventMsOf]). */
        val eventMs: Long,
        val points: HistoryPoints,
        val isMalware: Boolean,
        /**
         * For ALLOWED rows: the destination the user allowed
         * (domain, else IP) — the row reads "Allowed risky
         * connection · <destination>". Null otherwise.
         */
        val allowedDestination: String? = null,
        /**
         * True when the row offers revoke ("Block again"):
         * an ALLOWED record whose destination is known, so
         * the decision store can re-block it.
         */
        val canRevokeAllow: Boolean = false,
        /**
         * For CHECKED_SAFE rows: true when the check was an
         * app update, false for a new install. Null for
         * every other record.
         */
        val checkedSafeUpdate: Boolean? = null,
    )

    /** Builds the [RowData] for [entry] with its score effect. */
    fun rowDataOf(
        entry: DangerHistoryEntry,
        points: HistoryPoints,
    ): RowData {
        val text = PlainThreatLanguage.textFor(
            entry.toDanger(),
            isDbWarning = entry.id ==
                com.appcontrol.pro.v2.offline.ProtectionDbWarning.DANGER_ID,
        )
        val allowedDestination = if (entry.outcome == DangerOutcome.ALLOWED) {
            entry.destinationHost?.takeIf { it.isNotBlank() }
                ?: entry.destinationIp?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        val displayName = entry.appName ?: entry.title
        return RowData(
            entryId = entry.id,
            appName = displayName,
            appNameIsPackage = displayName == entry.packageName ||
                (displayName.contains('.') && !displayName.contains(' ')),
            packageName = entry.packageName,
            labelKey = text.labelKey,
            capabilityKey = text.capabilityKeys.firstOrNull(),
            status = HistoryStatus.of(entry.outcome),
            eventMs = eventMsOf(entry),
            points = points,
            isMalware = ThreatCategoryClassifier.categoryFor(
                entry.kind, entry.id, entry.severity,
            ) == ThreatCategory.MALWARE,
            allowedDestination = allowedDestination,
            canRevokeAllow = allowedDestination != null &&
                !entry.destinationIp.isNullOrBlank(),
            checkedSafeUpdate = if (entry.outcome == DangerOutcome.CHECKED_SAFE) {
                entry.installCheckUpdate
            } else {
                null
            },
        )
    }
}
