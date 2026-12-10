package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.BulkAppItem
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Usage ranking for the bulk lists (v2.1.4, Jit 10:53 + 10:56 IST).
 *
 * Both lists rank by the daily metric the screen is about, most
 * first: Notification Control by notifications per day, Background
 * Data by background-data bytes per day. System apps rank in the
 * same unified order — whichever app is used more comes first,
 * system or not (visibility is still governed by the
 * Show-system-apps toggle, never by rank).
 *
 * The daily metric is a real average over the observed window
 * (see [DailyMetric]): notification counts over the days the
 * listener actually observed, background bytes over the 7-day
 * NetworkStats window. Partial observation is marked estimated
 * ("≈" in the UI) — an estimate is never presented as exact.
 *
 * Ordering is a total order (metric desc, tie-break desc, name,
 * package) so the list never reshuffles on recomposition, and
 * search filters the already-ranked list without reordering it.
 * Sorting runs off the main thread in the ViewModel; the cached
 * order renders instantly and refreshes when usage data updates.
 */
data class BulkRankScore(
    /** Daily metric: notifications/day or background bytes/day. */
    val primary: Double,
    /** Tie-break: foreground minutes today, else the screen metric. */
    val secondary: Double,
)

/**
 * A per-day average with its honest provenance.
 *
 * [windowDays] is the real observation window the average was
 * computed over (shown in row details, e.g. "7-day avg").
 * [estimated] is true when the window is partial (listener bound
 * fewer days than requested, or only today's partial data could
 * be measured) — the UI prefixes "≈" in that case.
 */
data class DailyMetric(
    val perDay: Double,
    val windowDays: Int,
    val estimated: Boolean,
)

/**
 * Days of notification observation actually available: from the
 * earliest day the listener recorded anything through today,
 * capped at the requested window. Null [countingSince] (listener
 * never recorded) means no observation at all — 0.
 */
fun observedWindowDays(countingSince: LocalDate?, today: LocalDate, requestedDays: Int): Int {
    if (countingSince == null || requestedDays <= 0) return 0
    val elapsed = ChronoUnit.DAYS.between(countingSince, today) + 1
    return elapsed.coerceIn(1L, requestedDays.toLong()).toInt()
}

/**
 * Notifications-per-day over the observed window. Returns null
 * when nothing was observed ([observedDays] <= 0) so the row
 * shows no badge instead of a fabricated rate.
 */
fun notificationDailyMetric(newInPeriod: Int, requestedDays: Int, observedDays: Int): DailyMetric? {
    if (observedDays <= 0 || requestedDays <= 0) return null
    val window = observedDays.coerceIn(1, requestedDays)
    return DailyMetric(
        perDay = newInPeriod.toDouble() / window,
        windowDays = window,
        estimated = window < requestedDays,
    )
}

/**
 * Background-data bytes per day. The 7-day NetworkStats total is
 * the measured average (not an estimate). When the 7-day query is
 * unavailable but today's bytes were measured, today's partial
 * figure stands in as an estimate. No measurement at all → null.
 */
fun dataDailyMetric(bytes7d: Long?, bytesToday: Long, netKnown: Boolean): DailyMetric? = when {
    bytes7d != null -> DailyMetric(
        perDay = bytes7d.toDouble() / 7.0,
        windowDays = 7,
        estimated = false,
    )
    netKnown -> DailyMetric(
        perDay = bytesToday.toDouble(),
        windowDays = 1,
        estimated = true,
    )
    else -> null
}

/**
 * Rank score for one row. [metricPerDay] is the screen's daily
 * metric (null = unmeasured, ranks last among equals).
 * [foregroundMinutes] (UsageStats, when granted) breaks ties by
 * real foreground use; without it [metricSecondary] (traffic
 * activity / today's count) breaks ties.
 */
fun bulkRankScore(
    metricPerDay: Double?,
    foregroundMinutes: Double?,
    metricSecondary: Double,
): BulkRankScore = BulkRankScore(
    primary = metricPerDay ?: 0.0,
    secondary = foregroundMinutes ?: metricSecondary,
)

/** Total order: most-used first; deterministic across refreshes. */
val bulkRankComparator: Comparator<BulkAppItem> =
    compareByDescending<BulkAppItem> { it.rankPrimary }
        .thenByDescending { it.rankSecondary }
        .thenBy { it.appName.lowercase() }
        .thenBy { it.packageName }

/** Ranked copy of [items]; the input order is irrelevant. */
fun rankBulkApps(items: List<BulkAppItem>): List<BulkAppItem> =
    items.sortedWith(bulkRankComparator)
