package com.appcontrol.pro.v2.data

import java.util.Locale

/**
 * Per-app battery consumption as a percentage of a full charge
 * (v2.1.4, Jit 10:56 IST), split into background and
 * foreground shares, averaged over a rolling window.
 *
 * Two sources, honestly distinguished:
 *  - Real: Shizuku `dumpsys batterystats` power-use items give
 *    per-app mAh and the window's total discharge. Each app's
 *    percent is its proportional share of the measured drain
 *    (`appMah / totalMah * drainPercent`), so shares sum
 *    sensibly toward the total drain (the remainder is
 *    device-level use: screen, radios, kernel). Daily
 *    snapshots accumulate into 7-day (15-day where data
 *    allows) averages.
 *  - Estimate (no batterystats): measured foreground /
 *    background minutes are weighted into shares of the
 *    observed daily level drain. Always marked estimated
 *    ("≈") — never presented as exact.
 *
 * The BG/FG split allocates each app's total by its measured
 * time weights (foreground minutes vs background minutes:
 * wakelock + foreground-service + traffic-active). An app
 * with power but no measured time attributes to background
 * (it consumed without screen presence). Per app,
 * bgPercent + fgPercent == totalPercent by construction.
 */

/** One app's measured use on one day. */
data class BatteryDayUse(
    val fgMinutes: Double,
    val bgMinutes: Double,
    /** Attributed mAh that day (batterystats); null = not measured. */
    val powerMah: Double? = null,
)

/** One day's batterystats snapshot (persisted for averaging). */
data class BatteryDaySnapshot(
    val epochDay: Long,
    val perPackage: Map<String, BatteryDayUse>,
    /** Sum of all power-use items that day (apps + device), mAh. */
    val totalPowerMah: Double?,
    /** Battery level drop that day, percent points. */
    val drainPercent: Double?,
)

/** Averaged battery percent for one app. */
data class AppBatteryPercent(
    val bgPercent: Double,
    val fgPercent: Double,
    /** Days actually averaged (stated honestly on the badge). */
    val windowDays: Int,
    /** True when estimated without batterystats (badge shows "≈"). */
    val estimated: Boolean,
) {
    val totalPercent: Double get() = bgPercent + fgPercent
}

/**
 * Averaging window: 15 days where data allows, else 7, else
 * however many days exist (labeled as-is).
 */
fun batteryWindowDays(availableDays: Int): Int = when {
    availableDays >= 15 -> 15
    availableDays >= 7 -> 7
    else -> availableDays.coerceAtLeast(0)
}

/** Splits [totalPercent] into (bg, fg) by measured time weights. */
fun splitBatteryPercent(
    totalPercent: Double,
    fgMinutes: Double,
    bgMinutes: Double,
): Pair<Double, Double> {
    val fg = fgMinutes.coerceAtLeast(0.0)
    val bg = bgMinutes.coerceAtLeast(0.0)
    val weight = fg + bg
    if (weight <= 0.0) return totalPercent to 0.0
    val bgPercent = totalPercent * (bg / weight)
    return bgPercent to (totalPercent - bgPercent)
}

/**
 * Real (batterystats) daily averages. A day contributes only
 * when it carries both a power total and a drain percent;
 * days without them are skipped, never fabricated. Apps
 * absent on a contributing day count as 0 that day (daily
 * average over the window). Returns empty when no day is
 * usable — the caller falls back to the estimator.
 */
fun averageBatteryPercents(
    snapshots: List<BatteryDaySnapshot>,
): Map<String, AppBatteryPercent> {
    val usable = snapshots
        .filter { (it.totalPowerMah ?: 0.0) > 0.0 && it.drainPercent != null }
        .sortedBy { it.epochDay }
    if (usable.isEmpty()) return emptyMap()
    val window = batteryWindowDays(usable.size)
    val days = usable.takeLast(window)
    val packages = days.flatMap { it.perPackage.keys }.toSet()
    return packages.associateWith { pkg ->
        var bgSum = 0.0
        var fgSum = 0.0
        for (day in days) {
            val use = day.perPackage[pkg] ?: continue
            val mah = use.powerMah ?: continue
            val totalMah = day.totalPowerMah ?: continue
            val drain = day.drainPercent ?: continue
            if (totalMah <= 0.0 || mah <= 0.0) continue
            val dayTotal = (mah / totalMah) * drain
            val (bg, fg) = splitBatteryPercent(dayTotal, use.fgMinutes, use.bgMinutes)
            bgSum += bg
            fgSum += fg
        }
        AppBatteryPercent(
            bgPercent = bgSum / days.size,
            fgPercent = fgSum / days.size,
            windowDays = days.size,
            estimated = false,
        )
    }.filterValues { it.totalPercent > 0.0 }
}

/** Window usage for the no-batterystats estimator. */
data class WindowUsage(
    val fgMinutes: Double,
    val bgMinutes: Double,
)

/** Background minute weight vs a screen-on foreground minute. */
const val BG_MINUTE_WEIGHT: Double = 0.35

/**
 * Estimated percents without batterystats: weighted-minute
 * shares of the observed daily drain. Returns empty when the
 * drain is unknown or no app has measured use — no badge is
 * better than an invented one. Always `estimated = true`.
 */
fun estimateBatteryPercents(
    usage: Map<String, WindowUsage>,
    drainPercentPerDay: Double?,
    windowDays: Int,
): Map<String, AppBatteryPercent> {
    if (drainPercentPerDay == null || drainPercentPerDay <= 0.0) return emptyMap()
    val weights = usage.mapValues { (_, u) ->
        u.fgMinutes.coerceAtLeast(0.0) +
            u.bgMinutes.coerceAtLeast(0.0) * BG_MINUTE_WEIGHT
    }.filterValues { it > 0.0 }
    val totalWeight = weights.values.sum()
    if (totalWeight <= 0.0) return emptyMap()
    return weights.mapValues { (pkg, weight) ->
        val u = usage.getValue(pkg)
        val total = (weight / totalWeight) * drainPercentPerDay
        val (bg, fg) = splitBatteryPercent(
            total,
            fgMinutes = u.fgMinutes,
            bgMinutes = u.bgMinutes * BG_MINUTE_WEIGHT,
        )
        AppBatteryPercent(
            bgPercent = bg,
            fgPercent = fg,
            windowDays = windowDays.coerceAtLeast(1),
            estimated = true,
        )
    }
}

/** One battery-level observation for drain estimation. */
data class BatteryLevelSample(val epochMs: Long, val levelPercent: Int)

/**
 * Observed drain in percent points per day from level
 * samples: total positive drops over the sampled span.
 * Null when the span is under an hour or no drop was
 * observed — the estimator then stays silent.
 */
fun drainPercentPerDay(samples: List<BatteryLevelSample>): Double? {
    if (samples.size < 2) return null
    val sorted = samples.sortedBy { it.epochMs }
    val spanMs = sorted.last().epochMs - sorted.first().epochMs
    if (spanMs < 60L * 60 * 1000) return null
    var drop = 0.0
    for (i in 1 until sorted.size) {
        val delta = sorted[i - 1].levelPercent - sorted[i].levelPercent
        if (delta > 0) drop += delta
    }
    if (drop <= 0.0) return null
    val days = spanMs / (24.0 * 60 * 60 * 1000)
    return (drop / days).coerceIn(0.0, 300.0)
}

/** One-decimal percent figure, locale-aware (e.g. "3.2"). */
fun formatPercentFigure(value: Double, locale: Locale = Locale.getDefault()): String =
    String.format(locale, "%.1f", value.coerceAtLeast(0.0))
