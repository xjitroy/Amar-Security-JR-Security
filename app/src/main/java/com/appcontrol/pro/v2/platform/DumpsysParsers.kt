package com.appcontrol.pro.v2.platform

/**
 * Tolerant parsers for `dumpsys batterystats --checkin` and `dumpsys alarm`
 * output (feasibility-android.md §7). Both formats evolve across Android
 * versions and are UNVERIFIED on the Vivo T4 5G build, so every parser
 * fails soft: unrecognized input yields empty maps / null, never a crash,
 * and the scan simply skips the battery-excess check with a note.
 */
object DumpsysParsers {

    /** Parsed batterystats checkin: per-UID wakelock totals + battery realtime. */
    data class BatterystatsParse(
        /** UID → total partial-wakelock milliseconds since last charge. */
        val wakelockMsByUid: Map<Int, Long>,
        /** Battery realtime (ms since last charge) when found; null otherwise. */
        val batteryRealtimeMs: Long?,
        /**
         * UID → attributed power use in mAh since last charge, from
         * `pwi` (power use item) records (v2.1.4 battery %). Only
         * app UIDs (>= 10000) are kept per-UID; device-level items
         * still count into [totalPowerMah].
         */
        val powerMahByUid: Map<Int, Double> = emptyMap(),
        /** Sum of every `pwi` power value (apps + device items), mAh. */
        val totalPowerMah: Double = 0.0,
        /**
         * Battery level drop (percent points) over the stats
         * window from the `dc` discharge record; null when the
         * record is absent or unparseable.
         */
        val dischargePercent: Double? = null,
    )

    /**
     * Parses wakelock (`wl`) records from checkin CSV. Record shape:
     * `9,<uid>,<aggregation>,wl,<name>,<totalMs>,<count>,...`
     * The `bt` record carries battery realtime; the largest plausible
     * millisecond field on that line is taken as realtime.
     */
    fun parseBatterystatsCheckin(text: String?): BatterystatsParse {
        if (text.isNullOrBlank()) return BatterystatsParse(emptyMap(), null)
        val wakelocks = mutableMapOf<Int, Long>()
        var realtimeMs: Long? = null
        // Power use items arrive per aggregation ("i" = since
        // last charge totals, "l"/"c" = last/current partial
        // windows). Prefer "i" so partial windows never double
        // count; fall back to whichever aggregation exists.
        val powerByAgg = mutableMapOf<String, MutableMap<Int, Double>>()
        val totalByAgg = mutableMapOf<String, Double>()
        var dischargePercent: Double? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val fields = line.split(',')
            if (fields.size < 4) continue
            val uid = fields.getOrNull(1)?.toIntOrNull() ?: continue
            when (fields.getOrNull(3)) {
                "wl" -> {
                    // fields: 9, uid, agg, wl, name, totalMs, count, ...
                    val totalMs = fields.getOrNull(5)?.toLongOrNull() ?: continue
                    if (totalMs > 0) {
                        wakelocks[uid] = (wakelocks[uid] ?: 0L) + totalMs
                    }
                }
                "bt" -> {
                    // Battery totals line: numeric fields include realtime/uptime ms.
                    val candidate = fields.drop(4).mapNotNull { it.toLongOrNull() }
                        .filter { it in 1..(366L * 24 * 60 * 60 * 1000) }
                        .maxOrNull()
                    if (candidate != null) realtimeMs = candidate
                }
                "pwi" -> {
                    // fields: 9, uid, agg, pwi, itemName, powerMah
                    val power = fields.getOrNull(5)?.toDoubleOrNull() ?: continue
                    if (power <= 0.0 || power > 100_000.0) continue
                    val agg = fields.getOrNull(2) ?: "i"
                    totalByAgg[agg] = (totalByAgg[agg] ?: 0.0) + power
                    if (uid >= 10_000) {
                        val byUid = powerByAgg.getOrPut(agg) { mutableMapOf() }
                        byUid[uid] = (byUid[uid] ?: 0.0) + power
                    }
                }
                "dc" -> {
                    // Discharge record: start/end battery levels
                    // lead the numeric fields (0..100).
                    val levels = fields.drop(4).mapNotNull { it.toDoubleOrNull() }
                        .filter { it in 0.0..100.0 }
                    if (levels.size >= 2 && levels[0] > levels[1]) {
                        dischargePercent = levels[0] - levels[1]
                    }
                }
            }
        }
        val agg = when {
            powerByAgg.containsKey("i") -> "i"
            totalByAgg.isNotEmpty() -> totalByAgg.maxByOrNull { it.value }?.key
            else -> null
        }
        return BatterystatsParse(
            wakelockMsByUid = wakelocks,
            batteryRealtimeMs = realtimeMs,
            powerMahByUid = agg?.let { powerByAgg[it] } ?: emptyMap(),
            totalPowerMah = agg?.let { totalByAgg[it] } ?: 0.0,
            dischargePercent = dischargePercent,
        )
    }

    /**
     * Normalizes wakelock time to minutes per 24 h. Without a realtime
     * anchor the raw minutes are returned (the evidence string says
     * "since last charge" in that case via the caller's note).
     */
    fun wakelockMinutesPer24h(wakelockMs: Long, batteryRealtimeMs: Long?): Double {
        val minutes = wakelockMs / 60_000.0
        if (batteryRealtimeMs == null || batteryRealtimeMs <= 0) return minutes
        val dayMs = 24.0 * 60 * 60 * 1000
        return minutes * (dayMs / batteryRealtimeMs.toDouble())
    }

    private val WAKE_COUNT_REGEX = Regex("""(\d+)\s*(?:wakes|wakeups|wake-ups)\b""", RegexOption.IGNORE_CASE)
    private val PACKAGE_REGEX = Regex("""[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+""")

    /**
     * Parses per-package alarm wakeup counts from `dumpsys alarm` stats
     * lines, e.g. `+1h2m3s 42 wakes 123 alarms: u0a123:com.example.app`.
     * Returns package → wakeup count over the stats window. The caller
     * normalizes to per-day using the window when known; without a window
     * the count is treated as "since boot" and divided by uptime days.
     */
    fun parseAlarmWakeups(text: String?): Map<String, Long> {
        if (text.isNullOrBlank()) return emptyMap()
        val out = mutableMapOf<String, Long>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val wakeMatch = WAKE_COUNT_REGEX.find(line) ?: continue
            val wakes = wakeMatch.groupValues[1].toLongOrNull() ?: continue
            // Package appears after "u0aNNN:" or as a bare token on the line.
            val pkg = PACKAGE_REGEX.findAll(line)
                .map { it.value }
                .lastOrNull { candidate -> candidate.contains('.') && !candidate.endsWith(".alarm") }
                ?: continue
            out[pkg] = maxOf(out[pkg] ?: 0L, wakes)
        }
        return out
    }

    /**
     * Converts a since-boot wakeup count to wakeups/day using device uptime.
     * Uptime under a day yields the raw count (conservative: a fresh boot
     * with 500 wakeups already proves excess).
     */
    fun wakeupsPerDay(totalWakeups: Long, uptimeMs: Long): Double {
        if (uptimeMs <= 0) return totalWakeups.toDouble()
        val days = uptimeMs.toDouble() / (24.0 * 60 * 60 * 1000)
        return if (days < 1.0) totalWakeups.toDouble() else totalWakeups / days
    }
}
