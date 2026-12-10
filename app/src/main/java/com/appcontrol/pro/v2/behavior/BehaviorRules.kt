package com.appcontrol.pro.v2.behavior

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.ScanThresholds
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Behavior-anomaly heuristics (pure logic, unit-tested).
 *
 * Each app is judged against ITS OWN 7-day baseline (median of the
 * previous 7 covered days) plus absolute floors, so a chat app that
 * always syncs is not flagged for being a chat app — only for changing
 * its behavior or for heavy background work while unused.
 *
 * Sensitivity scales absolute thresholds (bytes, counts, minutes):
 * LOW ×1.5 (fewer findings), NORMAL ×1.0, HIGH ×0.6 (more findings).
 * Ratios (upload dominance 3×, spike 4×/8×) and time windows (3 days
 * unused, 7-day install window, 48 h grant window) are fixed.
 *
 * Unknown data never fires a rule: every rule checks the coverage flags
 * on [DayValues] first (missing Usage Access ≠ zero usage).
 *
 * Battery findings are ESTIMATES by construction — Android does not expose
 * exact per-app battery attribution to normal apps — and every string
 * they produce says so.
 */

// ---------------------------------------------------------------------------
// Sensitivity
// ---------------------------------------------------------------------------

enum class Sensitivity(val multiplier: Double) {
    LOW(1.5),
    NORMAL(1.0),
    HIGH(0.6),
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/** One day of measured behavior for one app (pure projection of a DB row). */
data class DayValues(
    val bgRxBytes: Long = 0,
    val bgTxBytes: Long = 0,
    val fgRxBytes: Long = 0,
    val fgTxBytes: Long = 0,
    val notifNew: Int = 0,
    val notifEvents: Int = 0,
    val wakeups: Int = 0,
    val wakelockMinutes: Double = 0.0,
    val bgActiveMinutesEst: Double = 0.0,
    val lastUsedMs: Long = 0,
    val launches: Int = 0,
    val netKnown: Boolean = false,
    val usageKnown: Boolean = false,
    val notifKnown: Boolean = false,
    val wakeupsKnown: Boolean = false,
) {
    val bgBytes: Long get() = bgRxBytes + bgTxBytes
    val fgBytes: Long get() = fgRxBytes + fgTxBytes

    companion object {
        fun fromRow(row: BehaviorDayRow): DayValues = DayValues(
            bgRxBytes = row.bgRxBytes,
            bgTxBytes = row.bgTxBytes,
            fgRxBytes = row.fgRxBytes,
            fgTxBytes = row.fgTxBytes,
            notifNew = row.notifNew,
            notifEvents = row.notifEvents,
            wakeups = row.wakeups,
            wakelockMinutes = row.wakelockMinutes,
            bgActiveMinutesEst = row.bgActiveMinutesEst,
            lastUsedMs = row.lastUsedMs,
            launches = row.launches,
            netKnown = row.netKnown,
            usageKnown = row.usageKnown,
            notifKnown = row.notifKnown,
            wakeupsKnown = row.wakeupsKnown,
        )
    }
}

/** Everything the rules need for one app. */
data class AppBehaviorInput(
    val app: AppRef,
    /** Today's values, or null when nothing was collected today. */
    val today: DayValues?,
    /** Previous days (oldest first), up to 7; coverage flags filter medians. */
    val baselineDays: List<DayValues>,
    /** New notifications today during 00:00–05:59 local (listener hourly buckets). */
    val nightNotifToday: Int,
    /** Dangerous-permission grants detected in the last 48 h. */
    val recentGrants: List<PermissionGrant>,
    val nowMs: Long,
    /**
     * Verified app purpose (v2.1.3 context-aware verification):
     * purpose-normal grants never feed the permission-change rule.
     * Defaults keep legacy behavior until the engine wires the
     * [com.appcontrol.pro.v2.engine.PermissionContext] through.
     */
    val purpose: com.appcontrol.pro.v2.engine.AppPurpose =
        com.appcontrol.pro.v2.engine.AppPurpose.UNKNOWN,
    val purposeConfidence: com.appcontrol.pro.v2.engine.PurposeConfidence =
        com.appcontrol.pro.v2.engine.PurposeConfidence.LOW,
) {
    /** True when usage data proves the app was never opened (no last-used, no launches). */
    val neverOpened: Boolean
        get() {
            val t = today ?: return false
            return t.usageKnown && t.lastUsedMs <= 0L && t.launches <= 0 &&
                baselineDays.none { it.lastUsedMs > 0L || it.launches > 0 }
        }

    /** Most recent last-used across today + baseline (0 = never / unknown). */
    val lastUsedMs: Long
        get() = max(today?.lastUsedMs ?: 0L, baselineDays.maxOfOrNull { it.lastUsedMs } ?: 0L)

    /** Days since the app was last opened; never-opened apps age from install. */
    val daysSinceOpened: Double
        get() {
            val anchor = if (lastUsedMs > 0L) lastUsedMs else app.firstInstallMs
            return (nowMs - anchor).toDouble() / DAY_MS
        }
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

enum class BehaviorRule(val key: String) {
    BG_ACTIVE_UNUSED("bg-active-unused"),
    BG_UPLOAD_HEAVY("bg-upload-heavy"),
    SPIKE_VS_BASELINE("spike-vs-baseline"),
    ACTIVE_BEFORE_FIRST_OPEN("active-before-first-open"),
    FREQUENT_WAKEUPS("frequent-wakeups"),
    NOTIF_BURST("notif-burst"),
    PERMISSION_CHANGE_ACTIVITY("permission-change-activity"),
    EXCESS_BG_BATTERY_EST("excess-bg-battery-est"),
}

/** One behavior finding with real-number evidence. */
data class BehaviorFinding(
    val app: AppRef,
    val rule: BehaviorRule,
    val severity: DangerSeverity,
    val title: String,
    val explanation: String,
    val evidence: String,
    /** Machine-readable metrics behind the evidence (bytes, counts, multiples). */
    val metrics: Map<String, Double> = emptyMap(),
    /** True for battery-estimate findings (labeled as estimates everywhere). */
    val isEstimate: Boolean = false,
) {
    /** Maps to a scan [Danger]: rule h → EXCESS_BG_BATTERY, the rest → BEHAVIOR_ANOMALY. */
    fun toDanger(): Danger = Danger(
        id = "behavior-${rule.key}-${app.packageName}",
        app = app,
        kind = if (rule == BehaviorRule.EXCESS_BG_BATTERY_EST) {
            DangerKind.EXCESS_BG_BATTERY
        } else {
            DangerKind.BEHAVIOR_ANOMALY
        },
        severity = severity,
        title = title,
        reason = explanation,
        evidence = evidence,
        action = when (rule) {
            BehaviorRule.BG_ACTIVE_UNUSED,
            BehaviorRule.BG_UPLOAD_HEAVY,
            BehaviorRule.SPIKE_VS_BASELINE,
            BehaviorRule.ACTIVE_BEFORE_FIRST_OPEN -> DangerAction.RESTRICT_BG_DATA
            BehaviorRule.FREQUENT_WAKEUPS,
            BehaviorRule.EXCESS_BG_BATTERY_EST -> DangerAction.DISABLE_BG_BATTERY
            BehaviorRule.NOTIF_BURST -> DangerAction.DISABLE_NOTIFICATIONS
            BehaviorRule.PERMISSION_CHANGE_ACTIVITY -> DangerAction.OPEN_SETTINGS
        },
        // Checker D-7: structured facts so Technical details
        // localize (BN) instead of falling back to English.
        evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
            behaviorRule = rule.key,
            behaviorMetrics = metrics,
            wakelockMinPer24h = metrics["wakelockMinutes"],
            alarmWakeupsPerDay = metrics["wakeups"],
        ),
    )
}

/** One row of a "top offenders" list (real numbers; battery rows are estimates). */
data class OffenderStat(
    val app: AppRef,
    val primaryMetricLabel: String,
    val secondaryLabel: String,
    val trendLabel: String,
    val isEstimate: Boolean = false,
    val ignored: Boolean = false,
    /** Sort key behind the ranking (bytes / count / battery score). */
    val sortValue: Double = 0.0,
)

/** Top-10 offender lists for the dashboard / behavior screen. */
data class Offenders(
    val topBgBattery: List<OffenderStat>,
    val topNotifications: List<OffenderStat>,
    val topBgData: List<OffenderStat>,
) {
    companion object {
        val EMPTY = Offenders(emptyList(), emptyList(), emptyList())
    }
}

// ---------------------------------------------------------------------------
// Thresholds
// ---------------------------------------------------------------------------

object BehaviorThresholds {
    const val MB: Long = 1024L * 1024

    // a. BG_ACTIVE_UNUSED
    const val UNUSED_BG_BYTES: Long = 5 * MB
    const val UNUSED_DAYS = 3.0

    // b. BG_UPLOAD_HEAVY
    const val UPLOAD_BG_TX_BYTES: Long = 2 * MB
    const val UPLOAD_RATIO = 3.0

    // c. SPIKE_VS_BASELINE
    const val SPIKE_MULTIPLE = 4.0
    const val SPIKE_HIGH_MULTIPLE = 8.0
    const val SPIKE_BG_FLOOR_BYTES: Long = 10 * MB
    const val SPIKE_NOTIF_FLOOR = 30
    const val MIN_BASELINE_DAYS = 3

    // d. ACTIVE_BEFORE_FIRST_OPEN
    const val NEW_APP_BG_BYTES: Long = 1 * MB
    const val NEW_APP_WINDOW_DAYS = 7.0

    // e. FREQUENT_WAKEUPS
    const val WAKEUPS_LOW_PER_DAY = 200
    const val WAKEUPS_MEDIUM_PER_DAY = 500

    // f. NOTIF_BURST
    const val NOTIF_BURST_TODAY = 100
    const val NOTIF_BURST_TODAY_HIGH = 300
    const val NOTIF_BURST_NIGHT = 20
    const val NOTIF_BURST_NIGHT_HIGH = 60

    // g. PERMISSION_CHANGE_ACTIVITY
    const val GRANT_WINDOW_MS: Long = 48L * 60 * 60 * 1000
    const val GRANT_SPIKE_BG_BYTES: Long = 5 * MB
    const val GRANT_SPIKE_BG_BYTES_NO_BASELINE: Long = 10 * MB
    const val GRANT_SPIKE_NOTIF = 30
    const val GRANT_SPIKE_NOTIF_NO_BASELINE = 60

    // h. EXCESS_BG_BATTERY_EST — score = activeMin×1.0 + wakelockMin×1.5 + bgMB×2.0
    const val BATTERY_SCORE_THRESHOLD = 120.0
    const val BATTERY_MIN_ACTIVE_MINUTES = 30.0
    const val BATTERY_WEIGHT_ACTIVE = 1.0
    const val BATTERY_WEIGHT_WAKELOCK = 1.5
    const val BATTERY_WEIGHT_BG_MB = 2.0

    /** Runtime-dangerous permissions whose fresh grant arms rule g. */
    val DANGEROUS_PERMISSIONS: Set<String> = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.BODY_SENSORS",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.ACCESS_MEDIA_LOCATION",
        "android.permission.USE_EXACT_ALARM",
        "android.permission.SCHEDULE_EXACT_ALARM",
    )

    fun scaledBytes(base: Long, sensitivity: Sensitivity): Long =
        (base * sensitivity.multiplier).toLong().coerceAtLeast(1L)

    fun scaledCount(base: Int, sensitivity: Sensitivity): Int =
        (base * sensitivity.multiplier).roundToInt().coerceAtLeast(1)

    fun scaledDouble(base: Double, sensitivity: Sensitivity): Double =
        base * sensitivity.multiplier
}

// ---------------------------------------------------------------------------
// Baseline math (pure)
// ---------------------------------------------------------------------------

const val DAY_MS: Long = 24L * 60 * 60 * 1000

/** Median of [values] (average of the two middle values when even); null when empty. */
fun medianLong(values: List<Long>): Double? {
    if (values.isEmpty()) return null
    val sorted = values.sorted()
    val mid = sorted.size / 2
    return if (sorted.size % 2 == 1) {
        sorted[mid].toDouble()
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

/** Median of [values]; null when empty. */
fun medianDouble(values: List<Double>): Double? {
    if (values.isEmpty()) return null
    val sorted = values.sorted()
    val mid = sorted.size / 2
    return if (sorted.size % 2 == 1) sorted[mid] else (sorted[mid - 1] + sorted[mid]) / 2.0
}

/** 7-day median background bytes over covered baseline days; null without enough history. */
fun baselineMedianBgBytes(baselineDays: List<DayValues>): Double? {
    val covered = baselineDays.filter { it.netKnown }
    if (covered.size < BehaviorThresholds.MIN_BASELINE_DAYS) return null
    return medianLong(covered.map { it.bgBytes })
}

/** 7-day median new-notification count over covered baseline days. */
fun baselineMedianNotif(baselineDays: List<DayValues>): Double? {
    val covered = baselineDays.filter { it.notifKnown }
    if (covered.size < BehaviorThresholds.MIN_BASELINE_DAYS) return null
    return medianLong(covered.map { it.notifNew.toLong() })
}

/** 7-day median battery-estimate score over covered baseline days. */
fun baselineMedianBatteryScore(baselineDays: List<DayValues>): Double? {
    val covered = baselineDays.filter { it.netKnown || it.wakeupsKnown }
    if (covered.size < BehaviorThresholds.MIN_BASELINE_DAYS) return null
    return medianDouble(covered.map { batteryScore(it) })
}

/**
 * Spike test: [today] at/above [floor] AND at least [multiple]× the
 * baseline median. A zero median (app silent all week) requires twice the
 * floor — silence followed by a floor-level blip is not yet a spike.
 */
fun isSpike(today: Double, median: Double?, floor: Double, multiple: Double): Boolean {
    if (median == null || today < floor) return false
    return if (median <= 0.0) today >= floor * 2 else today >= multiple * median
}

/** Display multiple for evidence strings (today ÷ median, median floored at 1). */
fun spikeMultiple(today: Double, median: Double?): Double? =
    median?.let { today / max(it, 1.0) }

/**
 * Estimated background-battery score for one day:
 * `bgActiveMinutesEst×1.0 + wakelockMinutes×1.5 + bgMB×2.0`.
 * A ranking estimate only — Android restricts exact per-app battery
 * attribution, so this score must always be presented as an estimate.
 */
fun batteryScore(day: DayValues): Double {
    val bgMb = day.bgBytes.toDouble() / BehaviorThresholds.MB
    return day.bgActiveMinutesEst * BehaviorThresholds.BATTERY_WEIGHT_ACTIVE +
        day.wakelockMinutes * BehaviorThresholds.BATTERY_WEIGHT_WAKELOCK +
        bgMb * BehaviorThresholds.BATTERY_WEIGHT_BG_MB
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

object BehaviorRules {

    /** Runs every per-app rule (a–g) plus the battery estimate (h) for one app. */
    fun evaluate(input: AppBehaviorInput, sensitivity: Sensitivity): List<BehaviorFinding> {
        val findings = mutableListOf<BehaviorFinding>()
        bgActiveUnused(input, sensitivity)?.let(findings::add)
        bgUploadHeavy(input, sensitivity)?.let(findings::add)
        spikeVsBaseline(input, sensitivity)?.let(findings::add)
        activeBeforeFirstOpen(input, sensitivity)?.let(findings::add)
        frequentWakeups(input, sensitivity)?.let(findings::add)
        notifBurst(input, sensitivity)?.let(findings::add)
        permissionChangeActivity(input, sensitivity)?.let(findings::add)
        excessBgBatteryEst(input, sensitivity)?.let(findings::add)
        return findings
    }

    /** a. Background-active while unused ≥3 days. */
    fun bgActiveUnused(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.netKnown || !today.usageKnown) return null
        val floor = BehaviorThresholds.scaledBytes(BehaviorThresholds.UNUSED_BG_BYTES, sensitivity)
        if (today.bgBytes < floor) return null
        val days = input.daysSinceOpened
        if (days < BehaviorThresholds.UNUSED_DAYS) return null
        val daysText = if (input.neverOpened) {
            "never opened since install ${formatDays(days)} ago"
        } else {
            "last opened ${formatDays(days)} ago"
        }
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.BG_ACTIVE_UNUSED,
            severity = DangerSeverity.MEDIUM,
            title = "Active in background while unused",
            explanation = "${input.app.label} used ${ScanThresholds.formatBytes(today.bgBytes)} " +
                "of background data today although it was $daysText. " +
                "Apps you do not open should not need background data.",
            evidence = "Background data today: ${ScanThresholds.formatBytes(today.bgBytes)} " +
                "(sent ${ScanThresholds.formatBytes(today.bgTxBytes)}, " +
                "received ${ScanThresholds.formatBytes(today.bgRxBytes)}). " +
                "Last opened: $daysText. " +
                "Amar flags unused apps above ${ScanThresholds.formatBytes(floor)} a day.",
            metrics = mapOf(
                "bgBytes" to today.bgBytes.toDouble(),
                "bgTxBytes" to today.bgTxBytes.toDouble(),
                "bgRxBytes" to today.bgRxBytes.toDouble(),
                "daysSinceOpened" to days,
            ),
        )
    }

    /** b. Upload-dominated background traffic (tx ≥ 2 MB and tx > 3× rx). */
    fun bgUploadHeavy(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.netKnown) return null
        val floor = BehaviorThresholds.scaledBytes(BehaviorThresholds.UPLOAD_BG_TX_BYTES, sensitivity)
        if (today.bgTxBytes < floor) return null
        val ratio = if (today.bgRxBytes > 0) {
            today.bgTxBytes.toDouble() / today.bgRxBytes
        } else {
            Double.POSITIVE_INFINITY
        }
        if (ratio <= BehaviorThresholds.UPLOAD_RATIO) return null
        val ratioText = if (ratio.isInfinite()) {
            "with no background download at all"
        } else {
            "%.1f× its background download".format(ratio)
        }
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.BG_UPLOAD_HEAVY,
            severity = DangerSeverity.MEDIUM,
            title = "Heavy background uploads",
            explanation = "${input.app.label} uploaded ${ScanThresholds.formatBytes(today.bgTxBytes)} " +
                "in the background today — $ratioText. Upload-heavy background traffic " +
                "can mean syncing, backups, or data leaving the phone; check what it sends.",
            evidence = "Sent in the background today: ${ScanThresholds.formatBytes(today.bgTxBytes)}. " +
                "Received in the background: ${ScanThresholds.formatBytes(today.bgRxBytes)}. " +
                "That is ${if (ratio.isInfinite()) "sending with nothing received back" else "%.1f times more sent than received".format(ratio)}. " +
                "Amar flags this above ${ScanThresholds.formatBytes(floor)} sent.",
            metrics = mapOf(
                "bgTxBytes" to today.bgTxBytes.toDouble(),
                "bgRxBytes" to today.bgRxBytes.toDouble(),
                "uploadRatio" to if (ratio.isInfinite()) -1.0 else ratio,
            ),
        )
    }

    /** c. Today's background data or notifications spiked vs the 7-day median. */
    fun spikeVsBaseline(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        val bgMedian = baselineMedianBgBytes(input.baselineDays)
        val notifMedian = baselineMedianNotif(input.baselineDays)
        val bgFloor = BehaviorThresholds.scaledBytes(BehaviorThresholds.SPIKE_BG_FLOOR_BYTES, sensitivity)
        val notifFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.SPIKE_NOTIF_FLOOR, sensitivity)

        val bgSpike = today.netKnown && isSpike(
            today.bgBytes.toDouble(), bgMedian, bgFloor.toDouble(),
            BehaviorThresholds.SPIKE_MULTIPLE,
        )
        val notifSpike = today.notifKnown && isSpike(
            today.notifNew.toDouble(), notifMedian, notifFloor.toDouble(),
            BehaviorThresholds.SPIKE_MULTIPLE,
        )
        if (!bgSpike && !notifSpike) return null

        val bgMultiple = spikeMultiple(today.bgBytes.toDouble(), bgMedian)
        val notifMultiple = spikeMultiple(today.notifNew.toDouble(), notifMedian)
        val worstMultiple = max(
            if (bgSpike) bgMultiple ?: 0.0 else 0.0,
            if (notifSpike) notifMultiple ?: 0.0 else 0.0,
        )
        val severity = if (worstMultiple >= BehaviorThresholds.SPIKE_HIGH_MULTIPLE) {
            DangerSeverity.HIGH
        } else {
            DangerSeverity.MEDIUM
        }
        val parts = mutableListOf<String>()
        val evidenceParts = mutableListOf<String>()
        if (bgSpike) {
            parts += "background data jumped to ${ScanThresholds.formatBytes(today.bgBytes)} today " +
                "(${formatMultiple(bgMultiple)} its usual level of ${ScanThresholds.formatBytes((bgMedian ?: 0.0).toLong())} a day)"
            evidenceParts += "Background data today ${ScanThresholds.formatBytes(today.bgBytes)}, " +
                "usual level ${ScanThresholds.formatBytes((bgMedian ?: 0.0).toLong())} a day " +
                "(${formatMultiple(bgMultiple)})"
        }
        if (notifSpike) {
            parts += "notifications jumped to ${today.notifNew} today " +
                "(${formatMultiple(notifMultiple)} its usual level of ${formatMedian(notifMedian)} a day)"
            evidenceParts += "Notifications today ${today.notifNew}, " +
                "usual level ${formatMedian(notifMedian)} a day (${formatMultiple(notifMultiple)})"
        }
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.SPIKE_VS_BASELINE,
            severity = severity,
            title = "Sudden behavior change",
            explanation = "${input.app.label}'s ${parts.joinToString(" and ")}. " +
                "A sudden change from an app's own normal pattern is worth a look — " +
                "it can follow an update, a new permission, or unwanted activity.",
            evidence = evidenceParts.joinToString(". ") +
                ". Amar flags sudden jumps of ${BehaviorThresholds.SPIKE_MULTIPLE} times " +
                "the usual level or more.",
            metrics = mapOf(
                "bgBytes" to today.bgBytes.toDouble(),
                "bgMedian" to (bgMedian ?: -1.0),
                "bgMultiple" to (bgMultiple ?: -1.0),
                "notifNew" to today.notifNew.toDouble(),
                "notifMedian" to (notifMedian ?: -1.0),
                "notifMultiple" to (notifMultiple ?: -1.0),
            ),
        )
    }

    /** d. Newly installed (≤7 days), never opened, yet already using background data. */
    fun activeBeforeFirstOpen(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.netKnown || !input.neverOpened) return null
        val installAgeDays = (input.nowMs - input.app.firstInstallMs).toDouble() / DAY_MS
        if (installAgeDays < 0 || installAgeDays > BehaviorThresholds.NEW_APP_WINDOW_DAYS) return null
        val floor = BehaviorThresholds.scaledBytes(BehaviorThresholds.NEW_APP_BG_BYTES, sensitivity)
        if (today.bgBytes < floor) return null
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.ACTIVE_BEFORE_FIRST_OPEN,
            severity = DangerSeverity.MEDIUM,
            title = "Active before first open",
            explanation = "${input.app.label} was installed ${formatDays(installAgeDays)} ago and has " +
                "never been opened, yet it already used ${ScanThresholds.formatBytes(today.bgBytes)} " +
                "of background data today. An app you never launched should stay quiet.",
            evidence = "Installed ${formatDays(installAgeDays)} ago and never opened. " +
                "Background data today: ${ScanThresholds.formatBytes(today.bgBytes)} " +
                "(sent ${ScanThresholds.formatBytes(today.bgTxBytes)}). " +
                "Amar flags never-opened apps above ${ScanThresholds.formatBytes(floor)} a day.",
            metrics = mapOf(
                "bgBytes" to today.bgBytes.toDouble(),
                "installAgeDays" to installAgeDays,
            ),
        )
    }

    /** e. Frequent alarm wakeups with background activity present. */
    fun frequentWakeups(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.wakeupsKnown) return null
        val lowFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.WAKEUPS_LOW_PER_DAY, sensitivity)
        val mediumFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.WAKEUPS_MEDIUM_PER_DAY, sensitivity)
        if (today.wakeups < lowFloor) return null
        val bgPresent = (today.netKnown && today.bgBytes > 0) || today.bgActiveMinutesEst > 0
        if (!bgPresent) return null
        val severity = if (today.wakeups >= mediumFloor) DangerSeverity.MEDIUM else DangerSeverity.LOW
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.FREQUENT_WAKEUPS,
            severity = severity,
            title = "Wakes the phone very often",
            explanation = "${input.app.label} woke the phone about ${today.wakeups} times today " +
                "and was active in the background. Frequent wakeups drain battery even " +
                "when the screen is off.",
            evidence = "Woke the phone about ${today.wakeups} times today (estimate). " +
                "Background data: ${if (today.netKnown) ScanThresholds.formatBytes(today.bgBytes) else "unknown"}. " +
                "Estimated background activity: ${ScanThresholds.formatMinutes(today.bgActiveMinutesEst)}. " +
                "Amar flags apps above $lowFloor wakeups a day.",
            metrics = mapOf(
                "wakeups" to today.wakeups.toDouble(),
                "bgBytes" to today.bgBytes.toDouble(),
            ),
        )
    }

    /** f. Notification burst: extreme today count, night burst, or spike vs baseline. */
    fun notifBurst(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.notifKnown) return null
        val todayFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.NOTIF_BURST_TODAY, sensitivity)
        val todayHigh = BehaviorThresholds.scaledCount(BehaviorThresholds.NOTIF_BURST_TODAY_HIGH, sensitivity)
        val nightFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.NOTIF_BURST_NIGHT, sensitivity)
        val nightHigh = BehaviorThresholds.scaledCount(BehaviorThresholds.NOTIF_BURST_NIGHT_HIGH, sensitivity)
        val spikeFloor = BehaviorThresholds.scaledCount(BehaviorThresholds.SPIKE_NOTIF_FLOOR, sensitivity)
        val median = baselineMedianNotif(input.baselineDays)
        val multiple = spikeMultiple(today.notifNew.toDouble(), median)

        val todayHit = today.notifNew >= todayFloor
        val nightHit = input.nightNotifToday >= nightFloor
        val spikeHit = isSpike(
            today.notifNew.toDouble(), median, spikeFloor.toDouble(),
            BehaviorThresholds.SPIKE_MULTIPLE,
        )
        if (!todayHit && !nightHit && !spikeHit) return null

        val high = today.notifNew >= todayHigh ||
            input.nightNotifToday >= nightHigh ||
            (spikeHit && (multiple ?: 0.0) >= BehaviorThresholds.SPIKE_HIGH_MULTIPLE)
        val reasons = mutableListOf<String>()
        if (todayHit) reasons += "${today.notifNew} new notifications today"
        if (nightHit) reasons += "${input.nightNotifToday} of them arrived at night (00:00–05:59)"
        if (spikeHit) reasons += "${formatMultiple(multiple)} its usual level of ${formatMedian(median)} a day"
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.NOTIF_BURST,
            severity = if (high) DangerSeverity.HIGH else DangerSeverity.MEDIUM,
            title = "Notification burst",
            explanation = "${input.app.label} sent ${reasons.joinToString(", ")}. " +
                "Bursts like this are usually marketing or a misbehaving sync; " +
                "you can silence the app without uninstalling it.",
            evidence = "New notifications today: ${today.notifNew} " +
                "(${input.nightNotifToday} of them at night, 12–6 AM). " +
                "Usual level: about ${formatMedian(median)} new a day over the last 7 days. " +
                "Amar flags bursts above $todayFloor a day or $nightFloor at night.",
            metrics = mapOf(
                "notifNew" to today.notifNew.toDouble(),
                "notifEvents" to today.notifEvents.toDouble(),
                "nightNotif" to input.nightNotifToday.toDouble(),
                "notifMedian" to (median ?: -1.0),
                "notifMultiple" to (multiple ?: -1.0),
            ),
        )
    }

    /** g. Fresh dangerous-permission grant (≤48 h) followed by a bg/notif spike. */
    fun permissionChangeActivity(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        // v2.1.3 purpose gate: a grant that is normal for the app's
        // verified purpose (a banking app receiving SMS access) is
        // not an anomaly signal, however busy the app gets after.
        val purposeContext = com.appcontrol.pro.v2.engine.PermissionContext(
            purpose = input.purpose,
            confidence = input.purposeConfidence,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.USER,
            roles = emptySet(),
            sideloaded = ScanThresholds.isSideloaded(input.app),
            trustedStore = false,
            signerMatchesPurpose = false,
            targetSdk = 0,
        )
        val grants = input.recentGrants.filter {
            it.permission in BehaviorThresholds.DANGEROUS_PERMISSIONS &&
                input.nowMs - it.detectedAtMs in 0..BehaviorThresholds.GRANT_WINDOW_MS &&
                com.appcontrol.pro.v2.engine.PurposePermissions.fit(
                    purposeContext, it.permission,
                ) != com.appcontrol.pro.v2.engine.PermissionFit.NORMAL
        }
        if (grants.isEmpty()) return null

        val bgMedian = baselineMedianBgBytes(input.baselineDays)
        val notifMedian = baselineMedianNotif(input.baselineDays)
        // "Spike after grant": with a baseline, the usual 4×-median spike
        // test against the grant floors; without one, a higher absolute
        // floor (a brand-new grant followed by heavy activity is itself
        // the signal when no history exists yet).
        val bgSpike = today.netKnown && run {
            val floor = BehaviorThresholds.scaledBytes(
                BehaviorThresholds.GRANT_SPIKE_BG_BYTES, sensitivity,
            ).toDouble()
            val noBaselineFloor = BehaviorThresholds.scaledBytes(
                BehaviorThresholds.GRANT_SPIKE_BG_BYTES_NO_BASELINE, sensitivity,
            ).toDouble()
            if (bgMedian != null) {
                isSpike(today.bgBytes.toDouble(), bgMedian, floor, BehaviorThresholds.SPIKE_MULTIPLE)
            } else {
                today.bgBytes >= noBaselineFloor
            }
        }
        val notifSpike = today.notifKnown && run {
            val floor = BehaviorThresholds.scaledCount(
                BehaviorThresholds.GRANT_SPIKE_NOTIF, sensitivity,
            ).toDouble()
            val noBaselineFloor = BehaviorThresholds.scaledCount(
                BehaviorThresholds.GRANT_SPIKE_NOTIF_NO_BASELINE, sensitivity,
            ).toDouble()
            if (notifMedian != null) {
                isSpike(today.notifNew.toDouble(), notifMedian, floor, BehaviorThresholds.SPIKE_MULTIPLE)
            } else {
                today.notifNew >= noBaselineFloor
            }
        }
        if (!bgSpike && !notifSpike) return null

        // Plain phrases (v2.1.4): these reach the explanation and
        // evidence the user reads — never raw permission ids.
        val permNames = grants.map {
            com.appcontrol.pro.v2.engine.PurposePermissions.permissionPhrase(it.permission)
        }.distinct()
        val newest = grants.maxOf { it.detectedAtMs }
        val hoursAgo = (input.nowMs - newest).toDouble() / (60.0 * 60 * 1000)
        val activity = mutableListOf<String>()
        if (bgSpike) {
            activity += "background data reached ${ScanThresholds.formatBytes(today.bgBytes)} today" +
                (bgMedian?.let { " (usual level ${ScanThresholds.formatBytes(it.toLong())} a day)" } ?: "")
        }
        if (notifSpike) {
            activity += "notifications reached ${today.notifNew} today" +
                (notifMedian?.let { " (usual level ${formatMedian(it)} a day)" } ?: "")
        }
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.PERMISSION_CHANGE_ACTIVITY,
            // v2.1.3 calibration: HIGH for unknown-purpose /
            // sideloaded apps; a known-purpose store app with an
            // anomalous grant + spike warns at MEDIUM.
            severity = if (
                input.purpose == com.appcontrol.pro.v2.engine.AppPurpose.UNKNOWN ||
                input.purposeConfidence == com.appcontrol.pro.v2.engine.PurposeConfidence.LOW ||
                ScanThresholds.isSideloaded(input.app)
            ) {
                DangerSeverity.HIGH
            } else {
                DangerSeverity.MEDIUM
            },
            title = "New permission, then sudden activity",
            explanation = "${input.app.label} was newly allowed to ${permNames.joinToString(", ")} " +
                "about ${"%.0f".format(hoursAgo)} hours ago, and since then " +
                "${activity.joinToString(" and ")}. Review whether it really needs this access.",
            evidence = "Newly allowed: it can ${permNames.joinToString(", ")} " +
                "(granted about ${"%.1f".format(hoursAgo)} hours ago). " +
                activity.joinToString(". ") + ".",
            metrics = mapOf(
                "hoursSinceGrant" to hoursAgo,
                "bgBytes" to today.bgBytes.toDouble(),
                "notifNew" to today.notifNew.toDouble(),
            ),
        )
    }

    /** h. Estimated excess background battery (score over threshold). */
    fun excessBgBatteryEst(input: AppBehaviorInput, sensitivity: Sensitivity): BehaviorFinding? {
        val today = input.today ?: return null
        if (!today.netKnown && !today.wakeupsKnown) return null
        val score = batteryScore(today)
        val threshold = BehaviorThresholds.scaledDouble(
            BehaviorThresholds.BATTERY_SCORE_THRESHOLD, sensitivity,
        )
        val minActive = BehaviorThresholds.scaledDouble(
            BehaviorThresholds.BATTERY_MIN_ACTIVE_MINUTES, sensitivity,
        )
        if (score < threshold) return null
        if (today.bgActiveMinutesEst < minActive && today.wakelockMinutes < minActive) return null
        if (today.bgBytes <= 0 && today.wakelockMinutes <= 0) return null
        return BehaviorFinding(
            app = input.app,
            rule = BehaviorRule.EXCESS_BG_BATTERY_EST,
            severity = DangerSeverity.MEDIUM,
            title = "High estimated background battery use",
            explanation = "${input.app.label} is estimated to be one of the heavier background " +
                "battery users today (est. ${ScanThresholds.formatMinutes(today.bgActiveMinutesEst)} " +
                "of background activity" +
                (if (today.wakelockMinutes > 0) {
                    ", holding the phone awake ${ScanThresholds.formatMinutes(today.wakelockMinutes)}"
                } else {
                    ""
                }) +
                "). This is an estimate — Android does not report exact per-app battery use. " +
                "Disabling its background running saves battery; the app still opens normally.",
            evidence = "Estimated background activity today: " +
                "${ScanThresholds.formatMinutes(today.bgActiveMinutesEst)}, " +
                "including ${ScanThresholds.formatMinutes(today.wakelockMinutes)} holding the phone awake. " +
                "Background data: ${if (today.netKnown) ScanThresholds.formatBytes(today.bgBytes) else "unknown"}. " +
                "Woke the phone: ${if (today.wakeupsKnown) "${today.wakeups} times" else "unknown"}. " +
                "This is an estimate — Android does not report exact per-app battery use.",
            metrics = mapOf(
                "batteryScore" to score,
                "bgActiveMinutesEst" to today.bgActiveMinutesEst,
                "wakelockMinutes" to today.wakelockMinutes,
                "bgBytes" to today.bgBytes.toDouble(),
            ),
            isEstimate = true,
        )
    }

    // -----------------------------------------------------------------------
    // Offenders
    // -----------------------------------------------------------------------

    /**
     * Builds the top-10 offender lists from today's values. Battery rows
     * are estimates ([OffenderStat.isEstimate] = true and labeled).
     * Ignored apps stay listed (statistics, not findings) with
     * [OffenderStat.ignored] set so the UI can badge them.
     */
    fun computeOffenders(inputs: List<AppBehaviorInput>, ignored: Set<String>): Offenders {
        val withToday = inputs.filter { it.today != null }

        val topBgBattery = withToday
            .filter { val t = it.today!!; (t.netKnown || t.wakeupsKnown) && batteryScore(t) > 0 }
            .sortedByDescending { batteryScore(it.today!!) }
            .take(10)
            .map { input ->
                val today = input.today!!
                OffenderStat(
                    app = input.app,
                    primaryMetricLabel = "≈ ${ScanThresholds.formatMinutes(today.bgActiveMinutesEst)} " +
                        "est. background activity today",
                    secondaryLabel = buildString {
                        append("Wakelock ${ScanThresholds.formatMinutes(today.wakelockMinutes)}")
                        append(" · bg data ${if (today.netKnown) ScanThresholds.formatBytes(today.bgBytes) else "unknown"}")
                        append(" · score ${"%.0f".format(batteryScore(today))} (estimate)")
                    },
                    trendLabel = trendLabel(
                        batteryScore(today), baselineMedianBatteryScore(input.baselineDays),
                    ),
                    isEstimate = true,
                    ignored = input.app.packageName in ignored,
                    sortValue = batteryScore(today),
                )
            }

        val topNotifications = withToday
            .filter { it.today!!.notifKnown && it.today!!.notifNew > 0 }
            .sortedByDescending { it.today!!.notifNew }
            .take(10)
            .map { input ->
                val today = input.today!!
                OffenderStat(
                    app = input.app,
                    primaryMetricLabel = "${today.notifNew} new notifications today",
                    secondaryLabel = "${today.notifEvents} total events · " +
                        "${input.nightNotifToday} at night (00:00–05:59)",
                    trendLabel = trendLabel(
                        today.notifNew.toDouble(), baselineMedianNotif(input.baselineDays),
                    ),
                    isEstimate = false,
                    ignored = input.app.packageName in ignored,
                    sortValue = today.notifNew.toDouble(),
                )
            }

        val topBgData = withToday
            .filter { it.today!!.netKnown && it.today!!.bgBytes > 0 }
            .sortedByDescending { it.today!!.bgBytes }
            .take(10)
            .map { input ->
                val today = input.today!!
                OffenderStat(
                    app = input.app,
                    primaryMetricLabel = "${ScanThresholds.formatBytes(today.bgBytes)} background data today",
                    secondaryLabel = "Upload ${ScanThresholds.formatBytes(today.bgTxBytes)} · " +
                        "Download ${ScanThresholds.formatBytes(today.bgRxBytes)}",
                    trendLabel = trendLabel(
                        today.bgBytes.toDouble(), baselineMedianBgBytes(input.baselineDays),
                    ),
                    isEstimate = false,
                    ignored = input.app.packageName in ignored,
                    sortValue = today.bgBytes.toDouble(),
                )
            }

        return Offenders(topBgBattery, topNotifications, topBgData)
    }

    /** Trend text vs the app's usual 7-day level. Pure. */
    fun trendLabel(todayValue: Double, median: Double?): String {
        if (median == null) return "still learning (needs 3+ days)"
        if (median <= 0.0) return if (todayValue > 0) "new activity (none in the last 7 days)" else "no activity"
        val ratio = todayValue / median
        return when {
            ratio >= 1.5 -> "↑ ${"%.1f".format(ratio)}× its usual level"
            ratio <= 0.67 -> "↓ ${"%.1f".format(ratio)}× its usual level"
            else -> "→ near its usual level (${"%.1f".format(ratio)}×)"
        }
    }

    // -----------------------------------------------------------------------
    // Formatting helpers
    // -----------------------------------------------------------------------

    fun formatDays(days: Double): String = when {
        days < 1.0 -> "less than a day"
        days < 1.5 -> "1 day"
        else -> "${days.roundToInt()} days"
    }

    fun formatMultiple(multiple: Double?): String =
        if (multiple == null) "well above" else "${"%.1f".format(multiple)}×"

    fun formatMedian(median: Double?): String =
        if (median == null) "unknown" else if (median % 1.0 == 0.0) {
            median.toInt().toString()
        } else {
            "%.1f".format(median)
        }
}
