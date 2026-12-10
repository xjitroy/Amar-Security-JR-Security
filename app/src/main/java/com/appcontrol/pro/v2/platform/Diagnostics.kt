package com.appcontrol.pro.v2.platform

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.os.StatFs
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import com.appcontrol.pro.network.LocalVpnService
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.engine.SmartRunSettingsStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.runBlocking

/**
 * Settings Problem Report / Diagnostics (Jit, 9 Dec 2026).
 *
 * Real state and real recorded errors only — never fake
 * samples, never auto-sent. Jit copies the report manually
 * and pastes it to Ritu. This is NOT the removed Self-Test.
 */

// ---------------------------------------------------------------------
// Error ring buffer (persisted, max 100)
// ---------------------------------------------------------------------

data class DiagnosticError(
    val timeMs: Long,
    val code: String,
    val message: String,
)

object DiagnosticsLog {

    const val MAX_ENTRIES = 100
    private const val PREFS = "diagnostics"
    private const val KEY_ERRORS = "errors_json"
    private const val KEY_CRASH = "last_crash_json"

    @Synchronized
    fun record(context: Context, code: String, message: String) {
        runCatching {
            val updated = (entries(context) + DiagnosticError(
                timeMs = System.currentTimeMillis(),
                code = code.take(64),
                message = message.take(300),
            )).takeLast(MAX_ENTRIES)
            prefs(context).edit()
                .putString(KEY_ERRORS, encodeErrors(updated))
                .apply()
        }
    }

    @Synchronized
    fun entries(context: Context): List<DiagnosticError> =
        decodeErrors(prefs(context).getString(KEY_ERRORS, null))

    internal fun encodeErrors(errors: List<DiagnosticError>): String {
        val array = org.json.JSONArray()
        errors.forEach { error ->
            val o = org.json.JSONObject()
            o.put("t", error.timeMs)
            o.put("c", error.code)
            o.put("m", error.message)
            array.put(o)
        }
        return array.toString()
    }

    internal fun decodeErrors(json: String?): List<DiagnosticError> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val array = org.json.JSONArray(json)
            buildList {
                for (i in 0 until array.length()) {
                    val o = array.getJSONObject(i)
                    add(
                        DiagnosticError(
                            timeMs = o.optLong("t"),
                            code = o.optString("c"),
                            message = o.optString("m"),
                        ),
                    )
                }
            }.takeLast(MAX_ENTRIES)
        }.getOrDefault(emptyList())
    }

    internal fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    internal fun crashKey() = KEY_CRASH
}

// ---------------------------------------------------------------------
// Crash capture (persist, then delegate — never swallow)
// ---------------------------------------------------------------------

data class CrashRecord(
    val timeMs: Long,
    val versionName: String,
    val versionCode: Long,
    val threadName: String,
    val exceptionClass: String,
    val message: String,
    val topFrames: List<String>,
    val processName: String,
)

object CrashCapture {

    @Volatile
    private var installed = false

    fun install(context: Context) {
        if (installed) return
        installed = true
        val appContext = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching { persist(appContext, thread, throwable) }
            // Never swallow: the default handler still runs.
            previous?.uncaughtException(thread, throwable)
        }
    }

    private fun persist(context: Context, thread: Thread, throwable: Throwable) {
        val info = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()
        val record = CrashRecord(
            timeMs = System.currentTimeMillis(),
            versionName = info?.versionName ?: "unknown",
            versionCode = info?.longVersionCode ?: -1L,
            threadName = thread.name,
            exceptionClass = throwable.javaClass.name,
            message = (throwable.message ?: "").take(500),
            topFrames = throwable.stackTrace.take(12).map {
                "${it.className}.${it.methodName}(${it.fileName}:${it.lineNumber})"
            },
            processName = runCatching {
                android.app.Application.getProcessName()
            }.getOrDefault("unknown"),
        )
        DiagnosticsLog.prefs(context).edit()
            .putString(DiagnosticsLog.crashKey(), encode(record))
            .commit()
    }

    fun lastCrash(context: Context): CrashRecord? =
        decode(DiagnosticsLog.prefs(context).getString(DiagnosticsLog.crashKey(), null))

    internal fun encode(record: CrashRecord): String {
        val o = org.json.JSONObject()
        o.put("t", record.timeMs)
        o.put("vn", record.versionName)
        o.put("vc", record.versionCode)
        o.put("thread", record.threadName)
        o.put("cls", record.exceptionClass)
        o.put("msg", record.message)
        o.put("proc", record.processName)
        val frames = org.json.JSONArray()
        record.topFrames.forEach { frames.put(it) }
        o.put("frames", frames)
        return o.toString()
    }

    internal fun decode(json: String?): CrashRecord? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val o = org.json.JSONObject(json)
            val frames = mutableListOf<String>()
            val array = o.optJSONArray("frames") ?: org.json.JSONArray()
            for (i in 0 until array.length()) frames += array.optString(i)
            CrashRecord(
                timeMs = o.optLong("t"),
                versionName = o.optString("vn"),
                versionCode = o.optLong("vc"),
                threadName = o.optString("thread"),
                exceptionClass = o.optString("cls"),
                message = o.optString("msg"),
                topFrames = frames,
                processName = o.optString("proc"),
            )
        }.getOrNull()
    }
}

// ---------------------------------------------------------------------
// Health snapshot (real state only; unknown stays unknown)
// ---------------------------------------------------------------------

enum class ProblemSeverity { PROBLEM, NEEDS_ATTENTION, INFO }

data class DetectedProblem(
    val severity: ProblemSeverity,
    val title: String,
    val evidence: String,
    val action: String,
)

data class NetworkEventLine(
    val timeMs: Long,
    val appLabel: String,
    val packageName: String,
    val countryCode: String?,
    val status: String,
    /** Host/IP: only for Blocked/Review/Danger events. */
    val hostOrIp: String?,
)

data class HealthSnapshot(
    val versionName: String,
    val versionCode: Long,
    val deviceModel: String,
    val androidVersion: String,
    val sdk: Int,
    val language: String,
    val notificationsEnabled: Boolean?,
    val overlayPermitted: Boolean?,
    val batteryOptimized: Boolean?,
    val monitoringOn: Boolean?,
    val vpnRunning: Boolean?,
    val shizukuConnected: Boolean?,
    val islandMode: String,
    val islandNativeSupported: Boolean?,
    val islandNeedsOverlay: Boolean?,
    val islandTemporarilyOff: Boolean,
    val lastScanMs: Long?,
    val scanDue: Boolean?,
    val dbLastUpdatedMs: Long?,
    val dbNextDueMs: Long?,
    val feedsFailed: Int?,
    val threatCount: Int?,
    val reviewCount: Int?,
    val blockedCount: Int?,
    val blockedCountries: List<String>,
    val countryExceptions: Int,
    val dangerModeBusy: Boolean,
    val dangerCheckpointExists: Boolean,
    val dangerSnapshotExists: Boolean,
    val dangerResumed: Boolean,
    val freeStorageBytes: Long?,
    val lastCrash: CrashRecord?,
    val recentErrors: List<DiagnosticError>,
    val recentEvents: List<NetworkEventLine>,
    val checkedAtMs: Long,
)

object HealthCollector {

    private const val SCAN_DUE_MS = 14L * 24 * 60 * 60 * 1000
    private const val WEEK_MS = 7L * 24 * 60 * 60 * 1000

    fun collect(context: Context): HealthSnapshot {
        val appContext = context.applicationContext
        val now = System.currentTimeMillis()
        val info = runCatching {
            appContext.packageManager.getPackageInfo(appContext.packageName, 0)
        }.getOrNull()
        val notifications = runCatching {
            NotificationManagerCompat.from(appContext).areNotificationsEnabled()
        }.getOrNull()
        val overlay = runCatching { Settings.canDrawOverlays(appContext) }.getOrNull()
        val batteryOptimized = runCatching {
            val pm = appContext.getSystemService(PowerManager::class.java)
            pm != null && !pm.isIgnoringBatteryOptimizations(appContext.packageName)
        }.getOrNull()
        val monitoringOn = runCatching {
            MonitoringSettings.isEnabled(appContext)
        }.getOrNull()
        val islandMode = runCatching { LiveIslandSettings.mode(appContext) }.getOrNull()
        val nativeSupported = runCatching {
            LiveIsland.isSupported(appContext)
        }.getOrNull()
        val needsOverlay = if (islandMode != null && nativeSupported != null) {
            runCatching {
                IslandPresentationResolver.needsOverlayPrompt(
                    mode = islandMode,
                    nativeSupported = nativeSupported,
                    overlayGranted = overlay == true,
                )
            }.getOrNull()
        } else {
            null
        }
        val shizuku = runCatching {
            DangerModeRunner(appContext).shizukuConnected()
        }.getOrNull()
        val dbState = runCatching { AppGraph.offlineDbManager.state.value }.getOrNull()
        val lastScan = runCatching {
            ScanScheduleStore(appContext).lastFullScanMs.takeIf { it > 0 }
        }.getOrNull()
        val counts = runCatching { networkCounts(appContext, now) }.getOrNull()
        val events = runCatching { recentEvents(appContext, now) }.getOrNull()
            ?: emptyList()
        val dmState = DangerModeRunController.state.value
        val dmStore = DangerModeStore(appContext)
        val freeBytes = runCatching {
            StatFs(appContext.filesDir.absolutePath).availableBytes
        }.getOrNull()
        return HealthSnapshot(
            versionName = info?.versionName ?: "unknown",
            versionCode = info?.longVersionCode ?: -1L,
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
            androidVersion = Build.VERSION.RELEASE ?: "unknown",
            sdk = Build.VERSION.SDK_INT,
            language = Locale.getDefault().toLanguageTag(),
            notificationsEnabled = notifications,
            overlayPermitted = overlay,
            batteryOptimized = batteryOptimized,
            monitoringOn = monitoringOn,
            vpnRunning = LocalVpnService.isRunning,
            shizukuConnected = shizuku,
            islandMode = islandMode?.name ?: "unknown",
            islandNativeSupported = nativeSupported,
            islandNeedsOverlay = needsOverlay,
            islandTemporarilyOff = runCatching {
                LiveIslandSettings.temporarilyOff(appContext)
            }.getOrDefault(false),
            lastScanMs = lastScan,
            scanDue = lastScan?.let { now - it > SCAN_DUE_MS },
            dbLastUpdatedMs = dbState?.lastUpdatedMs?.takeIf { it > 0 },
            dbNextDueMs = null,
            feedsFailed = dbState?.let { if (it.lastError != null) 1 else 0 },
            threatCount = counts?.first,
            reviewCount = counts?.second,
            blockedCount = counts?.third,
            blockedCountries = runCatching {
                runBlocking { SmartRunSettingsStore(appContext).blockedCountries().sorted() }
            }.getOrDefault(emptyList()),
            countryExceptions = runCatching {
                AppGraph.egress.firewallPolicy.appCountryAllows().size
            }.getOrDefault(0),
            dangerModeBusy = dmState.busy,
            dangerCheckpointExists = dmStore.loadCheckpoint() != null,
            dangerSnapshotExists = dmStore.loadSnapshot() != null,
            dangerResumed = dmState.resumed,
            freeStorageBytes = freeBytes,
            lastCrash = CrashCapture.lastCrash(appContext),
            recentErrors = DiagnosticsLog.entries(appContext),
            recentEvents = events,
            checkedAtMs = now,
        )
    }

    /** (threat=blocked, review=pending, blocked) from real flow data. */
    private fun networkCounts(context: Context, now: Long): Triple<Int, Int, Int> {
        val byApp = runBlocking {
            AppGraph.flowStore.destinationsByApp(now - WEEK_MS)
        }
        val blockedCountries = runBlocking {
            SmartRunSettingsStore(context).blockedCountries()
        }
        val policy = AppGraph.egress.firewallPolicy
        var blocked = 0
        var review = 0
        byApp.forEach { (pkg, records) ->
            records.forEach { record ->
                val decision = policy.decisionFor(record.host ?: "", record.ip)
                val countryBlocked = record.country?.uppercase() in blockedCountries &&
                    !policy.isAppCountryAllowed(pkg, record.country ?: "")
                when {
                    record.blocked || countryBlocked -> blocked++
                    record.threatMatch -> review++
                    decision.name == "BLOCK" -> blocked++
                }
            }
        }
        return Triple(blocked, review, blocked)
    }

    private fun recentEvents(context: Context, now: Long): List<NetworkEventLine> {
        val byApp = runBlocking {
            AppGraph.flowStore.destinationsByApp(now - WEEK_MS)
        }
        val labels = runBlocking {
            runCatching { AppGraph.inventory.listApps() }.getOrDefault(emptyList())
        }.associate { it.packageName to it.label }
        val blockedCountries = runBlocking {
            SmartRunSettingsStore(context).blockedCountries()
        }
        val policy = AppGraph.egress.firewallPolicy
        val lines = mutableListOf<NetworkEventLine>()
        byApp.forEach { (pkg, records) ->
            records.forEach { record ->
                val countryBlocked = record.country?.uppercase() in blockedCountries &&
                    !policy.isAppCountryAllowed(pkg, record.country ?: "")
                val status = when {
                    record.blocked || countryBlocked -> "Blocked"
                    record.threatMatch -> "Review"
                    else -> "Safe"
                }
                lines += NetworkEventLine(
                    timeMs = record.lastSeenMs,
                    appLabel = labels[pkg] ?: pkg,
                    packageName = pkg,
                    countryCode = record.country,
                    status = status,
                    // Safe events: country only (privacy).
                    hostOrIp = if (status == "Safe") {
                        null
                    } else {
                        record.host ?: record.ip.ifBlank { null }
                    },
                )
            }
        }
        return lines.sortedByDescending { it.timeMs }.take(20)
    }
}

// ---------------------------------------------------------------------
// Problem rules (spec)
// ---------------------------------------------------------------------

object ProblemRules {

    private const val DAY_MS = 24L * 60 * 60 * 1000
    private const val VERY_LOW_STORAGE_BYTES = 100L * 1024 * 1024

    fun evaluate(snapshot: HealthSnapshot): List<DetectedProblem> {
        val problems = mutableListOf<DetectedProblem>()
        snapshot.lastCrash?.let { crash ->
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "App crash recorded",
                "${crash.exceptionClass} at ${formatTime(crash.timeMs)}",
                "Copy this report and send it to Ritu.",
            )
        }
        if (snapshot.notificationsEnabled == false) {
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "Notifications are off",
                "Android notifications for Amar Security are disabled.",
                "Turn on notifications so protection alerts can reach you.",
            )
        }
        if (snapshot.monitoringOn == true && snapshot.vpnRunning == false) {
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "Network Monitoring is on but not running",
                "Monitoring is enabled but the protection service is not running.",
                "Open Network Monitoring and restart monitoring.",
            )
        }
        if (snapshot.dangerCheckpointExists && !snapshot.dangerModeBusy) {
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "Danger Mode run was interrupted",
                "A checkpoint exists but no run is active; it will resume on next open.",
                "Reopen the app; the run resumes automatically.",
            )
        }
        val repeated = snapshot.recentErrors
            .filter { snapshot.checkedAtMs - it.timeMs <= DAY_MS }
            .groupingBy { it.code }
            .eachCount()
            .filter { it.value >= 3 }
        repeated.forEach { (code, count) ->
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "Repeated error: $code",
                "Occurred $count times in the last 24 hours.",
                "Copy this report and send it to Ritu.",
            )
        }
        val islandNeedsOverlayNoFallback =
            snapshot.islandNeedsOverlay == true &&
                snapshot.islandNativeSupported == false
        if (islandNeedsOverlayNoFallback) {
            problems += DetectedProblem(
                ProblemSeverity.PROBLEM,
                "Island needs overlay permission",
                "Island mode needs the overlay permission and no native fallback is available.",
                "Allow “Display over other apps” for Amar Security.",
            )
        } else if (snapshot.islandNeedsOverlay == true) {
            problems += DetectedProblem(
                ProblemSeverity.NEEDS_ATTENTION,
                "Island overlay permission missing",
                "The native island fallback is in use; blocked decisions open the app panel.",
                "Allow “Display over other apps” for island decision buttons.",
            )
        }
        if ((snapshot.feedsFailed ?: 0) > 0) {
            problems += DetectedProblem(
                ProblemSeverity.NEEDS_ATTENTION,
                "Protection data update failed",
                "${snapshot.feedsFailed} feed(s) failed to update.",
                "Check internet and tap Refresh in Settings.",
            )
        }
        if (snapshot.scanDue == true) {
            problems += DetectedProblem(
                ProblemSeverity.NEEDS_ATTENTION,
                "Scan is due",
                "Last full scan was over 14 days ago.",
                "Run a scan from the dashboard.",
            )
        }
        val free = snapshot.freeStorageBytes
        if (free != null && free < VERY_LOW_STORAGE_BYTES) {
            problems += DetectedProblem(
                ProblemSeverity.NEEDS_ATTENTION,
                "Storage is very low",
                "Only ${free / (1024 * 1024)} MB free.",
                "Free up space so updates and scans keep working.",
            )
        }
        if (snapshot.shizukuConnected == false) {
            problems += DetectedProblem(
                ProblemSeverity.INFO,
                "Shizuku is not connected",
                "The app remains fully usable; one-click fixes use settings screens instead.",
                "Optional: connect Shizuku for automatic fixes.",
            )
        }
        if (snapshot.countryExceptions > 0) {
            problems += DetectedProblem(
                ProblemSeverity.INFO,
                "Country exceptions active",
                "${snapshot.countryExceptions} per-app country exception(s) are in place.",
                "Review them in Network Monitoring if unexpected.",
            )
        }
        return problems.sortedBy { it.severity.ordinal }
    }

    fun overallStatus(problems: List<DetectedProblem>): String = when {
        problems.any { it.severity == ProblemSeverity.PROBLEM } -> "Problem"
        problems.any { it.severity == ProblemSeverity.NEEDS_ATTENTION } ->
            "Needs attention"
        else -> "OK"
    }

    internal fun formatTime(ms: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(ms))
}

// ---------------------------------------------------------------------
// Copyable report (spec format, ≤ ~12,000 chars)
// ---------------------------------------------------------------------

object ReportBuilder {

    const val MAX_CHARS = 12_000

    fun build(
        snapshot: HealthSnapshot,
        problems: List<DetectedProblem>,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("Amar Security Problem Report")
        sb.appendLine("Generated: ${ProblemRules.formatTime(snapshot.checkedAtMs)}")
        sb.appendLine(
            "App: ${snapshot.versionName} (code ${snapshot.versionCode})",
        )
        sb.appendLine(
            "Device: ${snapshot.deviceModel}, Android ${snapshot.androidVersion} (SDK ${snapshot.sdk})",
        )
        sb.appendLine("Language: ${snapshot.language}")
        sb.appendLine()
        sb.appendLine("Summary: ${ProblemRules.overallStatus(problems)}")
        if (problems.isEmpty()) {
            sb.appendLine("- No problems found by the checks that could run.")
        } else {
            problems.forEach { problem ->
                sb.appendLine(
                    "- [${problem.severity.name}] ${problem.title}: ${problem.evidence}",
                )
            }
        }
        sb.appendLine()
        sb.appendLine("Permissions & services")
        sb.appendLine("- Notifications: ${yesNo(snapshot.notificationsEnabled)}")
        sb.appendLine("- Overlay permission: ${yesNo(snapshot.overlayPermitted)}")
        sb.appendLine("- Battery optimized (restricted): ${yesNo(snapshot.batteryOptimized)}")
        sb.appendLine("- Network Monitoring on: ${yesNo(snapshot.monitoringOn)}")
        sb.appendLine("- Protection service running: ${yesNo(snapshot.vpnRunning)}")
        sb.appendLine("- Shizuku connected: ${yesNo(snapshot.shizukuConnected)}")
        sb.appendLine(
            "- Free storage: ${snapshot.freeStorageBytes?.let { "${it / (1024 * 1024)} MB" } ?: "unknown"}",
        )
        sb.appendLine()
        sb.appendLine("Island")
        sb.appendLine("- Mode: ${snapshot.islandMode}")
        sb.appendLine("- Native island supported: ${yesNo(snapshot.islandNativeSupported)}")
        sb.appendLine("- Needs overlay permission: ${yesNo(snapshot.islandNeedsOverlay)}")
        sb.appendLine("- Temporarily off: ${snapshot.islandTemporarilyOff}")
        sb.appendLine()
        sb.appendLine("Network")
        sb.appendLine("- Threat (blocked): ${snapshot.threatCount ?: "unknown"}")
        sb.appendLine("- Review (pending): ${snapshot.reviewCount ?: "unknown"}")
        sb.appendLine(
            "- Blocked countries: ${snapshot.blockedCountries.joinToString(", ").ifBlank { "none" }}",
        )
        sb.appendLine("- Country exceptions: ${snapshot.countryExceptions}")
        sb.appendLine()
        sb.appendLine("Scan & database")
        sb.appendLine(
            "- Last scan: ${snapshot.lastScanMs?.let { ProblemRules.formatTime(it) } ?: "unknown"}",
        )
        sb.appendLine("- Scan due: ${yesNo(snapshot.scanDue)}")
        sb.appendLine(
            "- Database updated: ${snapshot.dbLastUpdatedMs?.let { ProblemRules.formatTime(it) } ?: "unknown"}",
        )
        sb.appendLine(
            "- Next update due: ${snapshot.dbNextDueMs?.let { ProblemRules.formatTime(it) } ?: "unknown"}",
        )
        sb.appendLine("- Feeds failed: ${snapshot.feedsFailed ?: "unknown"}")
        sb.appendLine()
        sb.appendLine("Danger Mode")
        sb.appendLine("- Running: ${snapshot.dangerModeBusy}")
        sb.appendLine("- Checkpoint present: ${snapshot.dangerCheckpointExists}")
        sb.appendLine("- Snapshot present: ${snapshot.dangerSnapshotExists}")
        sb.appendLine("- Resumed after restart: ${snapshot.dangerResumed}")
        sb.appendLine()
        sb.appendLine("Recent errors (last 20)")
        if (snapshot.recentErrors.isEmpty()) {
            sb.appendLine("- None recorded.")
        } else {
            snapshot.recentErrors.takeLast(20).forEach { error ->
                sb.appendLine(
                    "- ${ProblemRules.formatTime(error.timeMs)} [${error.code}] ${error.message}",
                )
            }
        }
        sb.appendLine()
        sb.appendLine("Recent network events (last 20)")
        if (snapshot.recentEvents.isEmpty()) {
            sb.appendLine("- None recorded.")
        } else {
            snapshot.recentEvents.take(20).forEach { event ->
                val hostPart = event.hostOrIp?.let { " $it" } ?: ""
                sb.appendLine(
                    "- ${ProblemRules.formatTime(event.timeMs)} ${event.appLabel} " +
                        "(${event.packageName}) ${event.countryCode ?: "??"} ${event.status}$hostPart",
                )
            }
        }
        sb.appendLine()
        sb.appendLine("Last crash")
        val crash = snapshot.lastCrash
        if (crash == null) {
            sb.appendLine("- None recorded.")
        } else {
            sb.appendLine("- Time: ${ProblemRules.formatTime(crash.timeMs)}")
            sb.appendLine("- Version: ${crash.versionName} (code ${crash.versionCode})")
            sb.appendLine("- Thread: ${crash.threadName}, process: ${crash.processName}")
            sb.appendLine("- Exception: ${crash.exceptionClass}: ${crash.message}")
            crash.topFrames.forEach { sb.appendLine("  at $it") }
        }
        sb.appendLine()
        sb.appendLine("User note:")
        sb.appendLine()
        return truncate(sb.toString())
    }

    internal fun truncate(text: String): String {
        if (text.length <= MAX_CHARS) return text
        val marker = "\n[Report truncated]\nUser note:\n"
        return text.take(MAX_CHARS - marker.length) + marker
    }

    private fun yesNo(value: Boolean?): String = when (value) {
        true -> "yes"
        false -> "no"
        null -> "unknown"
    }
}
