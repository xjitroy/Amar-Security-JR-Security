package com.appcontrol.pro.v2.behavior

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.feeds.FeedMatcher
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * Behavior Detection Engine facade (Jit spec addition, 7 Dec 2026).
 *
 * [analyze] turns collected history into findings, scan dangers, and
 * top-offender lists. [analyzeNetwork] runs the network-suspicion rules
 * (threat-feed matches, rare destinations, DoH bypass, odd-hour uploads)
 * over Network Tracking flows. [collectAndAnalyze] does both collection
 * and analysis for scan-time use.
 *
 * Ignore-list contract: apps in `ignored` produce NO behavior findings
 * or dangers here (suppressed count is reported in coverage). The ignore
 * list must never suppress offline-engine / flagged-country / feed findings —
 * [analyzeNetwork] therefore ignores the ignore list entirely, and the
 * coordinator keeps offline/flagged paths independent.
 *
 * Tier 0 only: UsageStats / NetworkStats / notification listener /
 * FlowStore. Wakeup/wakelock detail is used when already available
 * (dumpsys via Shizuku) but is never required.
 */
class BehaviorEngine(
    private val context: Context,
    private val behaviorDb: BehaviorDb = BehaviorDb.get(context),
    private val inventory: AppInventory,
    private val flowStore: FlowStore? = null,
    private val feedMatcher: FeedMatcher = FeedMatcher.get(context),
    private val settings: BehaviorSettings = BehaviorSettings(context, behaviorDb),
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {

    /** Coverage honesty for the UI: what the analysis could and could not see. */
    data class CoverageInfo(
        val hasUsageAccess: Boolean,
        /** Distinct days with collected history in the last 8 days (baseline needs 3+). */
        val historyDays: Int,
        val appsAnalyzed: Int,
        val appsWithTodayData: Int,
        val listenerKnown: Boolean,
        /** Threat-feed indicators loaded in memory (0 = feeds never downloaded). */
        val feedEntriesLoaded: Int,
        /** Findings suppressed by the ignore list in this run. */
        val ignoredSuppressedCount: Int,
        val notes: List<String>,
    )

    /** Result of [analyze]: findings + mapped dangers + offenders + coverage. */
    data class BehaviorReport(
        val findings: List<BehaviorFinding>,
        val dangers: List<Danger>,
        val offenders: Offenders,
        val coverage: CoverageInfo,
        val analyzedAtMs: Long,
    )

    /** Analyzes with the sensitivity and ignore list from settings/storage. */
    suspend fun analyze(): BehaviorReport {
        val sensitivity = runCatching { settings.sensitivity() }.getOrDefault(Sensitivity.NORMAL)
        val ignored = runCatching { settings.ignoredApps() }.getOrDefault(emptySet())
        return analyze(sensitivity, ignored)
    }

    /** Analyzes with an explicit [sensitivity]; ignore list read from storage. */
    suspend fun analyze(sensitivity: Sensitivity): BehaviorReport {
        val ignored = runCatching { settings.ignoredApps() }.getOrDefault(emptySet())
        return analyze(sensitivity, ignored)
    }

    /**
     * Core analysis. Behavior findings for [ignored] packages are
     * suppressed (counted in coverage); offenders still list them with
     * [OffenderStat.ignored] set.
     */
    suspend fun analyze(
        sensitivity: Sensitivity,
        ignored: Set<String>,
        /** Verified purposes per package (v2.1.3): purpose-normal grants never feed the permission-change rule. */
        purposes: Map<String, Pair<com.appcontrol.pro.v2.engine.AppPurpose, com.appcontrol.pro.v2.engine.PurposeConfidence>> = emptyMap(),
    ): BehaviorReport =
        withContext(io) {
            val nowMs = clock()
            val zone = ZoneId.systemDefault()
            val today = LocalDate.now(zone)
            val todayKey = today.format(DAY_FORMAT)
            val sinceKey = today.minusDays(7).format(DAY_FORMAT)
            val notes = mutableListOf<String>()

            val apps = runCatching { inventory.listApps() }.getOrElse { err ->
                notes += "App inventory unavailable (${err.message ?: "unknown error"})."
                emptyList()
            }
            val rowsByPkg = runCatching { behaviorDb.dailyStore.allRowsSince(sinceKey) }
                .getOrDefault(emptyMap())
            val nightByPkg = runCatching { behaviorDb.notifHourlyStore.nightCountsForDay(todayKey) }
                .getOrDefault(emptyMap())
            val grantsByPkg = runCatching {
                behaviorDb.permissionStore.allGrantsSince(
                    nowMs - BehaviorThresholds.GRANT_WINDOW_MS,
                )
            }.getOrDefault(emptyMap())
            val historyDays = runCatching { behaviorDb.dailyStore.coveredDaysSince(sinceKey) }
                .getOrDefault(0)

            val inputs = apps
                .filter { it.packageName !in OWN_PACKAGES }
                .map { app -> buildInput(app, rowsByPkg[app.packageName], nightByPkg, grantsByPkg, todayKey, nowMs, purposes[app.packageName]) }

            val allFindings = inputs.flatMap { BehaviorRules.evaluate(it, sensitivity) }
            val suppressed = allFindings.count { it.app.packageName in ignored }
            val findings = allFindings
                .filter { it.app.packageName !in ignored }
                .sortedWith(compareBy({ it.severity.ordinal }, { it.app.label }))
            val dangers = findings.map { it.toDanger() }
            val offenders = BehaviorRules.computeOffenders(inputs, ignored)

            val appsWithToday = inputs.count { it.today != null }
            val hasUsageAccess = inputs.any { it.today?.usageKnown == true } ||
                inputs.any { input -> input.baselineDays.any { it.usageKnown } }
            val listenerKnown = inputs.any { it.today?.notifKnown == true }
            if (historyDays < BehaviorThresholds.MIN_BASELINE_DAYS + 1) {
                notes += "Behavior baseline is still building ($historyDays day(s) of history); " +
                    "spike detection needs ${BehaviorThresholds.MIN_BASELINE_DAYS + 1}+ days."
            }
            if (!hasUsageAccess) {
                notes += "Usage Access is off — background-data and unused-app checks are limited."
            }
            if (!listenerKnown) {
                notes += "Notification listener has not counted yet — notification checks are limited."
            }

            BehaviorReport(
                findings = findings,
                dangers = dangers,
                offenders = offenders,
                coverage = CoverageInfo(
                    hasUsageAccess = hasUsageAccess,
                    historyDays = historyDays,
                    appsAnalyzed = inputs.size,
                    appsWithTodayData = appsWithToday,
                    listenerKnown = listenerKnown,
                    feedEntriesLoaded = feedMatcher.loadedEntryCount(),
                    ignoredSuppressedCount = suppressed,
                    notes = notes,
                ),
                analyzedAtMs = nowMs,
            )
        }

    /**
     * Network-suspicion analysis over tracking flows. The ignore list is
     * deliberately NOT applied: feed matches are threat findings, not
     * behavior preferences.
     */
    suspend fun analyzeNetwork(sensitivity: Sensitivity): List<Danger> = withContext(io) {
        val store = flowStore ?: return@withContext emptyList()
        val nowMs = clock()
        val zone = ZoneId.systemDefault()
        val todayKey = LocalDate.now(zone).format(DAY_FORMAT)
        val sinceKey = LocalDate.now(zone).minusDays(7).format(DAY_FORMAT)

        runCatching { feedMatcher.ensureLoaded() }
        val apps = runCatching { inventory.listApps() }.getOrDefault(emptyList())
        val appsByPkg = apps.associateBy { it.packageName }
        val rowsByPkg = runCatching { behaviorDb.dailyStore.allRowsSince(sinceKey) }
            .getOrDefault(emptyMap())
        val lastUsedByPkg = apps.associate { app ->
            val rows = rowsByPkg[app.packageName].orEmpty()
            app.packageName to (rows.maxOfOrNull { it.lastUsedMs } ?: 0L)
        }
        // v2.1: offline DB indicators (ESET/Amnesty/Échap C2 destinations)
        // join the feed lookup with source attribution.
        val offlineLookup = com.appcontrol.pro.v2.offline.OfflineFeedLookup()
        val compositeLookup = com.appcontrol.pro.v2.feeds.FeedLookup { ip, host ->
            feedMatcher.match(ip, host) + offlineLookup.match(ip, host)
        }
        NetworkSuspicion.analyzeNetwork(
            flowStore = store,
            feedLookup = compositeLookup,
            appsByPkg = appsByPkg,
            lastUsedByPkg = lastUsedByPkg,
            nowMs = nowMs,
            zone = zone,
            defaultBrowserPackage = defaultBrowserPackage(),
            sensitivity = sensitivity,
            // Firewall partition (audit G3): user-decided destinations
            // never raise feed-match dangers.
            destinationDecision = { host, ip ->
                runCatching {
                    AppGraph.tracking.firewallPolicy.decisionFor(host, ip)
                }.getOrDefault(
                    com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE,
                )
            },
        )
    }

    /**
     * Single-package behavior + network-suspicion analysis for
     * the install/update check (v2.1.4, Worker M): the same
     * rules as the full scan, scoped to [app], reading only
     * that package's stored rows — no all-apps collection, so
     * the install check stays prompt. A fresh install honestly
     * yields no behavior findings (no history yet); an updated
     * app is judged against its existing baseline and flows.
     * The ignore list suppresses behavior findings exactly as
     * in [analyze]; network-suspicion findings are never
     * ignore-suppressed.
     */
    suspend fun analyzePackage(
        app: AppRef,
        purpose: Pair<com.appcontrol.pro.v2.engine.AppPurpose, com.appcontrol.pro.v2.engine.PurposeConfidence>? = null,
    ): List<Danger> = withContext(io) {
        if (app.packageName in OWN_PACKAGES) return@withContext emptyList()
        val sensitivity = runCatching { settings.sensitivity() }
            .getOrDefault(Sensitivity.NORMAL)
        val ignored = runCatching { settings.ignoredApps() }.getOrDefault(emptySet())
        val nowMs = clock()
        val zone = ZoneId.systemDefault()
        val today = LocalDate.now(zone)
        val todayKey = today.format(DAY_FORMAT)
        val sinceKey = today.minusDays(7).format(DAY_FORMAT)

        val dangers = mutableListOf<Danger>()
        if (app.packageName !in ignored) {
            val rows = runCatching {
                behaviorDb.dailyStore.rowsSince(app.packageName, sinceKey)
            }.getOrDefault(emptyList())
            val night = runCatching {
                behaviorDb.notifHourlyStore.nightCount(app.packageName, todayKey)
            }.getOrDefault(0)
            val grants = runCatching {
                behaviorDb.permissionStore.grantsSince(
                    app.packageName, nowMs - BehaviorThresholds.GRANT_WINDOW_MS,
                )
            }.getOrDefault(emptyList())
            val input = buildInput(
                app, rows, mapOf(app.packageName to night),
                mapOf(app.packageName to grants), todayKey, nowMs, purpose,
            )
            dangers += BehaviorRules.evaluate(input, sensitivity).map { it.toDanger() }
        }

        val store = flowStore
        if (store != null) {
            runCatching { feedMatcher.ensureLoaded() }
            val rows = runCatching {
                behaviorDb.dailyStore.rowsSince(app.packageName, sinceKey)
            }.getOrDefault(emptyList())
            val lastUsed = rows.maxOfOrNull { it.lastUsedMs } ?: 0L
            val offlineLookup = com.appcontrol.pro.v2.offline.OfflineFeedLookup()
            val compositeLookup = com.appcontrol.pro.v2.feeds.FeedLookup { ip, host ->
                feedMatcher.match(ip, host) + offlineLookup.match(ip, host)
            }
            val flowsByApp = runCatching {
                store.destinationsByApp(nowMs - NetworkSuspicion.DEFAULT_WINDOW_MS)
            }.getOrDefault(emptyMap())
                .filterKeys { it == app.packageName }
            if (flowsByApp.isNotEmpty()) {
                dangers += NetworkSuspicion.analyzeNetworkPure(
                    NetworkSuspicion.Input(
                        flowsByApp = flowsByApp,
                        appsByPkg = mapOf(app.packageName to app),
                        lastUsedByPkg = mapOf(app.packageName to lastUsed),
                        nowMs = nowMs,
                        zone = zone,
                        defaultBrowserPackage = defaultBrowserPackage(),
                        sensitivity = sensitivity,
                        destinationDecision = { host, ip ->
                            runCatching {
                                AppGraph.tracking.firewallPolicy.decisionFor(host, ip)
                            }.getOrDefault(
                                com.appcontrol.pro.v2.vpnmode.DestinationDecision.NONE,
                            )
                        },
                    ),
                    compositeLookup,
                )
            }
        }
        dangers
    }

    /**
     * Collects fresh history unless a collect landed within
     * [COLLECT_FRESHNESS_MS] (v2.1.4, Worker M): collection
     * queries UsageStats/NetworkStats for every app, and the
     * full scan, the 6 h behavior worker and manual scans can
     * otherwise stack duplicate collects minutes apart.
     * Behavior rules read day aggregates, so sub-30-minute
     * staleness cannot change a verdict materially; analysis
     * itself always runs on the stored rows.
     */
    private suspend fun collectIfStale() {
        val prefs = context.getSharedPreferences(COLLECT_PREFS, Context.MODE_PRIVATE)
        val lastMs = prefs.getLong(KEY_LAST_COLLECT_MS, 0L)
        if (clock() - lastMs < COLLECT_FRESHNESS_MS) return
        val result = runCatching { BehaviorCollector.collect(context) }.getOrNull()
        if (result != null) {
            prefs.edit().putLong(KEY_LAST_COLLECT_MS, clock()).apply()
        }
    }

    /** Collects fresh history, then analyzes (scan-time entry point). */
    suspend fun collectAndAnalyze(): BehaviorReport {
        collectIfStale()
        return analyze()
    }

    /** Collect + behavior analysis + network analysis in one pass. */
    suspend fun collectAnalyzeAll(
        purposes: Map<String, Pair<com.appcontrol.pro.v2.engine.AppPurpose, com.appcontrol.pro.v2.engine.PurposeConfidence>> = emptyMap(),
    ): Pair<BehaviorReport, List<Danger>> {
        collectIfStale()
        val sensitivity = runCatching { settings.sensitivity() }.getOrDefault(Sensitivity.NORMAL)
        val ignored = runCatching { settings.ignoredApps() }.getOrDefault(emptySet())
        val report = analyze(sensitivity, ignored, purposes)
        val network = analyzeNetwork(sensitivity)
        return report to network
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    private fun buildInput(
        app: AppRef,
        rows: List<BehaviorDayRow>?,
        nightByPkg: Map<String, Int>,
        grantsByPkg: Map<String, List<PermissionGrant>>,
        todayKey: String,
        nowMs: Long,
        purpose: Pair<com.appcontrol.pro.v2.engine.AppPurpose, com.appcontrol.pro.v2.engine.PurposeConfidence>? = null,
    ): AppBehaviorInput {
        val sorted = rows.orEmpty().sortedBy { it.day }
        val todayRow = sorted.lastOrNull { it.day == todayKey }
        val baseline = sorted.filter { it.day < todayKey }.takeLast(7)
        return AppBehaviorInput(
            app = app,
            today = todayRow?.let { DayValues.fromRow(it) },
            baselineDays = baseline.map { DayValues.fromRow(it) },
            nightNotifToday = nightByPkg[app.packageName] ?: 0,
            recentGrants = grantsByPkg[app.packageName].orEmpty(),
            nowMs = nowMs,
            purpose = purpose?.first ?: com.appcontrol.pro.v2.engine.AppPurpose.UNKNOWN,
            purposeConfidence = purpose?.second
                ?: com.appcontrol.pro.v2.engine.PurposeConfidence.LOW,
        )
    }

    private fun defaultBrowserPackage(): String? = runCatching {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.resolveActivity(
                intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        resolved?.activityInfo?.packageName
    }.getOrNull()

    companion object {
        private val DAY_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd")
        private val OWN_PACKAGES = setOf("com.appcontrol.pro", "moe.shizuku.privileged.api")

        /** Duplicate collects closer than this are skipped (Worker M). */
        const val COLLECT_FRESHNESS_MS: Long = 30L * 60 * 1000
        private const val COLLECT_PREFS = "behavior_collect"
        private const val KEY_LAST_COLLECT_MS = "last_collect_ms"

        /** AppGraph-wired engine (coordinator entry point). */
        fun create(context: Context): BehaviorEngine {
            AppGraph.init(context)
            val behaviorDb = BehaviorDb.get(context)
            return BehaviorEngine(
                context = context.applicationContext,
                behaviorDb = behaviorDb,
                inventory = AppGraph.inventory,
                flowStore = AppGraph.flowStore,
                feedMatcher = FeedMatcher.get(context),
                settings = BehaviorSettings(context, behaviorDb),
            )
        }
    }
}
