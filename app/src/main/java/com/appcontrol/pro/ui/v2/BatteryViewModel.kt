package com.appcontrol.pro.ui.v2

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryFilter
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.state.bulkSearchKey
import com.appcontrol.pro.ui.v2.state.OffenderUi
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.BackgroundEstimate
import com.appcontrol.pro.v2.data.BackgroundEstimateLogic
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.engine.ScanThresholds
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.LocalDate
import java.time.ZoneId
import kotlin.math.roundToInt

/**
 * Background Battery Control, dual-path:
 * - Shizuku: capability-probed list (non-changeable apps hidden per spec),
 *   3 radio modes, immediate verified apply.
 * - Tier 0: real modes read without privilege (Restricted →
 *   Disable, Unrestricted → Always Allow, otherwise Smart;
 *   unreadable → no selected circle + honest note); tapping a
 *   circle shows that mode's settings guidance and deep-links to
 *   the app's battery page, and the return re-read reflects the
 *   real state. Apps whose mode cannot be changed (system UID,
 *   persistent, owner, default-role holders) offer no selectors.
 *
 * v2.1.3: obscure system components hidden by default (persisted
 * toggle, one-time upgrade reset to OFF); each row's secondary line
 * is an honest per-app background-activity estimate derived from
 * real signals (wakelock awake time / foreground-service time /
 * traffic-weighted minutes) or "No data yet" — never an identical
 * placeholder across apps.
 */
class BatteryViewModel : ViewModel() {

    private val _state = MutableStateFlow(
        BatteryUiState(
            showSystemApps = runCatching {
                ShowSystemPrefs.load(AppGraph.appContext, PREFS_KEY)
            }.getOrDefault(false),
        ),
    )
    val state: StateFlow<BatteryUiState> = _state.asStateFlow()


    /** Tier changed mid-apply: reload once the apply settles instead of clobbering it. */
    private var pendingTierReload = false

    /** Guards against a slow stale load overwriting a newer one. */
    private var loadGeneration = 0

    /**
     * v2.1.4 lazy load: the probe-heavy list load runs on first
     * visibility ([ensureLoaded]), not at app start.
     */
    private var everLoaded = false

    companion object {
        /** Connected-ness must be stable this long before a tier reload. */
        const val TIER_RELOAD_STABLE_MS: Long = 700L
        private const val PREFS_KEY = "show_system_battery"
    }

    /** Loads the list the first time the screen becomes visible. */
    fun ensureLoaded() {
        if (everLoaded) return
        load()
    }

    init {
        viewModelScope.launch {
            // Flap-stable tier reloads (v2.1.4 Worker F jank
            // audit): reload only once connected-ness has been
            // stable for TIER_RELOAD_STABLE_MS, so a Shizuku
            // binder flap cannot jitter the list per bounce.
            var lastReloadedDirect: Boolean? = null
            var reloadJob: kotlinx.coroutines.Job? = null
            AppGraph.shizukuManager.status.collect { status ->
                // Shared-manager stability contract (v2.1.4
                // Worker L): Connecting keeps the previous tier,
                // so rows never flap between direct and guided
                // layouts while the manager rebinds. This screen
                // only consumes the shared state — no own bind
                // loops.
                val direct = stableDirectControl(status, _state.value.directControl)
                _state.update { it.copy(shizukuStatus = status, directControl = direct) }
                if (!everLoaded) {
                    // Baseline: the first load reads the current
                    // tier itself; only later changes reload.
                    lastReloadedDirect = direct
                } else if (direct != lastReloadedDirect) {
                    reloadJob?.cancel()
                    reloadJob = viewModelScope.launch {
                        kotlinx.coroutines.delay(TIER_RELOAD_STABLE_MS)
                        if (_state.value.directControl == direct &&
                            direct != lastReloadedDirect
                        ) {
                            lastReloadedDirect = direct
                            if (_state.value.apps.any { it.applying }) {
                                pendingTierReload = true
                            } else {
                                load()
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Foreground return: re-read modes/estimates after the user comes
     * back from system battery settings, so each circle reflects the
     * real system state they just set. Skipped while an apply is in
     * flight so its verified result is never clobbered. The list
     * stays on screen while re-reading (no loading flash) so the
     * updated circle is visible the moment the read lands.
     */
    fun refreshOnResume() {
        // v2.1.4: a screen never opened has nothing to refresh.
        if (!everLoaded) return
        if (_state.value.apps.any { it.applying }) return
        load(keepContent = true)
    }

    fun load(keepContent: Boolean = false) {
        everLoaded = true
        val generation = ++loadGeneration
        _state.update {
            it.copy(
                loading = !(keepContent && it.apps.isNotEmpty()),
                loadError = null,
            )
        }
        // Tier before this load (v2.1.4 Worker L): captured
        // before the instant-render update overwrites it, so
        // the stability merge can tell same-tier reloads from
        // genuine tier changes.
        val previousDirect = _state.value.directControl
        viewModelScope.launch {
            runCatching {
                val tier = com.appcontrol.pro.v2.data.TierResolver.resolve(
                    AppGraph.appContext,
                    shizukuConnected = stableDirectControl(
                        AppGraph.shizukuManager.status.value,
                        previousDirect,
                    ),
                )
                val direct = com.appcontrol.pro.v2.data.TierResolver
                    .pathFor(com.appcontrol.pro.v2.data.FeatureId.BATTERY, tier).directControl
                val apps = AppGraph.inventory.listApps().filter(::isListableApp)
                val installedPackages = apps.map { it.packageName }.toSet()
                val baseItems = if (direct) {
                    // v2.1.4: probe + mode + bucket reads run
                    // 12-wide instead of 3 sequential round trips
                    // per app (the list took seconds to appear).
                    // Non-changeable apps stay listed with their
                    // reason (checker A-1) — same honesty as the
                    // Tier-0 path; hiding them made search report
                    // "no match" for installed apps and let a
                    // transient probe failure vanish an app.
                    val unavailable = runCatching {
                        AppGraph.tier0Reads.batteryAvailability(apps)
                    }.getOrDefault(emptyMap())
                    apps.mapParallel(12) { app ->
                        val changeable = AppGraph.gateway.probeBatteryCapability(app.packageName)
                        val mode = AppGraph.gateway.readBatteryMode(app.packageName)
                        val bucket = AppGraph.usageSignals.standbyBucket(app.packageName)
                        BatteryAppItem(
                            packageName = app.packageName,
                            appName = app.label,
                            searchKey = bulkSearchKey(app.label, app.packageName),
                            mode = mode.toUi(),
                            modeKnown = mode != null,
                            isSystemApp = isHiddenByDefault(app),
                            bucketInfo = bucketLabel(bucket),
                            stateReasonLabel = unreadableReason(mode != null),
                            changeable = changeable,
                            unchangeableReason = if (changeable) {
                                null
                            } else {
                                unavailable[app.packageName]
                                    ?: com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.FIXED_EXEMPTION
                            },
                            usageRank = com.appcontrol.pro.ui.v2.state.BatteryUsageRank(
                                standbyBucket = bucket,
                            ),
                        )
                    }
                } else {
                    // Tier 0 (v2.1.4): Restricted from the
                    // background-run app-ops, Unrestricted from
                    // PowerManager.isIgnoringBatteryOptimizations —
                    // all three real modes are reflected; apps
                    // whose state cannot be read show no selected
                    // circle and say so. Availability mirrors the
                    // gateway's static exclusions: apps whose mode
                    // cannot be changed offer no selectors.
                    val restricted = runCatching {
                        AppGraph.tier0Reads.batteryRestricted(apps.map { it.packageName })
                    }.getOrDefault(emptyMap())
                    val ignoring = runCatching {
                        AppGraph.tier0Reads.batteryIgnoringOptimizations(
                            apps.map { it.packageName },
                        )
                    }.getOrDefault(emptySet())
                    val unavailable = runCatching {
                        AppGraph.tier0Reads.batteryAvailability(apps)
                    }.getOrDefault(emptyMap())
                    apps.map { app ->
                        val domainMode =
                            com.appcontrol.pro.v2.data.Tier0BatteryModeResolver.resolve(
                                restricted = restricted[app.packageName],
                                ignoringOptimizations = app.packageName in ignoring,
                            )
                        val reason = unavailable[app.packageName]
                        BatteryAppItem(
                            packageName = app.packageName,
                            appName = app.label,
                            searchKey = bulkSearchKey(app.label, app.packageName),
                            mode = domainMode.toUi(),
                            modeKnown = domainMode != null,
                            isSystemApp = isHiddenByDefault(app),
                            bucketInfo = "",
                            stateReasonLabel = unreadableReason(domainMode != null),
                            changeable = reason == null,
                            unchangeableReason = reason,
                        )
                    }
                }
                // Instant render (v2.1.4 usage ranking): on a
                // fresh load, show the list immediately in the
                // last computed rank order while usage is being
                // measured; the fresh ranking replaces it below.
                if (!keepContent && generation == loadGeneration) {
                    val cached = BatteryRankCache.load(AppGraph.appContext)
                    val instant = com.appcontrol.pro.ui.v2.state.orderByCachedRank(
                        mergeStable(
                            baseItems,
                            sameTier = direct == previousDirect,
                            direct = direct,
                            installedPackages = installedPackages,
                        ),
                        cached,
                    )
                    _state.update {
                        it.copy(
                            loading = false,
                            loadError = null,
                            apps = instant,
                            directControl = direct,
                        )
                    }
                }
                // Usage measurement + ranking run off the main
                // thread (IO inside usageSignals; the merge and
                // sort on Default).
                val usage = usageData(apps)
                val percents = batteryPercents(apps, usage)
                val ranked = kotlinx.coroutines.withContext(
                    kotlinx.coroutines.Dispatchers.Default,
                ) {
                    com.appcontrol.pro.ui.v2.state.rankBatteryApps(
                        mergeStable(
                            baseItems.map { item ->
                                item.withUsage(usage[item.packageName])
                                    .withBatteryPercent(percents[item.packageName])
                            },
                            sameTier = direct == previousDirect,
                            direct = direct,
                            installedPackages = installedPackages,
                        ),
                    )
                }
                BatteryRankCache.save(
                    AppGraph.appContext,
                    ranked.map { it.packageName },
                )
                direct to ranked
            }.onSuccess { (direct, items) ->
                if (generation != loadGeneration) return@onSuccess
                _state.update {
                    it.copy(
                        loading = false,
                        loadError = null,
                        apps = items,
                        directControl = direct,
                    )
                }
            }.onFailure { err ->
                if (generation != loadGeneration) return@onFailure
                _state.update {
                    it.copy(
                        loading = false,
                        loadError = err.message
                            ?: AppGraph.appContext.getString(R.string.v213_load_failed),
                    )
                }
            }
        }
        loadOffenders(generation)
    }

    fun onShowSystemChange(show: Boolean) {
        _state.update { it.copy(showSystemApps = show) }
        runCatching { ShowSystemPrefs.save(AppGraph.appContext, PREFS_KEY, show) }
    }

    /** Measured usage for one app: ranking inputs + row figure parts. */
    private data class UsageData(
        val rank: com.appcontrol.pro.ui.v2.state.BatteryUsageRank,
        val estimateLabel: String?,
        /** Today's foreground minutes (battery-% split weights). */
        val fgMinutesToday: Double,
        /** Today's background minutes: fg-service + traffic-active (+ wakelock). */
        val bgMinutesToday: Double,
    )

    /**
     * Per-app measured usage from today's real signals
     * (v2.1.4 usage ranking): foreground minutes from UsageStats
     * event pairs where usage access allows, the background
     * estimate (wakelock → foreground-service → traffic) as the
     * fallback metric. Apps with no usable signal carry an
     * all-null rank and rank last — never a guessed figure.
     */
    private suspend fun usageData(apps: List<AppRef>): Map<String, UsageData> {
        val signals = runCatching { AppGraph.usageSignals.todaySignalsFor(apps) }
            .getOrDefault(emptyMap())
        val elapsed = elapsedMinutesToday()
        // Per-app wakelock reads in parallel (was a sequential
        // UsageStats query per app).
        return apps.mapParallel(16) { app ->
            val wakelock = runCatching {
                AppGraph.extendedUsage.wakelockMinutesPer24h(app.uid)
            }.getOrNull()
            val appSignals = signals[app.packageName]
            val estimate = BackgroundEstimateLogic.derive(
                signals = appSignals,
                wakelockMinutes = wakelock,
                elapsedMinutesToday = elapsed,
            )
            app.packageName to UsageData(
                rank = com.appcontrol.pro.ui.v2.state.BatteryUsageRank(
                    foregroundMinutes = appSignals?.foregroundMinutes,
                    estimateScore = when (estimate) {
                        BackgroundEstimate.NoData -> null
                        else -> BackgroundEstimateLogic.rankScore(estimate)
                    },
                    lastUsedMs = appSignals?.lastUsedMs ?: 0L,
                ),
                estimateLabel = estimateLabel(estimate),
                fgMinutesToday = appSignals?.foregroundMinutes ?: 0.0,
                bgMinutesToday = (appSignals?.foregroundServiceMinutes ?: 0.0) +
                    (appSignals?.bgTrafficActiveMinutes ?: 0.0) +
                    (wakelock ?: 0.0),
            )
        }.toMap()
    }

    /**
     * Applies measured usage to a row: ranking inputs merge
     * (standby bucket from the direct read survives), and the
     * secondary line leads with the usage figure that ranked
     * the app — foreground time where measured, then the
     * background estimate, then the standby-bucket fallback.
     */
    private fun BatteryAppItem.withUsage(usage: UsageData?): BatteryAppItem {
        if (usage == null) return this
        val context = AppGraph.appContext
        // Zero foreground use shows no usage figure (checker
        // A-3): "Not used today" on every quiet row is filler;
        // the ranking note already explains the order.
        val usageFigure = usage.rank.foregroundMinutes
            ?.takeIf { it > 0.0 }
            ?.let { fg ->
                context.getString(
                    R.string.v214_usage_today_fmt, formatMinutesLocalized(fg),
                )
            }
        val line = listOfNotNull(usageFigure, usage.estimateLabel)
            .joinToString(" · ")
            .ifBlank { bucketInfo }
        return copy(
            bucketInfo = line,
            usageRank = usage.rank.copy(
                standbyBucket = usageRank.standbyBucket,
            ),
        )
    }

    /** Applies a computed battery percent to a row's rank inputs. */
    private fun BatteryAppItem.withBatteryPercent(
        percent: com.appcontrol.pro.v2.data.AppBatteryPercent?,
    ): BatteryAppItem {
        if (percent == null) return this
        return copy(
            usageRank = usageRank.copy(
                batteryBgPercent = percent.bgPercent,
                batteryFgPercent = percent.fgPercent,
                batteryEstimated = percent.estimated,
                batteryWindowDays = percent.windowDays,
            ),
        )
    }

    /**
     * Battery % per app (v2.1.4): real batterystats shares
     * averaged over daily snapshots where Shizuku provides
     * power-use items; otherwise the marked estimate from
     * measured window usage and the observed level drain.
     * Empty map = no honest figure yet (rows show no badge).
     */
    private suspend fun batteryPercents(
        apps: List<AppRef>,
        usage: Map<String, UsageData>,
    ): Map<String, com.appcontrol.pro.v2.data.AppBatteryPercent> {
        val context = AppGraph.appContext
        val power = runCatching { AppGraph.extendedUsage.batteryPowerSnapshot() }
            .getOrNull()
        if (power != null) {
            val today = java.time.LocalDate.now(
                java.time.ZoneId.systemDefault(),
            ).toEpochDay()
            val snapshot = com.appcontrol.pro.v2.data.BatteryDaySnapshot(
                epochDay = today,
                perPackage = apps.associate { app ->
                    val u = usage[app.packageName]
                    app.packageName to com.appcontrol.pro.v2.data.BatteryDayUse(
                        fgMinutes = u?.fgMinutesToday ?: 0.0,
                        bgMinutes = u?.bgMinutesToday ?: 0.0,
                        powerMah = power.powerMahByUid[app.uid],
                    )
                },
                totalPowerMah = power.totalPowerMah,
                drainPercent = power.dischargePercent,
            )
            val snapshots = com.appcontrol.pro.v2.data.BatterySnapshotStore.upsert(
                com.appcontrol.pro.v2.data.BatterySnapshotStore.loadSnapshots(context),
                snapshot,
            )
            com.appcontrol.pro.v2.data.BatterySnapshotStore.saveSnapshots(
                context, snapshots,
            )
            val averaged = com.appcontrol.pro.v2.data.averageBatteryPercents(snapshots)
            if (averaged.isNotEmpty()) return averaged
        }
        // Estimate path: window usage shares of the observed
        // daily drain (level samples recorded on each load).
        recordBatteryLevel()
        val window = runCatching {
            AppGraph.usageSignals.windowUsageFor(apps, days = 15)
        }.getOrNull() ?: return emptyMap()
        if (window.daysAvailable == 0) return emptyMap()
        val drain = com.appcontrol.pro.v2.data.drainPercentPerDay(
            com.appcontrol.pro.v2.data.BatterySnapshotStore.loadLevels(context),
        )
        return com.appcontrol.pro.v2.data.estimateBatteryPercents(
            usage = window.perPackage,
            drainPercentPerDay = drain,
            windowDays = com.appcontrol.pro.v2.data.batteryWindowDays(
                window.daysAvailable,
            ),
        )
    }

    /** Records the current battery level (throttled to ~30 min). */
    private fun recordBatteryLevel() {
        val context = AppGraph.appContext
        val now = System.currentTimeMillis()
        val levels = com.appcontrol.pro.v2.data.BatterySnapshotStore.loadLevels(context)
        if (levels.isNotEmpty() && now - levels.last().epochMs < 30L * 60 * 1000) return
        val level = runCatching {
            val bm = context.getSystemService(
                android.os.BatteryManager::class.java,
            )
            bm?.getIntProperty(android.os.BatteryManager.BATTERY_PROPERTY_CAPACITY)
        }.getOrNull()?.takeIf { it in 0..100 } ?: return
        com.appcontrol.pro.v2.data.BatterySnapshotStore.recordLevel(
            context,
            com.appcontrol.pro.v2.data.BatteryLevelSample(now, level),
        )
    }

    /**
     * Row-state stability (v2.1.4 Worker L): a fresh unreadable
     * read never blanks a previously resolved circle during
     * Shizuku reconnects or transient read failures.
     */
    /**
     * Same-tier stability merge (v2.1.4 Worker L): only
     * predecessors from the SAME tier count — a genuine tier
     * change shows the new tier's honest modes. On a direct
     * reload, an app whose capability probe transiently failed
     * stays listed (capability is static; vanishing would be a
     * flap), while uninstalled apps never resurrect.
     */
    private fun mergeStable(
        items: List<BatteryAppItem>,
        sameTier: Boolean,
        direct: Boolean,
        installedPackages: Set<String>,
    ): List<BatteryAppItem> {
        if (!sameTier) return items
        val previous = _state.value.apps.associateBy { it.packageName }
        if (previous.isEmpty()) return items
        val merged = items.map { item ->
            com.appcontrol.pro.ui.v2.state.stableBatteryItem(
                item,
                previous[item.packageName],
            )
        }
        if (!direct) return merged
        val freshPackages = merged.map { it.packageName }.toSet()
        return merged + previous.values.filter {
            it.packageName !in freshPackages &&
                it.packageName in installedPackages
        }
    }

    /** "State could not be read" line for unreadable modes (Worker L). */
    private fun unreadableReason(known: Boolean): String? =
        if (known) {
            null
        } else {
            AppGraph.appContext.getString(R.string.v213_battery_state_unreadable)
        }

    /** Row secondary line for an estimate; null = no data (use fallback). */
    private fun estimateLabel(estimate: BackgroundEstimate): String? {
        val context = AppGraph.appContext
        return when (estimate) {
            is BackgroundEstimate.AwakeTime -> context.getString(
                R.string.v213_estimate_awake_fmt, formatMinutesLocalized(estimate.minutes),
            )
            is BackgroundEstimate.ForegroundService -> context.getString(
                R.string.v213_estimate_fg_service_fmt, formatMinutesLocalized(estimate.minutes),
            )
            is BackgroundEstimate.TrafficRough -> context.getString(
                R.string.v213_estimate_traffic_fmt,
                formatMinutesLocalized(estimate.minutes),
                ScanThresholds.formatBytes(estimate.bgBytesToday),
            )
            // v2.1.4 A6: "no activity" / "no data" lines are
            // identical filler on every row — the secondary line
            // exists only when it carries real per-app information
            // (a measured estimate above), so these map to no line.
            BackgroundEstimate.MeasuredNone -> null
            BackgroundEstimate.NoData -> null
        }
    }

    private fun formatMinutesLocalized(minutes: Double): String {
        val context = AppGraph.appContext
        val total = minutes.roundToInt()
        return when {
            minutes < 1.0 -> context.getString(R.string.v213_minutes_lt_one)
            total < 60 -> context.getString(R.string.v213_minutes_fmt, total)
            else -> context.getString(R.string.v213_hours_minutes_fmt, total / 60, total % 60)
        }
    }

    private fun elapsedMinutesToday(): Double {
        val zone = ZoneId.systemDefault()
        val startOfDayMs = LocalDate.now(zone).atStartOfDay(zone).toInstant().toEpochMilli()
        return ((System.currentTimeMillis() - startOfDayMs) / 60_000.0).coerceAtLeast(0.0)
    }

    /**
     * Top background-battery consumers (v2.1.3): behavior-engine
     * candidates re-derived from real signals — distinct values with
     * their basis; candidates with no measurable signal are dropped
     * instead of showing an identical placeholder duration.
     */
    private fun loadOffenders(generation: Int) {
        viewModelScope.launch {
            runCatching {
                // v2.1.4: shared 60 s analysis cache (see BulkViewModel).
                val report = com.appcontrol.pro.v2.behavior.BehaviorReportCache
                    .report(AppGraph.appContext)
                val candidates = report.offenders.topBgBattery
                if (candidates.isEmpty()) return@runCatching emptyList()
                val signals = runCatching {
                    AppGraph.usageSignals.todaySignalsFor(candidates.map { it.app })
                }.getOrDefault(emptyMap())
                val elapsed = elapsedMinutesToday()
                val context = AppGraph.appContext
                candidates.mapParallel(8) { stat ->
                    val wakelock = runCatching {
                        AppGraph.extendedUsage.wakelockMinutesPer24h(stat.app.uid)
                    }.getOrNull()
                    val estimate = BackgroundEstimateLogic.derive(
                        signals = signals[stat.app.packageName],
                        wakelockMinutes = wakelock,
                        elapsedMinutesToday = elapsed,
                    )
                    val basis = when (estimate) {
                        is BackgroundEstimate.AwakeTime ->
                            context.getString(R.string.v213_basis_awake)
                        is BackgroundEstimate.ForegroundService ->
                            context.getString(R.string.v213_basis_fg_service)
                        is BackgroundEstimate.TrafficRough -> context.getString(
                            R.string.v213_basis_traffic_fmt,
                            ScanThresholds.formatBytes(estimate.bgBytesToday),
                        )
                        BackgroundEstimate.MeasuredNone,
                        BackgroundEstimate.NoData -> return@mapParallel null
                    }
                    OffenderUi(
                        packageName = stat.app.packageName,
                        label = stat.app.label,
                        primaryMetricLabel = "≈ ${formatMinutesLocalized(estimate.minutes)}",
                        secondaryLabel = basis,
                        trendLabel = "",
                        isEstimate = true,
                    ) to BackgroundEstimateLogic.rankScore(estimate)
                }.filterNotNull().sortedByDescending { it.second }.map { it.first }.take(5)
            }.onSuccess { offenders ->
                if (generation != loadGeneration) return@onSuccess
                _state.update { it.copy(offenders = offenders) }
            }
        }
    }

    fun onQueryChange(query: String) = _state.update { it.copy(query = query) }

    fun onFilterChange(filter: BatteryFilter) = _state.update { it.copy(filter = filter) }

    fun onModeSelect(packageName: String, mode: BatteryMode) {
        // Shizuku path only: one tap applies automatically. The
        // No-Shizuku path never calls this — its taps show the
        // mode's settings guidance and deep-link instead.
        if (!_state.value.directControl) return
        val current = _state.value.apps.firstOrNull { it.packageName == packageName } ?: return
        if (!current.changeable) return
        if (current.applying || (current.modeKnown && current.mode == mode)) return
        _state.update { state ->
            state.copy(
                apps = state.apps.map {
                    if (it.packageName == packageName) {
                        it.copy(applying = true, applyingMode = mode, lastResultMessage = null)
                    } else {
                        it
                    }
                },
            )
        }
        viewModelScope.launch {
            val result: OpResult = runCatching {
                AppGraph.gateway.setBatteryMode(packageName, mode.toDomain())
            }.getOrElse {
                OpResult.Failed(
                    it.message ?: AppGraph.appContext.getString(R.string.v213_apply_failed),
                )
            }
            // Readback verify (v2.1.4): the circle always ends on
            // the mode Android actually reports after the write —
            // including after a partial/failed apply — never on
            // the merely-requested mode.
            val readback: BatteryMode? = runCatching {
                AppGraph.gateway.readBatteryMode(packageName)
            }.getOrNull()?.let { domain ->
                when (domain) {
                    com.appcontrol.pro.v2.domain.BatteryMode.DISABLE -> BatteryMode.DISABLE
                    com.appcontrol.pro.v2.domain.BatteryMode.SMART -> BatteryMode.SMART
                    com.appcontrol.pro.v2.domain.BatteryMode.ALWAYS_ALLOW ->
                        BatteryMode.ALWAYS_ALLOW
                }
            }
            val outcome = batteryApplyOutcome(
                previousMode = current.mode,
                previousKnown = current.modeKnown,
                targetMode = mode,
                result = result,
                readbackMode = readback,
            )
            _state.update { state ->
                state.copy(
                    apps = state.apps.map { item ->
                        if (item.packageName != packageName) item
                        else item.copy(
                            applying = false,
                            applyingMode = null,
                            mode = outcome.mode,
                            modeKnown = outcome.modeKnown,
                            lastResultSuccess = outcome.success,
                            lastResultMessage = when (outcome.message) {
                                BatteryApplyMessage.APPLIED ->
                                    AppGraph.appContext.getString(R.string.v213_applied)
                                BatteryApplyMessage.APPLIED_UNVERIFIED ->
                                    AppGraph.appContext.getString(R.string.v213_applied_unverified)
                                BatteryApplyMessage.FAILED -> outcome.failureReason
                                    ?: AppGraph.appContext.getString(R.string.v213_apply_failed)
                            },
                        )
                    },
                )
            }
            if (pendingTierReload && _state.value.apps.none { it.applying }) {
                pendingTierReload = false
                load()
            }
        }
    }

    private fun com.appcontrol.pro.v2.domain.BatteryMode?.toUi(): BatteryMode = when (this) {
        com.appcontrol.pro.v2.domain.BatteryMode.DISABLE -> BatteryMode.DISABLE
        com.appcontrol.pro.v2.domain.BatteryMode.ALWAYS_ALLOW -> BatteryMode.ALWAYS_ALLOW
        else -> BatteryMode.SMART
    }

    private fun BatteryMode.toDomain(): com.appcontrol.pro.v2.domain.BatteryMode = when (this) {
        BatteryMode.DISABLE -> com.appcontrol.pro.v2.domain.BatteryMode.DISABLE
        BatteryMode.SMART -> com.appcontrol.pro.v2.domain.BatteryMode.SMART
        BatteryMode.ALWAYS_ALLOW -> com.appcontrol.pro.v2.domain.BatteryMode.ALWAYS_ALLOW
    }

    // The unreadable-mode note moved to BatteryAppItem.stateReasonLabel
    // (v2.1.4 Worker L): rendered as its own line, so bucketInfo
    // carries only the usage figure / estimate (A6-clean).

    private fun bucketLabel(bucket: Int?): String {
        val context = AppGraph.appContext
        return when (bucket) {
            5 -> context.getString(R.string.v213_standby_exempted)
            10 -> context.getString(R.string.v213_standby_active)
            20 -> context.getString(R.string.v213_standby_working_set)
            30 -> context.getString(R.string.v213_standby_frequent)
            40 -> context.getString(R.string.v213_standby_rare)
            45 -> context.getString(R.string.v213_standby_restricted)
            50 -> context.getString(R.string.v213_standby_never)
            else -> context.getString(R.string.v213_standby_unknown)
        }
    }

}

/**
 * Persisted most-used-first order for instant render
 * (v2.1.4 usage ranking): the last computed ranking is stored
 * as a package list so a fresh screen open shows apps in
 * their ranked positions immediately, before usage is
 * re-measured. Order only — figures always come from fresh
 * reads.
 */
object BatteryRankCache {
    private const val PREFS_NAME = "amar_battery_rank"
    private const val KEY_ORDER = "ranked_packages"

    fun load(context: android.content.Context): List<String> = runCatching {
        context.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
            .getString(KEY_ORDER, null)
            ?.split('\n')
            ?.filter { it.isNotBlank() }
            ?: emptyList()
    }.getOrDefault(emptyList())

    fun save(context: android.content.Context, packages: List<String>) {
        runCatching {
            context.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_ORDER, packages.joinToString("\n"))
                .apply()
        }
    }
}

/** Result message a battery apply ends with (v2.1.4). */
enum class BatteryApplyMessage { APPLIED, APPLIED_UNVERIFIED, FAILED }

/** Display state after a Shizuku battery apply + readback. */
data class BatteryApplyOutcome(
    val mode: BatteryMode,
    val modeKnown: Boolean,
    val success: Boolean,
    val message: BatteryApplyMessage,
    val failureReason: String? = null,
)

/**
 * Resolves what a row shows after a Shizuku apply (v2.1.4,
 * unit-tested): the readback mode wins whenever Android reports
 * one — success, partial failure, or unverified bucket — so the
 * circle reflects the real system state. Without a readback, a
 * verified gateway success shows the target mode; anything else
 * keeps the previous state. An unverified apply whose readback
 * matches the target counts as applied (the gateway's unverified
 * case is the standby bucket not sticking while the deciding
 * app-op did), with the unverified note kept visible.
 */
fun batteryApplyOutcome(
    previousMode: BatteryMode,
    previousKnown: Boolean,
    targetMode: BatteryMode,
    result: OpResult,
    readbackMode: BatteryMode?,
): BatteryApplyOutcome = when (result) {
    is OpResult.Success -> BatteryApplyOutcome(
        mode = readbackMode ?: targetMode,
        modeKnown = true,
        success = true,
        message = BatteryApplyMessage.APPLIED,
    )
    is OpResult.Unverified -> BatteryApplyOutcome(
        mode = readbackMode ?: previousMode,
        modeKnown = readbackMode != null || previousKnown,
        success = readbackMode == targetMode,
        message = BatteryApplyMessage.APPLIED_UNVERIFIED,
    )
    is OpResult.Failed -> BatteryApplyOutcome(
        mode = readbackMode ?: previousMode,
        modeKnown = readbackMode != null || previousKnown,
        success = false,
        message = BatteryApplyMessage.FAILED,
        failureReason = result.reason,
    )
}
