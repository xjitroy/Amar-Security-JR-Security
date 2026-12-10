package com.appcontrol.pro.ui.v2

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkOpResult
import com.appcontrol.pro.ui.v2.state.BulkPhase
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.bulkSearchKey
import com.appcontrol.pro.ui.v2.state.OffenderUi
import com.appcontrol.pro.ui.v2.state.stableBulkItem
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.FeatureId
import com.appcontrol.pro.v2.data.NotifState
import com.appcontrol.pro.v2.data.NotifStateRead
import com.appcontrol.pro.v2.data.NotifSummary
import com.appcontrol.pro.v2.data.NotifUnknownReason
import com.appcontrol.pro.v2.data.TierResolver
import com.appcontrol.pro.v2.data.TodayUsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.engine.ScanThresholds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class BulkKind { NOTIFICATIONS, BG_DATA }

/** Packages never offered as control targets (Amar itself + Shizuku). */
internal val NON_LISTABLE_PACKAGES: Set<String> = setOf(
    "com.appcontrol.pro",
    "moe.shizuku.privileged.api",
)

/** True when [app] may appear in the control lists at all. */
fun isListableApp(app: AppRef): Boolean =
    app.packageName !in NON_LISTABLE_PACKAGES

/**
 * True for obscure system components (system app with no launcher
 * entry — navigation bars, vendor services): hidden by default
 * (v2.1.3). User apps and launcher system apps (e.g. Chrome) are
 * controllable and always listed.
 */
fun isHiddenByDefault(app: AppRef): Boolean = app.isSystem && !app.hasLauncher

/**
 * Stable direct-control flag for a Shizuku status emission
 * (v2.1.4, Worker L connection-manager contract): while the
 * shared manager is [ShizukuStatus.Connecting] the previous
 * tier is kept, so bulk rows never flap between direct and
 * guided layouts during a rebind. Only Connected upgrades to
 * direct control; terminal states (not installed / not running
 * / permission required / error) downgrade to the guided path.
 */
internal fun stableDirectControl(
    status: ShizukuStatus,
    previousDirect: Boolean,
): Boolean = when (status) {
    is ShizukuStatus.Connected -> true
    is ShizukuStatus.Connecting -> previousDirect
    else -> false
}

/**
 * Persisted "Show system apps" preference per list screen (v2.1.3).
 * Default OFF; a one-time reset on upgrade ([FILTER_VERSION]) turns
 * a stale ON from an older build back OFF so the new default
 * filtering is what the user first sees.
 */
object ShowSystemPrefs {
    const val FILTER_VERSION: Int = 213
    private const val PREFS_NAME = "amar_list_filters"
    private const val KEY_VERSION = "filter_version"

    /** Pure upgrade rule: older filter version → OFF once. */
    fun resolve(stored: Boolean?, storedVersion: Int): Boolean =
        if (storedVersion < FILTER_VERSION) false else stored ?: false

    fun load(context: Context, key: String): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val stored = if (prefs.contains(key)) prefs.getBoolean(key, false) else null
        val resolved = resolve(stored, prefs.getInt(KEY_VERSION, 0))
        if (prefs.getInt(KEY_VERSION, 0) < FILTER_VERSION) {
            prefs.edit()
                .putInt(KEY_VERSION, FILTER_VERSION)
                .putBoolean(key, resolved)
                .apply()
        }
        return resolved
    }

    fun save(context: Context, key: String, value: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_VERSION, FILTER_VERSION)
            .putBoolean(key, value)
            .apply()
    }
}

/**
 * Shared ViewModel for Notification Control and Background Data Control.
 *
 * Dual-path (Jit 18:44): with Shizuku connected, select → Confirm applies
 * directly with per-app verification. Without Shizuku (Tier 0), Confirm
 * opens a guided walkthrough to each app's system settings page —
 * Android gives no public API to flip these switches directly.
 *
 * v2.1.3 honesty fixes: obscure system components are hidden by
 * default; notification on/off is read without Shizuku where Android
 * exposes it (app-op + runtime permission) with "Unknown" only when
 * truly unreadable; background-data rows show measured today usage;
 * top-offender metrics are short real values with their basis, never
 * identical placeholders.
 */
class BulkViewModel(private val kind: BulkKind) : ViewModel() {

    private val prefsKey: String
        get() = if (kind == BulkKind.NOTIFICATIONS) {
            "show_system_notifications"
        } else {
            "show_system_bgdata"
        }

    private val _state = MutableStateFlow(
        BulkUiState(
            showSystemApps = runCatching {
                ShowSystemPrefs.load(AppGraph.appContext, prefsKey)
            }.getOrDefault(false),
        ),
    )
    val state: StateFlow<BulkUiState> = _state.asStateFlow()


    private var appsByPackage: Map<String, AppRef> = emptyMap()

    /** Tier changed mid-apply: refresh after results instead of wiping the apply. */
    private var pendingTierReload = false

    /** Guards against a slow stale load overwriting a newer one. */
    private var loadGeneration = 0

    /**
     * v2.1.4 lazy load: the heavy list load runs on first
     * visibility ([ensureLoaded]), not at app start — all screen
     * ViewModels are created at the root, and eager loads made
     * startup + every resume pay for screens never opened.
     */
    private var everLoaded = false

    companion object {
        /** Connected-ness must be stable this long before a tier reload. */
        const val TIER_RELOAD_STABLE_MS: Long = 700L
    }

    /** Loads the list the first time the screen becomes visible. */
    fun ensureLoaded() {
        if (everLoaded) return
        load()
    }

    private val featureId: FeatureId
        get() = if (kind == BulkKind.NOTIFICATIONS) FeatureId.NOTIFICATIONS else FeatureId.BG_DATA

    init {
        viewModelScope.launch {
            // Flap-stable tier reloads (v2.1.4 Worker F jank
            // audit): a Shizuku connected-ness change reloads the
            // list only once it has been stable for
            // TIER_RELOAD_STABLE_MS — a binder flap must not
            // reload (and visibly jitter) the list per bounce.
            // The manager damps downgrades too; this is the
            // consumer-side belt to that brace.
            var lastReloadedDirect: Boolean? = null
            var reloadJob: kotlinx.coroutines.Job? = null
            AppGraph.shizukuManager.status.collect { status ->
                // Connecting keeps the previous tier (stable row
                // states): rows must not flap to the guided layout
                // while the shared manager rebinds.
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
                            if (_state.value.phase == BulkPhase.APPLYING) {
                                pendingTierReload = true
                            } else {
                                // Preserve selection / walkthrough / results.
                                refreshOnResume()
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Foreground return (v2.1.1 stale-state fix): re-read live app
     * states and grant-dependent paths after the user comes back from
     * system Settings, WITHOUT wiping an in-progress walkthrough or
     * the current selection.
     */
    fun refreshOnResume() {
        // v2.1.4: a screen never opened has nothing to refresh.
        if (!everLoaded) return
        val phase = _state.value.phase
        if (phase == BulkPhase.APPLYING) return
        val generation = ++loadGeneration
        val selectedBefore = _state.value.apps.filter { it.selected }
            .map { it.packageName }.toSet()
        val walkthroughBefore = _state.value.walkthroughDone
        viewModelScope.launch {
            runCatching {
                val tier = TierResolver.resolve(
                    AppGraph.appContext,
                    shizukuConnected = stableDirectControl(
                        AppGraph.shizukuManager.status.value,
                        _state.value.directControl,
                    ),
                )
                val direct = TierResolver.pathFor(featureId, tier).directControl
                val apps = listableApps()
                val items = if (direct) loadDirect(apps) else loadTier0(apps)
                // Usage ranking (v2.1.4): most-used first, one
                // unified order incl. system apps; computed off
                // the main thread.
                direct to withContext(Dispatchers.Default) { rankBulkApps(items) }
                    .map { item ->
                        if (item.packageName in selectedBefore) {
                            item.copy(selected = true)
                        } else {
                            item
                        }
                    }
            }.onSuccess { (direct, items) ->
                if (generation != loadGeneration) return@onSuccess
                _state.update { current ->
                    // Action availability (v2.1.4): a selection that can
                    // no longer take effect (state changed in system
                    // settings meanwhile) is dropped, never applied as
                    // a silent no-op.
                    val pruned = items.map { item ->
                        if (item.selected && !item.eligible) {
                            item.copy(selected = false)
                        } else {
                            item
                        }
                    }
                    // Guided-path verification where detectable: a
                    // notification row read back as OFF after the
                    // settings trip is verified done, no manual tick
                    // needed. Background-data state is not readable
                    // without Shizuku, so its Done tick stays manual.
                    val verifiedDone = if (
                        current.phase == BulkPhase.WALKTHROUGH &&
                        kind == BulkKind.NOTIFICATIONS
                    ) {
                        // Direction-aware readback: OFF verifies a
                        // turn-off walkthrough, ON verifies a
                        // turn-on walkthrough (v2.1.4 reversible).
                        val targetState = if (current.direction == BulkDirection.APPLY) {
                            BulkAppState.DISABLED
                        } else {
                            BulkAppState.ENABLED
                        }
                        pruned.filter {
                            it.selected && it.state == targetState
                        }.map { it.packageName }.toSet()
                    } else {
                        emptySet()
                    }
                    current.copy(
                        loading = false,
                        loadError = null,
                        apps = pruned,
                        directControl = direct,
                        walkthroughDone = walkthroughBefore + verifiedDone,
                    )
                }
            }.onFailure { err ->
                if (generation != loadGeneration) return@onFailure
                // Keep a usable list on a transient refresh failure;
                // only surface the error when there is nothing to show.
                if (_state.value.apps.isEmpty()) {
                    _state.update {
                        it.copy(
                            loading = false,
                            loadError = err.message
                                ?: AppGraph.appContext.getString(R.string.v213_load_failed),
                        )
                    }
                }
            }
        }
        loadOffenders()
    }

    fun load() {
        everLoaded = true
        val generation = ++loadGeneration
        _state.update {
            it.copy(
                // Render instantly from cache (v2.1.4): a reload
                // with rows already on screen refreshes behind
                // them instead of blanking the list to a spinner.
                loading = it.apps.isEmpty(), loadError = null,
                phase = BulkPhase.SELECTING, results = emptyList(), walkthroughDone = emptySet(),
            )
        }
        viewModelScope.launch {
            runCatching {
                val tier = TierResolver.resolve(
                    AppGraph.appContext,
                    shizukuConnected = stableDirectControl(
                        AppGraph.shizukuManager.status.value,
                        _state.value.directControl,
                    ),
                )
                val direct = TierResolver.pathFor(featureId, tier).directControl
                val apps = listableApps()
                val items = if (direct) loadDirect(apps) else loadTier0(apps)
                // Usage ranking (v2.1.4): most-used first, one
                // unified order incl. system apps; computed off
                // the main thread.
                direct to withContext(Dispatchers.Default) { rankBulkApps(items) }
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
        loadOffenders()
    }

    fun onShowSystemChange(show: Boolean) {
        _state.update { it.copy(showSystemApps = show) }
        runCatching { ShowSystemPrefs.save(AppGraph.appContext, prefsKey, show) }
    }

    private suspend fun listableApps(): List<AppRef> {
        val apps = AppGraph.inventory.listApps().filter(::isListableApp)
        appsByPackage = apps.associateBy { it.packageName }
        return apps
    }

    /**
     * Top offenders with short, real metrics (v2.1.3): the behavior
     * engine supplies candidates + trend; the displayed value is
     * re-derived from today's measured signals so rows show distinct
     * numbers with their basis instead of long squeezed labels.
     */
    private fun loadOffenders() {
        viewModelScope.launch {
            runCatching {
                // v2.1.4: one shared analysis for all three
                // control lists (60 s cache), not one per screen.
                val report = com.appcontrol.pro.v2.behavior.BehaviorReportCache
                    .report(AppGraph.appContext)
                when (kind) {
                    BulkKind.NOTIFICATIONS -> notificationOffenders(report.offenders.topNotifications)
                    BulkKind.BG_DATA -> bgDataOffenders(report.offenders.topBgData)
                }
            }.onSuccess { offenders ->
                _state.update { it.copy(offenders = offenders) }
            }
        }
    }

    private suspend fun notificationOffenders(
        candidates: List<com.appcontrol.pro.v2.behavior.OffenderStat>,
    ): List<OffenderUi> {
        if (candidates.isEmpty()) return emptyList()
        val counts = runCatching {
            AppGraph.tier0Reads.notificationCounts(candidates.map { it.app.packageName }, days = 1)
        }.getOrDefault(emptyMap())
        val measured = mutableListOf<Pair<OffenderUi, Int>>()
        val fallback = mutableListOf<OffenderUi>()
        for (stat in candidates) {
            val summary = counts[stat.app.packageName]
            if (summary == null || summary.newToday <= 0) {
                // No measured count for a candidate: keep the engine's
                // real label rather than inventing a number.
                fallback += OffenderUi(
                    packageName = stat.app.packageName,
                    label = stat.app.label,
                    primaryMetricLabel = stat.primaryMetricLabel,
                    secondaryLabel = stat.secondaryLabel,
                    trendLabel = stat.trendLabel,
                    isEstimate = stat.isEstimate,
                )
            } else {
                measured += OffenderUi(
                    packageName = stat.app.packageName,
                    label = stat.app.label,
                    primaryMetricLabel = summary.newToday.toString(),
                    secondaryLabel = AppGraph.appContext.getString(
                        R.string.v213_offenders_notif_basis_fmt,
                        summary.eventsInPeriod,
                    ),
                    trendLabel = stat.trendLabel,
                    isEstimate = false,
                ) to summary.newToday
            }
        }
        // Re-sort measured rows by today's count; fallback rows keep
        // engine order at the end.
        return (measured.sortedByDescending { it.second }.map { it.first } + fallback).take(5)
    }

    private suspend fun bgDataOffenders(
        candidates: List<com.appcontrol.pro.v2.behavior.OffenderStat>,
    ): List<OffenderUi> {
        if (candidates.isEmpty()) return emptyList()
        val signals = runCatching {
            AppGraph.usageSignals.todaySignalsFor(candidates.map { it.app })
        }.getOrDefault(emptyMap())
        val measured = mutableListOf<Pair<OffenderUi, Long>>()
        val fallback = mutableListOf<OffenderUi>()
        for (stat in candidates) {
            val entry = signals[stat.app.packageName]
            val bytes = entry?.takeIf { it.netKnown }?.bgBytesToday
            if (bytes != null) {
                if (bytes <= 0L) continue // measured: not an offender today
                measured += OffenderUi(
                    packageName = stat.app.packageName,
                    label = stat.app.label,
                    primaryMetricLabel = ScanThresholds.formatBytes(bytes),
                    secondaryLabel = AppGraph.appContext.getString(
                        R.string.v213_offenders_data_basis,
                    ),
                    trendLabel = stat.trendLabel,
                    isEstimate = false,
                ) to bytes
            } else {
                fallback += OffenderUi(
                    packageName = stat.app.packageName,
                    label = stat.app.label,
                    primaryMetricLabel = stat.primaryMetricLabel,
                    secondaryLabel = stat.secondaryLabel,
                    trendLabel = stat.trendLabel,
                    isEstimate = stat.isEstimate,
                )
            }
        }
        return (measured.sortedByDescending { it.second }.map { it.first } + fallback).take(5)
    }

    /** Per-app availability inputs read from PackageManager (v2.1.4). */
    private data class AvailabilityInputs(
        val hasInternet: Boolean,
        /** FLAG_PERSISTENT core process: restriction actions cannot take effect. */
        val persistent: Boolean,
        /** Disabled apps stay actionable (policy persists); shown as a row note. */
        val appEnabled: Boolean,
        /** Other packages sharing this app's UID (UID-level controls affect them too). */
        val sharedUidSiblings: Int,
    )

    private fun availabilityInputs(apps: List<AppRef>): Map<String, AvailabilityInputs> {
        val pm = AppGraph.appContext.packageManager
        return apps.associate { app ->
            val hasInternet = runCatching {
                pm.checkPermission(
                    android.Manifest.permission.INTERNET,
                    app.packageName,
                ) == android.content.pm.PackageManager.PERMISSION_GRANTED
            }.getOrDefault(true)
            val info = runCatching {
                pm.getApplicationInfo(app.packageName, 0)
            }.getOrNull()
            val persistent = info != null &&
                (info.flags and android.content.pm.ApplicationInfo.FLAG_PERSISTENT) != 0
            val enabled = info?.enabled ?: true
            val siblings = runCatching {
                (pm.getPackagesForUid(app.uid)?.size ?: 1) - 1
            }.getOrDefault(0).coerceAtLeast(0)
            app.packageName to AvailabilityInputs(
                hasInternet = hasInternet,
                persistent = persistent,
                appEnabled = enabled,
                sharedUidSiblings = siblings,
            )
        }
    }

    /**
     * Applies the action-availability verdict (see [bulkAvailability]):
     * rows whose action cannot take effect become ineligible with a
     * plain reason; already-applied rows offer Restore instead.
     */
    private fun BulkAppItem.withAvailability(
        app: AppRef?,
        inputs: AvailabilityInputs?,
    ): BulkAppItem {
        val verdict = bulkAvailability(
            kind = kind,
            state = state,
            uid = app?.uid ?: FIRST_APPLICATION_UID,
            hasInternetPermission = inputs?.hasInternet ?: true,
            persistent = inputs?.persistent ?: false,
        )
        val context = AppGraph.appContext
        fun reasonText(reason: BulkUnavailableReason?): String? = when (reason) {
            BulkUnavailableReason.ALREADY_APPLIED -> context.getString(
                if (kind == BulkKind.NOTIFICATIONS) {
                    R.string.v214_reason_already_off
                } else {
                    R.string.v214_reason_already_restricted
                },
            )
            BulkUnavailableReason.ALREADY_RESTORED -> context.getString(
                if (kind == BulkKind.NOTIFICATIONS) {
                    R.string.v214_reason_already_on
                } else {
                    R.string.v214_reason_already_allowed
                },
            )
            BulkUnavailableReason.NO_INTERNET_PERMISSION ->
                context.getString(R.string.v214_reason_no_internet)
            BulkUnavailableReason.SYSTEM_UID ->
                context.getString(R.string.v214_reason_system_component)
            BulkUnavailableReason.PERSISTENT_CORE ->
                context.getString(R.string.v214_reason_system_component)
            null -> null
        }
        val applyReason = reasonText(verdict.reason)
        val restoreReason = reasonText(verdict.restoreReason)
        // UID-level honesty for background data: restricting a shared
        // UID restricts its sibling packages too — say so on the row.
        val sharedNote = if (
            kind == BulkKind.BG_DATA && (inputs?.sharedUidSiblings ?: 0) > 0
        ) {
            context.getString(
                R.string.v214_shared_uid_note_fmt,
                inputs!!.sharedUidSiblings,
            )
        } else {
            null
        }
        // A disabled app stays actionable (the policy persists and
        // applies on re-enable); the row states it plainly instead
        // of blocking the action.
        val disabledNote = if (inputs?.appEnabled == false) {
            context.getString(R.string.v214_reason_app_disabled)
        } else {
            null
        }
        val direction = _state.value.direction
        return copy(
            eligible = if (direction == BulkDirection.APPLY) {
                verdict.canApply
            } else {
                verdict.canRestore
            },
            ineligibleReason = if (direction == BulkDirection.APPLY) {
                applyReason
            } else {
                restoreReason
            },
            alreadyApplied = verdict.alreadyApplied,
            canRestore = verdict.canRestore,
            canApply = verdict.canApply,
            applyReason = applyReason,
            restoreReason = restoreReason,
            detailLabel = listOfNotNull(detailLabel, disabledNote, sharedNote)
                .joinToString(" · ").ifBlank { null },
        )
    }

    /**
     * Reversible selection (v2.1.4): switch the bulk action
     * direction. Eligibility flips per row from the stored
     * per-direction verdicts; the selection clears so the
     * confirm action can never surprise.
     */
    fun onDirectionChange(direction: BulkDirection) {
        _state.update { current ->
            if (current.direction == direction) {
                current
            } else {
                current.copy(
                    direction = direction,
                    apps = current.apps.map { item ->
                        item.copy(
                            eligible = if (direction == BulkDirection.APPLY) {
                                item.canApply
                            } else {
                                item.canRestore
                            },
                            ineligibleReason = if (direction == BulkDirection.APPLY) {
                                item.applyReason
                            } else {
                                item.restoreReason
                            },
                            selected = false,
                        )
                    },
                )
            }
        }
    }


    /** "Used 2 h 15 m today" from foreground minutes; null under a minute. */
    private fun usedTodayLabel(foregroundMinutes: Double?): String? {
        if (foregroundMinutes == null || foregroundMinutes < 1.0) return null
        val total = foregroundMinutes.toInt()
        val hours = total / 60
        val minutes = total % 60
        val context = AppGraph.appContext
        val duration = when {
            hours > 0 && minutes > 0 ->
                context.getString(R.string.v214_duration_hm_fmt, hours, minutes)
            hours > 0 -> context.getString(R.string.v214_duration_h_fmt, hours)
            else -> context.getString(R.string.v214_duration_m_fmt, minutes)
        }
        return context.getString(R.string.v214_used_today_fmt, duration)
    }

    /**
     * Row detail with the usage figure first and the averaging
     * window last (e.g. "Used 2 h today · 12 notifications
     * today · 7-day avg"), so the badge figure and the ranking
     * are understandable and their provenance is stated.
     */
    private fun withUsedPrefix(
        detail: String?,
        foregroundMinutes: Double?,
        usageAccess: Boolean,
        metric: DailyMetric? = null,
    ): String? = listOfNotNull(
        if (usageAccess) usedTodayLabel(foregroundMinutes) else null,
        detail,
        metric?.let {
            AppGraph.appContext.getString(R.string.v214_window_avg_fmt, it.windowDays)
        },
    ).joinToString(" · ").ifBlank { null }

    /** Notifications-per-day metric over the listener's real observed window. */
    private fun notifMetric(summary: NotifSummary?, observedDays: Int): DailyMetric? =
        summary?.let { notificationDailyMetric(it.newInPeriod, it.days, observedDays) }

    /** "42/day" badge text; "≈"-prefixed when estimated. Null = unmeasured. */
    private fun notifBadgeLabel(metric: DailyMetric?): String? {
        if (metric == null) return null
        val context = AppGraph.appContext
        val base = context.getString(
            R.string.v214_badge_per_day_fmt,
            ScanThresholds.formatRate(metric.perDay),
        )
        return if (metric.estimated) {
            context.getString(R.string.v214_badge_approx_fmt, base)
        } else {
            base
        }
    }

    /** "18.0 MB/day" badge text; "≈"-prefixed when estimated. */
    private fun dataBadgeLabel(metric: DailyMetric?): String? {
        if (metric == null) return null
        val context = AppGraph.appContext
        val base = context.getString(
            R.string.v214_badge_per_day_fmt,
            ScanThresholds.formatBytes(metric.perDay.toLong()),
        )
        return if (metric.estimated) {
            context.getString(R.string.v214_badge_approx_fmt, base)
        } else {
            base
        }
    }

    /** Spoken badge form: figure + averaging window. */
    private fun notifBadgeDesc(metric: DailyMetric?): String? = metric?.let {
        AppGraph.appContext.getString(
            R.string.v214_badge_notif_desc_fmt,
            ScanThresholds.formatRate(it.perDay),
            it.windowDays,
        )
    }

    private fun dataBadgeDesc(metric: DailyMetric?): String? = metric?.let {
        AppGraph.appContext.getString(
            R.string.v214_badge_data_desc_fmt,
            ScanThresholds.formatBytes(it.perDay.toLong()),
            it.windowDays,
        )
    }

    /**
     * Rank by the daily metric (Jit 10:56 IST): notifications/day
     * here, background bytes/day for data. Foreground minutes
     * break ties when measured.
     */
    private fun bgRank(metric: DailyMetric?, entry: TodayUsageSignals?): BulkRankScore =
        bulkRankScore(
            metricPerDay = metric?.perDay,
            foregroundMinutes = entry?.foregroundMinutes?.takeIf { it > 0.0 },
            metricSecondary = entry?.bgTrafficActiveMinutes ?: 0.0,
        )

    private fun notifRank(
        metric: DailyMetric?,
        summary: NotifSummary?,
        entry: TodayUsageSignals?,
    ): BulkRankScore = bulkRankScore(
        metricPerDay = metric?.perDay,
        foregroundMinutes = entry?.foregroundMinutes?.takeIf { it > 0.0 },
        metricSecondary = summary?.newToday?.toDouble() ?: 0.0,
    )

    /** Observed notification window in days (0 = listener never recorded). */
    private suspend fun notifObservedDays(requestedDays: Int): Int {
        val since = runCatching { AppGraph.tier0Reads.notificationCountingSince() }
            .getOrNull()
            ?.let { runCatching { java.time.LocalDate.parse(it) }.getOrNull() }
        return observedWindowDays(since, java.time.LocalDate.now(), requestedDays)
    }

    /** 7-day background bytes per UID (deduplicated; null = unmeasured). */
    private suspend fun bgBytes7dByUid(apps: List<AppRef>): Map<Int, Long?> =
        apps.map { it.uid }.distinct().associateWith { uid ->
            runCatching { AppGraph.usageSignals.bgDataBytes7d(uid) }.getOrNull()
        }

    /** Shizuku path: live privileged state reads, Tier-0 fallback when unreadable. */
    private suspend fun loadDirect(apps: List<AppRef>): List<BulkAppItem> {
        val inputs = availabilityInputs(apps)
        val raw = when (kind) {
        BulkKind.NOTIFICATIONS -> {
            val counts = runCatching {
                AppGraph.tier0Reads.notificationCounts(apps.map { it.packageName })
            }.getOrDefault(emptyMap())
            // v2.1.4: per-app privileged reads run 16-wide
            // instead of sequentially (hundreds of Shizuku round
            // trips made this list take seconds to appear). The
            // Tier-0 fallback batch is fetched once, only when a
            // privileged read actually failed.
            val enabledByPackage = apps.mapParallel(16) { app ->
                app.packageName to AppGraph.gateway.readNotificationState(app.packageName)
            }.toMap()
            val tier0States = if (enabledByPackage.values.any { it == null }) {
                runCatching {
                    AppGraph.tier0Reads.notificationStates(apps)
                }.getOrDefault(emptyMap())
            } else {
                emptyMap()
            }
            val signals = runCatching { AppGraph.usageSignals.todaySignalsFor(apps) }
                .getOrDefault(emptyMap())
            val usageAccess = TierResolver.hasUsageAccess(AppGraph.appContext)
            val observedDays = notifObservedDays(requestedDays = 7)
            apps.map { app ->
                val enabled = enabledByPackage[app.packageName]
                val summary = counts[app.packageName]
                val entry = signals[app.packageName]
                val metric = notifMetric(summary, observedDays)
                val rank = notifRank(metric, summary, entry)
                if (enabled != null) {
                    BulkAppItem(
                        packageName = app.packageName,
                        appName = app.label,
                        searchKey = bulkSearchKey(app.label, app.packageName),
                        state = if (enabled) BulkAppState.ENABLED else BulkAppState.DISABLED,
                        detailLabel = withUsedPrefix(
                            summary?.let(::notifCountLabel),
                            entry?.foregroundMinutes,
                            usageAccess,
                            metric,
                        ),
                        isSystemApp = isHiddenByDefault(app),
                        rankPrimary = rank.primary,
                        rankSecondary = rank.secondary,
                        metricBadgeLabel = notifBadgeLabel(metric),
                        metricBadgeDesc = notifBadgeDesc(metric),
                    )
                } else {
                    // Privileged read failed: fall back to the readable
                    // app-op / permission state instead of bare Unknown.
                    val read = tier0States[app.packageName]
                    BulkAppItem(
                        packageName = app.packageName,
                        appName = app.label,
                        searchKey = bulkSearchKey(app.label, app.packageName),
                        state = read.toBulkState(),
                        detailLabel = withUsedPrefix(
                            notifDetailLabel(summary, read),
                            entry?.foregroundMinutes,
                            usageAccess,
                            metric,
                        ),
                        isSystemApp = isHiddenByDefault(app),
                        rankPrimary = rank.primary,
                        rankSecondary = rank.secondary,
                        metricBadgeLabel = notifBadgeLabel(metric),
                        metricBadgeDesc = notifBadgeDesc(metric),
                    )
                }
            }
        }
        BulkKind.BG_DATA -> {
            val restricted = AppGraph.gateway.readBgDataRestrictedUids()
            val signals = runCatching { AppGraph.usageSignals.todaySignalsFor(apps) }
                .getOrDefault(emptyMap())
            val usageAccess = TierResolver.hasUsageAccess(AppGraph.appContext)
            val bytes7d = bgBytes7dByUid(apps)
            apps.map { app ->
                val entry = signals[app.packageName]
                val metric = dataDailyMetric(
                    bytes7d = bytes7d[app.uid],
                    bytesToday = entry?.bgBytesToday ?: 0L,
                    netKnown = entry?.netKnown == true,
                )
                val rank = bgRank(metric, entry)
                BulkAppItem(
                    packageName = app.packageName,
                    appName = app.label,
                    searchKey = bulkSearchKey(app.label, app.packageName),
                    state = when {
                        restricted == null -> BulkAppState.UNKNOWN
                        app.uid in restricted -> BulkAppState.RESTRICTED
                        else -> BulkAppState.ALLOWED
                    },
                    detailLabel = withUsedPrefix(
                        bgDataDetailLabel(
                            entry,
                            stateKnown = restricted != null,
                            direct = true,
                        ),
                        entry?.foregroundMinutes,
                        usageAccess,
                        metric,
                    ),
                    isSystemApp = isHiddenByDefault(app),
                    rankPrimary = rank.primary,
                    rankSecondary = rank.secondary,
                    metricBadgeLabel = dataBadgeLabel(metric),
                    metricBadgeDesc = dataBadgeDesc(metric),
                )
            }
        }
        }
        return raw.map { item ->
            stableBulkItem(item, previousSameTier(direct = true)[item.packageName])
                .withAvailability(appsByPackage[item.packageName], inputs[item.packageName])
        }
    }

    /**
     * Previous rows for stability merging (v2.1.4 Worker L):
     * only same-tier predecessors count — a genuine tier change
     * must show the new tier's honest states, while a same-tier
     * reload keeps resolved states through transient read
     * failures instead of flipping the list to Unknown.
     */
    private fun previousSameTier(direct: Boolean): Map<String, BulkAppItem> =
        if (_state.value.directControl == direct) {
            _state.value.apps.associateBy { it.packageName }
        } else {
            emptyMap()
        }

    /** Tier-0 path: readable notification state / measured data usage. */
    private suspend fun loadTier0(apps: List<AppRef>): List<BulkAppItem> {
        val inputs = availabilityInputs(apps)
        val raw = when (kind) {
        BulkKind.NOTIFICATIONS -> {
            val counts = runCatching {
                AppGraph.tier0Reads.notificationCounts(apps.map { it.packageName })
            }.getOrDefault(emptyMap())
            val states = runCatching { AppGraph.tier0Reads.notificationStates(apps) }
                .getOrDefault(emptyMap())
            val signals = runCatching { AppGraph.usageSignals.todaySignalsFor(apps) }
                .getOrDefault(emptyMap())
            val usageAccess = TierResolver.hasUsageAccess(AppGraph.appContext)
            val observedDays = notifObservedDays(requestedDays = 7)
            apps.map { app ->
                val read = states[app.packageName]
                val entry = signals[app.packageName]
                val metric = notifMetric(counts[app.packageName], observedDays)
                val rank = notifRank(metric, counts[app.packageName], entry)
                BulkAppItem(
                    packageName = app.packageName,
                    appName = app.label,
                    searchKey = bulkSearchKey(app.label, app.packageName),
                    state = read.toBulkState(),
                    detailLabel = withUsedPrefix(
                        notifDetailLabel(counts[app.packageName], read),
                        entry?.foregroundMinutes,
                        usageAccess,
                        metric,
                    ),
                    isSystemApp = isHiddenByDefault(app),
                    rankPrimary = rank.primary,
                    rankSecondary = rank.secondary,
                    metricBadgeLabel = notifBadgeLabel(metric),
                        metricBadgeDesc = notifBadgeDesc(metric),
                )
            }
        }
        BulkKind.BG_DATA -> {
            val signals = runCatching { AppGraph.usageSignals.todaySignalsFor(apps) }
                .getOrDefault(emptyMap())
            val usageAccess = TierResolver.hasUsageAccess(AppGraph.appContext)
            val bytes7d = bgBytes7dByUid(apps)
            apps.map { app ->
                val entry = signals[app.packageName]
                val metric = dataDailyMetric(
                    bytes7d = bytes7d[app.uid],
                    bytesToday = entry?.bgBytesToday ?: 0L,
                    netKnown = entry?.netKnown == true,
                )
                val rank = bgRank(metric, entry)
                BulkAppItem(
                    packageName = app.packageName,
                    appName = app.label,
                    searchKey = bulkSearchKey(app.label, app.packageName),
                    // Restriction state is not readable without
                    // privilege; measured usage + reason is the honest
                    // signal (never a guessed Allowed/Restricted).
                    state = BulkAppState.UNKNOWN,
                    detailLabel = withUsedPrefix(
                        bgDataDetailLabel(
                            entry,
                            stateKnown = false,
                            direct = false,
                        ),
                        entry?.foregroundMinutes,
                        usageAccess,
                        metric,
                    ),
                    isSystemApp = isHiddenByDefault(app),
                    rankPrimary = rank.primary,
                    rankSecondary = rank.secondary,
                    metricBadgeLabel = dataBadgeLabel(metric),
                    metricBadgeDesc = dataBadgeDesc(metric),
                )
            }
        }
        }
        return raw.map { item ->
            stableBulkItem(item, previousSameTier(direct = false)[item.packageName])
                .withAvailability(appsByPackage[item.packageName], inputs[item.packageName])
        }
    }

    private fun NotifStateRead?.toBulkState(): BulkAppState = when (this?.state) {
        NotifState.ON -> BulkAppState.ENABLED
        NotifState.OFF -> BulkAppState.DISABLED
        NotifState.UNKNOWN, null -> BulkAppState.UNKNOWN
    }

    private fun notifCountLabel(summary: NotifSummary): String {
        val context = AppGraph.appContext
        return when {
            summary.newToday > 0 -> context.getString(
                R.string.v213_notif_today_fmt, summary.newToday,
            )
            summary.newInPeriod > 0 -> context.getString(
                R.string.v213_notif_period_fmt, summary.newInPeriod, summary.days,
            )
            else -> context.getString(R.string.v213_notif_none_fmt, summary.days)
        }
    }

    private fun notifDetailLabel(summary: NotifSummary?, read: NotifStateRead?): String {
        val context = AppGraph.appContext
        val countLabel = summary?.let(::notifCountLabel)
            ?: context.getString(R.string.v213_notif_no_data)
        if (read?.state != NotifState.UNKNOWN) return countLabel
        val reason = when (read.reason) {
            NotifUnknownReason.PERMISSION_UNREADABLE ->
                context.getString(R.string.v213_notif_permission_unreadable)
            NotifUnknownReason.READ_FAILED, null ->
                context.getString(R.string.v213_notif_state_unreadable)
        }
        return "$reason · $countLabel"
    }

    private fun bgDataDetailLabel(
        entry: TodayUsageSignals?,
        stateKnown: Boolean,
        direct: Boolean,
    ): String {
        val context = AppGraph.appContext
        val usageLabel = when {
            entry == null || !entry.netKnown ->
                context.getString(R.string.v213_grant_usage_access)
            entry.bgBytesToday > 0L -> context.getString(
                R.string.v213_bg_data_today_fmt,
                ScanThresholds.formatBytes(entry.bgBytesToday),
            )
            else -> context.getString(R.string.v213_no_bg_data_today)
        }
        return if (stateKnown) {
            usageLabel
        } else {
            // Direct path with a failed privileged read is not a
            // "needs Shizuku" situation — Shizuku is connected.
            val reasonRes = if (direct) {
                R.string.v213_state_could_not_read
            } else {
                R.string.v213_state_needs_shizuku
            }
            "$usageLabel · ${context.getString(reasonRes)}"
        }
    }

    fun onQueryChange(query: String) = _state.update { it.copy(query = query) }

    fun onToggle(packageName: String) {
        _state.update { current ->
            current.copy(
                apps = current.apps.map {
                    if (it.packageName == packageName && it.eligible) it.copy(selected = !it.selected) else it
                },
            )
        }
    }

    fun onSelectAllVisible() {
        val visible = _state.value.visibleApps.map { it.packageName }.toSet()
        _state.update { current ->
            current.copy(
                apps = current.apps.map {
                    if (it.packageName in visible && it.eligible) it.copy(selected = true) else it
                },
            )
        }
    }

    fun onClearSelection() {
        _state.update { current ->
            current.copy(apps = current.apps.map { it.copy(selected = false) })
        }
    }

    /**
     * One readback-verified write in [direction] (v2.1.4
     * reversible selection): APPLY restricts / turns off,
     * RESTORE allows back / turns on. The gateway verifies by
     * readback; success is never assumed.
     */
    private suspend fun executeOne(
        packageName: String,
        direction: BulkDirection,
    ): OpResult = runCatching {
        when (kind) {
            BulkKind.NOTIFICATIONS -> AppGraph.gateway.setNotifications(
                packageName,
                enabled = direction == BulkDirection.RESTORE,
            )
            BulkKind.BG_DATA -> {
                val uid = appsByPackage[packageName]?.uid
                if (uid == null) {
                    OpResult.Failed(
                        AppGraph.appContext.getString(R.string.v213_app_not_found),
                    )
                } else {
                    AppGraph.gateway.setBgDataRestricted(
                        uid,
                        restricted = direction == BulkDirection.APPLY,
                    )
                }
            }
        }
    }.getOrElse {
        OpResult.Failed(
            it.message
                ?: AppGraph.appContext.getString(R.string.v213_apply_failed),
        )
    }

    /**
     * Shizuku path: apply + verify each selected app.
     * Tier-0 path: switch to the guided settings walkthrough.
     */
    fun onConfirmApply() {
        // Only actions that can still take effect are applied
        // (v2.1.4 availability rule); a stale selection never becomes
        // a silent no-op apply.
        val selected = _state.value.apps.filter { it.selected && it.eligible }
        if (selected.isEmpty()) return
        if (!_state.value.directControl) {
            _state.update { it.copy(phase = BulkPhase.WALKTHROUGH, walkthroughDone = emptySet()) }
            return
        }
        _state.update {
            it.copy(phase = BulkPhase.APPLYING, applyDone = 0, applyTotal = selected.size, results = emptyList())
        }
        val direction = _state.value.direction
        viewModelScope.launch {
            val results = mutableListOf<BulkOpResult>()
            for (item in selected) {
                _state.update { it.copy(applyingPackage = item.packageName) }
                val result = executeOne(item.packageName, direction)
                results += BulkOpResult(
                    packageName = item.packageName,
                    appName = item.appName,
                    success = result is OpResult.Success,
                    message = when (result) {
                        is OpResult.Success ->
                            AppGraph.appContext.getString(R.string.v213_done)
                        is OpResult.Failed -> result.reason
                        is OpResult.Unverified ->
                            AppGraph.appContext.getString(R.string.v213_applied_unverified)
                    },
                )
                _state.update { it.copy(applyDone = results.size, results = results.toList()) }
            }
            _state.update { it.copy(phase = BulkPhase.RESULTS, applyingPackage = null) }
            // Chips must show the readback state after every
            // apply (v2.1.4 reversible selection): reload the
            // list from live reads; the results screen stays.
            pendingTierReload = false
            refreshOnResume()
        }
    }

    /** Tier-0 walkthrough: user ticks an app as done in system settings. */
    fun onToggleWalkthroughDone(packageName: String) {
        _state.update { current ->
            val next = if (packageName in current.walkthroughDone) {
                current.walkthroughDone - packageName
            } else {
                current.walkthroughDone + packageName
            }
            current.copy(walkthroughDone = next)
        }
    }

    /** Deep-link resolver found no page to open: say so, never a dead tap. */
    fun onDeepLinkFailed() {
        _state.update {
            it.copy(
                actionError = AppGraph.appContext.getString(
                    R.string.v214_open_settings_failed,
                ),
            )
        }
    }

    fun onDismissActionError() = _state.update { it.copy(actionError = null) }

    /**
     * Turn a single app back ON / unrestrict (Shizuku path; Tier-0 uses
     * settings). From the results screen this restores an applied row;
     * from the selecting list it is the one-tap Restore on an
     * already-applied row (v2.1.4): applies with readback, shows a
     * spinner on the row, refreshes the list, and surfaces failure as
     * a banner instead of a silent no-op.
     */
    fun onRestoreOne(packageName: String) =
        executeSingleOne(packageName, BulkDirection.RESTORE)

    /**
     * Results-screen undo (v2.1.4 reversible selection): runs
     * the opposite direction of the batch just applied —
     * Restore after a restrict/off batch, restrict/off again
     * after an allow/on batch.
     */
    fun onUndoOne(packageName: String) {
        val opposite = if (_state.value.direction == BulkDirection.APPLY) {
            BulkDirection.RESTORE
        } else {
            BulkDirection.APPLY
        }
        executeSingleOne(packageName, opposite)
    }

    private fun executeSingleOne(packageName: String, direction: BulkDirection) {
        if (!_state.value.directControl) return
        if (_state.value.phase == BulkPhase.APPLYING) return
        if (_state.value.restoringPackage != null) return
        _state.update { it.copy(restoringPackage = packageName, actionError = null) }
        viewModelScope.launch {
            val result = executeOne(packageName, direction)
            _state.update { current ->
                current.copy(
                    restoringPackage = null,
                    // List restore has no results row to carry the
                    // failure: surface it as a banner (v2.1.4).
                    actionError = when {
                        current.phase == BulkPhase.RESULTS -> current.actionError
                        result is OpResult.Failed -> result.reason
                        result is OpResult.Unverified -> AppGraph.appContext.getString(
                            R.string.v213_applied_unverified,
                        )
                        else -> null
                    },
                    results = current.results.map { item ->
                        if (item.packageName != packageName) {
                            item
                        } else {
                            item.copy(
                                restored = result is OpResult.Success,
                                message = when (result) {
                                    is OpResult.Success ->
                                        AppGraph.appContext.getString(
                                            if (direction == BulkDirection.RESTORE) {
                                                R.string.v213_restored
                                            } else {
                                                R.string.v213_done
                                            },
                                        )
                                    is OpResult.Failed -> result.reason
                                    is OpResult.Unverified ->
                                        AppGraph.appContext.getString(
                                            R.string.v213_applied_unverified,
                                        )
                                },
                            )
                        }
                    },
                )
            }
            // Reflect the restored state in the list without wiping
            // the results screen the user is looking at.
            refreshOnResume()
        }
    }

    fun onBackToSelecting() = load()
}
