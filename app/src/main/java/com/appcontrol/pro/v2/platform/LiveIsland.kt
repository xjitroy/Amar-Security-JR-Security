package com.appcontrol.pro.v2.platform

import android.app.KeyguardManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.graphics.drawable.IconCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.DangerReportMerger
import com.appcontrol.pro.v2.engine.ScanGate
import com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.vpnmode.BankingApps
import java.util.Locale
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Live Monitoring Island — Android layer (v2.1.4 Worker K).
 *
 * Implements hidden_files/v2/live-island-spec.md: the pure
 * [LiveIslandEngine] decides state; [IslandArbiter] picks the
 * single presentation surface (native Live Update / custom
 * overlay / enhanced notification); this object renders it,
 * owns the expanded-panel state and executes panel actions
 * through the existing firewall decision store.
 *
 * Completely separate from the threat island alerts
 * ([IslandAlerts]): separate preference, separate state machine.
 * The only composition is visual priority during a threat
 * alert's 10 s window (native demotes, custom hides).
 */

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/** Live-island update speed (spec §10). */
enum class LiveUpdateSpeed(val intervalMs: Long) {
    RELAXED(2_000L), NORMAL(1_000L), FAST(500L);

    companion object {
        fun fromStored(value: String?): LiveUpdateSpeed =
            entries.firstOrNull { it.name == value } ?: NORMAL
    }
}

/**
 * Live Monitoring Island preferences (spec §3, §10). Separate
 * from the threat-island preference ([IslandSettings]) — neither
 * reads or writes the other.
 */
object LiveIslandSettings {
    const val PREFS_NAME = "live_island"
    private const val KEY_MODE = "presentation_mode"
    private const val KEY_SHOW_FLAGS = "show_flags"
    private const val KEY_ADDRESS_VISIBILITY = "address_visibility"
    private const val KEY_UPDATE_SPEED = "update_speed"
    private const val KEY_HIDE_APP_NAMES = "hide_app_names"
    private const val KEY_HIDE_ON_LOCK_SCREEN = "hide_on_lock_screen"
    private const val KEY_SHOW_STATUS_WORD = "show_status_word"
    private const val KEY_SHOW_BLOCKED_COUNT = "show_blocked_count"
    private const val KEY_TEMPORARILY_OFF = "temporarily_off"

    /**
     * Island turned off from the notification (Jit, 9 Dec
     * 2026): display only — monitoring, blocking, decisions
     * and notifications keep working. Stays off until turned
     * back on (notification button or in-app toggle).
     */
    fun temporarilyOff(context: Context): Boolean =
        prefs(context).getBoolean(KEY_TEMPORARILY_OFF, false)

    fun setTemporarilyOff(context: Context, off: Boolean) {
        prefs(context).edit().putBoolean(KEY_TEMPORARILY_OFF, off).apply()
    }

    fun mode(context: Context): IslandPresentationMode =
        IslandPresentationMode.fromStored(prefs(context).getString(KEY_MODE, null))

    fun setMode(context: Context, mode: IslandPresentationMode) {
        prefs(context).edit().putString(KEY_MODE, mode.name).apply()
    }

    fun updateSpeed(context: Context): LiveUpdateSpeed =
        LiveUpdateSpeed.fromStored(prefs(context).getString(KEY_UPDATE_SPEED, null))

    fun setUpdateSpeed(context: Context, speed: LiveUpdateSpeed) {
        prefs(context).edit().putString(KEY_UPDATE_SPEED, speed.name).apply()
    }

    fun hideOnLockScreen(context: Context): Boolean =
        prefs(context).getBoolean(KEY_HIDE_ON_LOCK_SCREEN, true)

    fun setHideOnLockScreen(context: Context, hide: Boolean) {
        prefs(context).edit().putBoolean(KEY_HIDE_ON_LOCK_SCREEN, hide).apply()
    }

    fun displayOptions(context: Context): LiveDisplayOptions {
        val p = prefs(context)
        return LiveDisplayOptions(
            showFlags = p.getBoolean(KEY_SHOW_FLAGS, true),
            addressVisibility = AddressVisibility.entries.firstOrNull {
                it.name == p.getString(KEY_ADDRESS_VISIBILITY, null)
            } ?: AddressVisibility.FULL,
            hideAppNames = p.getBoolean(KEY_HIDE_APP_NAMES, false),
            showStatusWord = p.getBoolean(KEY_SHOW_STATUS_WORD, true),
            showBlockedCount = p.getBoolean(KEY_SHOW_BLOCKED_COUNT, true),
        )
    }

    fun setShowFlags(context: Context, show: Boolean) {
        prefs(context).edit().putBoolean(KEY_SHOW_FLAGS, show).apply()
    }

    fun setAddressVisibility(context: Context, visibility: AddressVisibility) {
        prefs(context).edit().putString(KEY_ADDRESS_VISIBILITY, visibility.name).apply()
    }

    fun setHideAppNames(context: Context, hide: Boolean) {
        prefs(context).edit().putBoolean(KEY_HIDE_APP_NAMES, hide).apply()
    }

    fun setShowStatusWord(context: Context, show: Boolean) {
        prefs(context).edit().putBoolean(KEY_SHOW_STATUS_WORD, show).apply()
    }

    fun setShowBlockedCount(context: Context, show: Boolean) {
        prefs(context).edit().putBoolean(KEY_SHOW_BLOCKED_COUNT, show).apply()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}

// ---------------------------------------------------------------------------
// Render + panel state
// ---------------------------------------------------------------------------

/**
 * Published render: engine state + the arbiter's presentation
 * decision. The protection notification (fallback surface) and
 * the custom overlay both render from this flow; the native
 * surface is posted directly by [LiveIsland].
 */
data class LiveIslandRender(
    val state: LiveIslandUiState,
    val presentation: IslandPresentation,
    val promoted: Boolean,
    val mode: IslandPresentationMode,
    val needsOverlayPermission: Boolean,
    val nativePreferredOverCustom: Boolean,
    val nativeSupported: Boolean,
    val overlayPermitted: Boolean,
    val overlayRestricted: Boolean,
    val displayOptions: LiveDisplayOptions,
    /** Fallback surface active (notification carries the line). */
    val fallbackActive: Boolean,
    /**
     * Live capsule dismissed by swipe while a danger badge is
     * unresolved: the custom surface renders the badge only
     * (still tappable); the native card keeps its ⚠N chip.
     */
    val capsuleDismissed: Boolean = false,
    /**
     * Live line dismissed (swipe) with no badge punch-through:
     * the single notification shows the protection frame only
     * until the destination/entry set changes (Problem 8).
     */
    val liveLineDismissed: Boolean = false,
    /** Island display off from the notification (Jit, 9 Dec 2026). */
    val islandTemporarilyOff: Boolean = false,
)

/** Expanded-panel UI state shared by overlay + in-app panel. */
data class IslandPanelUiState(
    val data: IslandPanelData,
    /** Plain-language evidence lines (danger-backed targets). */
    val evidence: List<String>,
    /** Action awaiting explicit confirmation, if any. */
    val pendingConfirm: LiveIslandAction?,
    /** True while a firewall write is in flight. */
    val busy: Boolean,
    /** Unresolved entries incl. the shown one (decision list). */
    val remainingCount: Int = 0,
)

// ---------------------------------------------------------------------------
// LiveIsland
// ---------------------------------------------------------------------------

object LiveIsland {

    const val CHANNEL_ID = "acp_live_island"
    const val NOTIF_ID = 6410

    /** Panel deep link: entry key, or [PANEL_LATEST]. */
    const val EXTRA_OPEN_PANEL = "com.appcontrol.pro.extra.LIVE_ISLAND_PANEL"

    /** Opens the app on the Danger Mode progress/report. */
    const val EXTRA_OPEN_DANGER_MODE = "com.appcontrol.pro.extra.OPEN_DANGER_MODE"

    /** Panel opens straight into this action's confirmation. */
    const val EXTRA_PANEL_ACTION = "com.appcontrol.pro.extra.LIVE_ISLAND_PANEL_ACTION"
    const val PANEL_LATEST = "latest"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val engineLock = Any()
    private val engine = LiveIslandEngine()
    private var lastContent: LiveIslandContent? = null

    @Volatile private var wired = false
    @Volatile private var wasMonitoringActive = false

    private var renderJob: Job? = null
    private var timerJob: Job? = null
    private var recheckJob: Job? = null

    /** Last posted native notification content key (repost guard). */
    private var lastNativeKey: String? = null
    private var sensitiveJob: Job? = null
    private var renderGeneration = 0

    // Environment state for the arbiter.
    @Volatile private var screenOn = true
    @Volatile private var keyguardLocked = false
    @Volatile private var sensitiveForeground = false
    @Volatile private var overlayFailed = false

    // Dismissal (native swipe / overlay swipe-up): respected until
    // the displayed destination or entry set changes.
    @Volatile private var dismissedForKey: String? = null

    // Panel state.
    private var panelTargetKey: String? = null // null = latest
    /** Feed-row target: panel shows this destination. */
    private var panelDestKey: String? = null
    private var panelOpen = false

    // Lazily created ONLY on the first CUSTOM resolution — on
    // native-supporting phones it is never instantiated (10:29).
    private var overlay: LiveIslandOverlay? = null

    private val _render = MutableStateFlow(
        LiveIslandRender(
            state = LiveIslandUiState.Hidden,
            presentation = IslandPresentation.OFF,
            promoted = false,
            mode = IslandPresentationMode.AUTOMATIC,
            needsOverlayPermission = false,
            nativePreferredOverCustom = false,
            nativeSupported = false,
            overlayPermitted = false,
            overlayRestricted = false,
            displayOptions = LiveDisplayOptions(),
            fallbackActive = false,
        ),
    )
    val render: StateFlow<LiveIslandRender> = _render.asStateFlow()

    private val _state = MutableStateFlow<LiveIslandUiState>(LiveIslandUiState.Hidden)
    val state: StateFlow<LiveIslandUiState> = _state.asStateFlow()

    /**
     * Live destination feed for the Network Monitoring
     * "Live now" box (Jit, 9 Dec 2026): newest first,
     * bounded, refreshed on every render from the engine's
     * observation memory.
     */
    private val _feed = MutableStateFlow<List<LiveFeedEntry>>(emptyList())
    val feed: StateFlow<List<LiveFeedEntry>> = _feed.asStateFlow()

    private val _panel = MutableStateFlow<IslandPanelUiState?>(null)
    val panel: StateFlow<IslandPanelUiState?> = _panel.asStateFlow()

    private val _overlayPanelOpen = MutableStateFlow(false)
    val overlayPanelOpen: StateFlow<Boolean> = _overlayPanelOpen.asStateFlow()

    /** Test seam (Robolectric): force native-support evaluation. */
    @Volatile
    internal var supportOverrideForTest: Boolean? = null

    // -- Support / environment --------------------------------------------------

    /**
     * Native Live Updates usable right now: Android 16+ and the
     * system allows promoted notifications for this app
     * (re-evaluated per render so a system-setting change takes
     * effect live).
     */
    fun isSupported(context: Context): Boolean {
        supportOverrideForTest?.let { return it }
        if (Build.VERSION.SDK_INT < 36) return false
        val nm = context.getSystemService(NotificationManager::class.java) ?: return false
        return runCatching { nm.canPostPromotedNotifications() }.getOrDefault(false)
    }

    /** Android 16+ but the system Live Updates switch is off. */
    fun systemLiveUpdatesOff(context: Context): Boolean =
        Build.VERSION.SDK_INT >= 36 && !isSupported(context)

    fun overlayPermitted(context: Context): Boolean =
        runCatching { Settings.canDrawOverlays(context) }.getOrDefault(false)

    private fun overlayRestricted(context: Context): Boolean {
        val lockRestricted = LiveIslandSettings.hideOnLockScreen(context) &&
            (keyguardLocked || !screenOn)
        return lockRestricted || sensitiveForeground || overlayFailed
    }

    // -- Wiring -------------------------------------------------------------------

    /** Starts collectors (AppGraph init). Idempotent per process. */
    fun wire(context: Context) {
        if (wired) return
        synchronized(this) {
            if (wired) return
            wired = true
        }
        val appContext = context.applicationContext
        screenOn = appContext.getSystemService(PowerManager::class.java)?.isInteractive ?: true
        keyguardLocked = isKeyguardLocked(appContext)
        runCatching {
            androidx.core.content.ContextCompat.registerReceiver(
                appContext,
                object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context, intent: Intent) {
                        when (intent.action) {
                            Intent.ACTION_SCREEN_OFF -> {
                                screenOn = false
                                keyguardLocked = isKeyguardLocked(appContext)
                                overlay?.onScreenLocked(lockRestricted(appContext))
                                renderNow(appContext)
                            }
                            Intent.ACTION_SCREEN_ON -> {
                                screenOn = true
                                keyguardLocked = isKeyguardLocked(appContext)
                                overlay?.onScreenLocked(lockRestricted(appContext))
                                // Re-post the native pill after
                                // wake/unlock: the OEM island may
                                // have dropped its presentation
                                // while the screen was off.
                                lastNativeKey = null
                                renderNow(appContext)
                            }
                            Intent.ACTION_USER_PRESENT -> {
                                keyguardLocked = false
                                overlay?.onScreenLocked(lockRestricted(appContext))
                                lastNativeKey = null
                                renderNow(appContext)
                            }
                        }
                    }
                },
                IntentFilter(Intent.ACTION_SCREEN_ON).apply {
                    addAction(Intent.ACTION_SCREEN_OFF)
                    addAction(Intent.ACTION_USER_PRESENT)
                },
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }
        synchronized(engineLock) {
            val now = System.currentTimeMillis()
            engine.onIslandEnabled(
                LiveIslandSettings.mode(appContext) != IslandPresentationMode.OFF, now,
            )
            engine.onSpeedChanged(LiveIslandSettings.updateSpeed(appContext).intervalMs, now)
        }
        scope.launch {
            AppGraph.tracking.flowObservations.collect { records -> onRecords(appContext, records) }
        }
        scope.launch {
            AppGraph.tracking.monitoringState.collect { snapshot ->
                val now = System.currentTimeMillis()
                synchronized(engineLock) {
                    applyResultLocked(appContext, engine.onMonitoringActive(snapshot.monitoringActive, now))
                }
                if (snapshot.monitoringActive && !wasMonitoringActive) {
                    startupReconcile(appContext)
                }
                wasMonitoringActive = snapshot.monitoringActive
            }
        }
        scope.launch {
            IslandAlerts.threatWindow.collect { renderNow(appContext) }
        }
        scope.launch {
            AppGraph.tracking.firewallPolicy.blockedEvents.collect { events ->
                val count = events.count { it.threatBlocked }
                synchronized(engineLock) {
                    applyResultLocked(
                        appContext,
                        engine.onObservations(emptyList(), count, System.currentTimeMillis()),
                    )
                }
            }
        }
        renderNow(appContext)
    }

    private fun isKeyguardLocked(context: Context): Boolean = runCatching {
        context.getSystemService(KeyguardManager::class.java)?.isKeyguardLocked == true
    }.getOrDefault(false)

    /** Lock restriction honoring the hide-on-lock-screen setting. */
    private fun lockRestricted(context: Context): Boolean =
        LiveIslandSettings.hideOnLockScreen(context) && (keyguardLocked || !screenOn)

    // App-label cache: the drain now runs every 2 s (v2.1.6);
    // a full inventory scan per batch would waste battery for
    // labels that change only on install/rename.
    @Volatile private var labelCache: Map<String, String> = emptyMap()
    @Volatile private var labelCacheAtMs: Long = 0L

    private fun appLabels(): Map<String, String> {
        val now = System.currentTimeMillis()
        if (now - labelCacheAtMs < LABEL_CACHE_TTL_MS && labelCache.isNotEmpty()) {
            return labelCache
        }
        val fresh = runCatching {
            kotlinx.coroutines.runBlocking(kotlinx.coroutines.Dispatchers.IO) {
                AppGraph.inventory.listApps().associate { it.packageName to it.label }
            }
        }.getOrDefault(emptyMap())
        if (fresh.isNotEmpty()) {
            labelCache = fresh
            labelCacheAtMs = now
        }
        return labelCache
    }

    private val pmLabelCache = HashMap<String, String>()

    /** uid → package, bypassing the drain resolver's miss cache. */
    private fun resolvePackageSecondChance(context: Context, uid: Int): String? {
        if (uid < 0) return null
        return runCatching {
            context.packageManager.getPackagesForUid(uid)
                ?.firstOrNull { it.isNotBlank() }
        }.getOrNull()
    }

    /** PackageManager label for packages the inventory map missed. */
    private fun pmLabel(context: Context, pkg: String): String? {
        synchronized(pmLabelCache) { pmLabelCache[pkg]?.let { return it } }
        val label = runCatching {
            val pm = context.packageManager
            pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString()
                .takeIf { it.isNotBlank() }
        }.getOrNull()
        if (label != null) {
            synchronized(pmLabelCache) {
                if (pmLabelCache.size > 256) pmLabelCache.clear()
                pmLabelCache[pkg] = label
            }
        }
        return label
    }

    private suspend fun onRecords(context: Context, records: List<FlowRecord>) {
        val firewall = AppGraph.tracking.firewallPolicy
        val labels = appLabels()
        val observations = records.map { record ->
            // v2.1.9 second chances: a cached resolver miss or
            // an inventory-label miss must not strip the app
            // identity off the island line.
            val pkg = record.packageName
                ?: resolvePackageSecondChance(context, record.uid)
            DestObservation(
                destKey = liveDestKey(record.host, record.ip),
                host = record.host,
                ip = record.ip,
                countryCode = record.country,
                appLabel = pkg?.let { labels[it] ?: pmLabel(context, it) },
                packageName = pkg,
                verdict = LiveIslandVerdict.of(
                    threatMatch = record.threatMatch,
                    blocked = record.blocked,
                    decision = firewall.decisionFor(record.host, record.ip),
                    flaggedBlocked = record.flaggedBlocked,
                ),
                protocol = record.protocol,
                txBytes = record.txBytes,
                rxBytes = record.rxBytes,
                firstSeenMs = record.firstSeenMs,
                lastSeenMs = record.lastSeenMs,
            )
        }
        val blockedCount = firewall.blockedEvents.value.count { it.threatBlocked }
        val hasEntries = synchronized(engineLock) {
            applyResultLocked(
                context,
                engine.onObservations(observations, blockedCount, System.currentTimeMillis()),
            )
            engine.hasEntries
        }
        // Backstop reconcile (spec §9): pipeline dangers that left
        // the stored report are resolved. Only while entries exist.
        if (hasEntries) {
            val activeIds = runCatching {
                AppGraph.db.latestScanReport()?.dangers?.map { it.id }?.toSet()
            }.getOrNull()
            if (activeIds != null) {
                synchronized(engineLock) {
                    applyResultLocked(
                        context,
                        engine.onReconcileRemove(activeIds, System.currentTimeMillis()),
                    )
                }
            }
        }
        refreshPanelData(context)
    }

    /** Unresolved live-traffic dangers re-enter on monitoring start. */
    private suspend fun startupReconcile(context: Context) {
        val events = withContext(Dispatchers.IO) {
            runCatching {
                AppGraph.db.latestScanReport()?.dangers
                    ?.filter {
                        it.kind == DangerKind.NETWORK_THREAT_FEED ||
                            it.kind == DangerKind.FLAGGED_COUNTRY
                    }
                    ?.map { danger -> danger.toLiveEvent() }
                    ?: emptyList()
            }.getOrDefault(emptyList())
        }
        if (events.isNotEmpty()) {
            synchronized(engineLock) {
                applyResultLocked(context, engine.onReconcileAdd(events, System.currentTimeMillis()))
            }
        }
    }

    private fun Danger.toLiveEvent(): LiveDangerEvent = LiveDangerEvent(
        dangerId = id,
        kind = kind,
        category = ThreatCategoryClassifier.categoryFor(this),
        packageName = app?.packageName,
        appLabel = app?.label,
        destKey = destinationIp?.let { liveDestKey(destinationHost, it) },
        host = destinationHost,
        ip = destinationIp,
        countryCode = null, // enriched from observation memory in the engine
        atMs = System.currentTimeMillis(),
    )

    // -- Hooks (DangerNotifier / service / UI) ------------------------------------

    /** Live-traffic danger notified: feed the island (spec §5). */
    fun onDanger(context: Context, danger: Danger) {
        if (danger.kind != DangerKind.NETWORK_THREAT_FEED &&
            danger.kind != DangerKind.FLAGGED_COUNTRY
        ) {
            return
        }
        synchronized(engineLock) {
            applyResultLocked(
                context.applicationContext,
                engine.onDanger(danger.toLiveEvent(), System.currentTimeMillis()),
            )
        }
    }

    /**
     * Install-scan completion (Worker M → K): show the result
     * on the island in addition to its notification. Safe is a
     * brief calm transient (island-enabled only, dropped
     * behind active dangers); danger warns red and badges
     * until resolved. With the live island Off the engine
     * stays Hidden and the threat system alone alerts.
     */
    fun onInstallScanResult(
        context: Context,
        event: com.appcontrol.pro.v2.engine.InstallScanIslandEvent,
        dangers: List<Danger>,
    ) {
        val appContext = context.applicationContext
        wire(appContext)
        if (dangers.size < event.dangerIds.size) {
            // Enrich missing findings from the persisted report
            // (the worker merged it before emitting).
            scope.launch(Dispatchers.IO) {
                val byId = runCatching {
                    AppGraph.db.latestScanReport()?.dangers
                        ?.associateBy { it.id } ?: emptyMap()
                }.getOrDefault(emptyMap())
                val merged = event.dangerIds.mapNotNull { id ->
                    dangers.firstOrNull { it.id == id } ?: byId[id]
                }
                applyInstallResult(appContext, event, merged)
            }
            return
        }
        applyInstallResult(appContext, event, dangers)
    }

    private fun applyInstallResult(
        appContext: Context,
        event: com.appcontrol.pro.v2.engine.InstallScanIslandEvent,
        dangers: List<Danger>,
    ) {
        val facts = dangers.map { danger ->
            InstallDangerFact(
                dangerId = danger.id,
                kind = danger.kind,
                category = ThreatCategoryClassifier.categoryFor(danger),
                packageName = danger.app?.packageName ?: event.packageName,
                appLabel = danger.app?.label ?: event.appLabel,
            )
        }
        synchronized(engineLock) {
            applyResultLocked(
                appContext,
                engine.onInstallScanResult(event, facts, System.currentTimeMillis()),
            )
        }
        refreshPanelData(appContext)
    }

    /** Threat island preempted: drop any Safe install transient. */
    fun dismissInstallSafe(context: Context) {
        synchronized(engineLock) {
            applyResultLocked(
                context.applicationContext,
                engine.onInstallSafeDismissed(System.currentTimeMillis()),
            )
        }
    }

    /** Dangers resolved by the pipeline: clear their entries. */
    fun onDangersResolved(context: Context, ids: Collection<String>) {
        if (ids.isEmpty()) return
        synchronized(engineLock) {
            applyResultLocked(
                context.applicationContext,
                engine.onDangersResolved(ids, System.currentTimeMillis()),
            )
        }
        refreshPanelData(context.applicationContext)
    }

    /** Any island setting changed: immediate effect (spec §3/§10). */
    /** Danger Mode progress → island + notification (Jit, 9 Dec 2026). */
    fun setDangerModeProgress(
        context: Context,
        progress: DangerModeIslandProgress?,
    ) {
        val appContext = context.applicationContext
        synchronized(engineLock) {
            engine.onDangerModeProgress(progress, System.currentTimeMillis())
        }
        renderNow(appContext)
    }

    fun setDangerModeDone(context: Context, summary: DangerModeIslandSummary) {
        val appContext = context.applicationContext
        synchronized(engineLock) {
            engine.onDangerModeDone(summary, System.currentTimeMillis())
        }
        renderNow(appContext)
    }

    /** Notification "Turn off/on island" (Jit, 9 Dec 2026). */
    fun toggleIslandOff(context: Context) {
        val appContext = context.applicationContext
        LiveIslandSettings.setTemporarilyOff(
            appContext,
            !LiveIslandSettings.temporarilyOff(appContext),
        )
        onSettingsChanged(appContext)
    }

    fun islandToggleAction(context: Context): NotificationCompat.Action {
        val off = LiveIslandSettings.temporarilyOff(context)
        val intent = Intent(context, LiveIslandActionReceiver::class.java)
            .setAction(LiveIslandActionReceiver.ACTION_TOGGLE_ISLAND)
        val pending = PendingIntent.getBroadcast(
            context, 6417, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Action.Builder(
            0,
            context.getString(
                if (off) {
                    R.string.v216_island_turn_on
                } else {
                    R.string.v216_island_turn_off
                },
            ),
            pending,
        ).build()
    }

    /** Current unified notification (Danger Mode FGS shell). */
    fun buildCurrentUnifiedNotification(
        context: Context,
    ): android.app.Notification? {
        val render = _render.value
        val content = lastContent ?: return null
        return buildUnifiedNotification(
            context, render, content,
            frameTitle = null, frameSuffix = null, publicText = null,
            extraActions = emptyList(),
        )
    }

    fun onSettingsChanged(context: Context) {
        val appContext = context.applicationContext
        overlayFailed = false // a settings change retries the overlay
        synchronized(engineLock) {
            val now = System.currentTimeMillis()
            engine.onIslandEnabled(
                LiveIslandSettings.mode(appContext) != IslandPresentationMode.OFF, now,
            )
            engine.onSpeedChanged(LiveIslandSettings.updateSpeed(appContext).intervalMs, now)
        }
        renderNow(appContext)
    }

    /** Monitoring service stopped: island cancels at once. */
    fun onServiceStopped(context: Context) {
        val appContext = context.applicationContext
        synchronized(engineLock) {
            applyResultLocked(appContext, engine.onMonitoringActive(false, System.currentTimeMillis()))
        }
        runCatching { AppGraph.tracking.firewallPolicy.clearAllowOnce() }
        closePanel()
        renderNow(appContext)
    }

    /**
     * User swiped the native island card away (deleteIntent).
     *
     * Tap-through guard (Jit, 9 Dec 2026 — "tap closes the whole
     * island"): some OEM island surfaces fire the deleteIntent
     * as part of the tap/open interaction. A dismissal arriving
     * within [TAP_THROUGH_GUARD_MS] of the panel opening is that
     * artifact, not a swipe — the island re-posts and stays. A
     * genuine shade swipe (no recent panel open) still dismisses
     * exactly as spec §5 requires.
     */
    fun onUserDismissed(context: Context) {
        val appContext = context.applicationContext
        if (isTapThroughDismissal(lastPanelOpenAtMs, System.currentTimeMillis())) {
            lastNativeKey = null
            renderNow(appContext)
            return
        }
        dismissedForKey = dismissKey(engine.currentState(System.currentTimeMillis()))
        renderNow(appContext)
    }

    /**
     * True when a dismissal arriving at [nowMs] is the tap/open
     * artifact (panel opened within [TAP_THROUGH_GUARD_MS]),
     * not a genuine swipe.
     */
    internal fun isTapThroughDismissal(lastPanelOpenAtMs: Long, nowMs: Long): Boolean =
        nowMs - lastPanelOpenAtMs < TAP_THROUGH_GUARD_MS

    /** When the panel last opened (tap-through guard). */
    @Volatile
    private var lastPanelOpenAtMs: Long = 0L

    /** Warning entry whose decision was auto-presented. */
    private var lastWarningPresentedKey: String? = null

    /** User swiped the custom capsule up. */
    fun onOverlayDismissed(context: Context) {
        dismissedForKey = dismissKey(engine.currentState(System.currentTimeMillis()))
        closePanel()
        renderNow(context.applicationContext)
    }

    /**
     * Spec §5 dismissal: swipe-dismiss is honored for the live
     * line only — a warning window or an unresolved danger
     * badge punches through and stays visible/tappable.
     */
    internal fun badgePunchesThroughDismissal(state: LiveIslandUiState): Boolean =
        when (state) {
            is LiveIslandUiState.Warning -> true
            is LiveIslandUiState.Live -> state.badge != null
            is LiveIslandUiState.AllowedTransient -> state.badge != null
            else -> false
        }

    private fun dismissKey(state: LiveIslandUiState): String = when (state) {
        LiveIslandUiState.Hidden -> "hidden"
        is LiveIslandUiState.Live ->
            "live:${state.displayed?.destKey}:${state.badge?.topEntryKey}:${state.badge?.count}"
        is LiveIslandUiState.Warning -> "warning:${state.entry.key}:${state.totalEntries}"
        is LiveIslandUiState.AllowedTransient -> "allowed:${state.destinationLabel}"
        is LiveIslandUiState.InstallSafe -> "install-safe:${state.packageName}:${state.expiresAtMs}"
        is LiveIslandUiState.DangerModeProgressState ->
            "danger-progress:${state.progress.percent}"
        is LiveIslandUiState.DangerModeDoneState ->
            "danger-done:${state.summary.done}"
    }

    // -- Panel ----------------------------------------------------------------------

    /** Opens the panel for [entryKey] (null = latest destination). */
    fun openPanel(context: Context, entryKey: String?, pendingAction: LiveIslandAction? = null) {
        val appContext = context.applicationContext
        panelTargetKey = entryKey
        panelDestKey = null
        panelOpen = true
        lastPanelOpenAtMs = System.currentTimeMillis()
        refreshPanelData(appContext)
        val data = _panel.value?.data
        if (pendingAction != null && data != null &&
            data.actions.any { it.action == pendingAction }
        ) {
            requestAction(appContext, pendingAction)
        }
        when (_render.value.presentation) {
            IslandPresentation.CUSTOM -> {
                _overlayPanelOpen.value = true
                renderNow(appContext)
            }
            IslandPresentation.NATIVE -> {
                // Tap must expand, never kill (Jit, 9 Dec 2026):
                // the OEM island drops its pill presentation when
                // the tap opens the app, and the repost guard
                // would keep it gone until the destination
                // changed. Force one re-post so the pill returns
                // as soon as the user is back on the home screen.
                lastNativeKey = null
                renderNow(appContext)
            }
            else -> Unit
        }
    }

    /**
     * Opens the panel for one feed destination (Live now row
     * tap): its unresolved entry when one exists, otherwise
     * the destination's own facts with its actions.
     */
    fun openPanelForDest(context: Context, destKey: String) {
        val appContext = context.applicationContext
        panelDestKey = destKey
        panelTargetKey = synchronized(engineLock) {
            engine.threatEntries().firstOrNull { it.destKey == destKey }?.key
                ?: engine.reviewEntries().firstOrNull { it.destKey == destKey }?.key
        }
        panelOpen = true
        lastPanelOpenAtMs = System.currentTimeMillis()
        refreshPanelData(appContext)
        if (_render.value.presentation == IslandPresentation.CUSTOM) {
            _overlayPanelOpen.value = true
            renderNow(appContext)
        }
        // Dashboard destinations may be older than the live
        // memory: seed from the stored flows, then refresh so
        // the panel shows real details and actions.
        val known = synchronized(engineLock) {
            engine.packageAndCountryFor(destKey) != null ||
                engine.feed().any { it.destKey == destKey }
        }
        if (!known) {
            scope.launch {
                runCatching {
                    val graph = com.appcontrol.pro.v2.AppGraph
                    val since = System.currentTimeMillis() - 7L * 24 * 3600 * 1000
                    val flows = graph.flowStore.destinationsByApp(since)
                    val record = flows.values.flatten().firstOrNull {
                        liveDestKey(it.host, it.ip) == destKey
                    } ?: return@launch
                    val verdict = LiveIslandVerdict.of(
                        threatMatch = record.threatMatch,
                        blocked = record.blocked,
                        decision = graph.egress.firewallPolicy.decisionFor(record.host, record.ip),
                        flaggedBlocked = record.flaggedBlocked,
                    )
                    val label = record.packageName?.let { pkg ->
                        runCatching {
                            graph.inventory.listApps()
                                .firstOrNull { it.packageName == pkg }?.label
                        }.getOrNull()
                    }
                    synchronized(engineLock) {
                        engine.seedObservation(
                            DestObservation(
                                destKey = destKey,
                                packageName = record.packageName,
                                appLabel = label,
                                host = record.host,
                                ip = record.ip,
                                countryCode = record.country,
                                verdict = verdict,
                                protocol = record.protocol,
                                txBytes = record.txBytes,
                                rxBytes = record.rxBytes,
                                firstSeenMs = record.firstSeenMs,
                                lastSeenMs = record.lastSeenMs,
                            ),
                        )
                    }
                    refreshPanelData(appContext)
                    renderNow(appContext)
                }
            }
        }
    }

    fun closePanel() {
        panelOpen = false
        panelDestKey = null
        _overlayPanelOpen.value = false
        _panel.value = _panel.value?.copy(pendingConfirm = null)
        // Returning from the panel: make sure the native pill is
        // posted again (same tap-must-not-kill rule as openPanel).
        if (_render.value.presentation == IslandPresentation.NATIVE) {
            lastNativeKey = null
        }
    }

    fun isPanelOpen(): Boolean = panelOpen

    // -- Two-stage island tap (Jit, 9 Dec 2026) -----------------------------

    /**
     * First tap expands the island in place (decision panel
     * with working buttons) and never opens the app; a second
     * tap on the already-expanded island body opens the app
     * details. Button taps are consumed by the buttons and
     * never reach this handler.
     */
    fun onIslandBodyTap(context: Context, target: LiveIslandTapTarget) {
        val appContext = context.applicationContext
        // Danger Mode progress has no decision panel: the tap
        // opens the app's progress sheet / report.
        val state = _render.value.state
        if (state is LiveIslandUiState.DangerModeProgressState ||
            state is LiveIslandUiState.DangerModeDoneState
        ) {
            openDangerMode(appContext)
            return
        }
        if (!panelOpen) {
            // Install-check Safe: expand the latest destination
            // when one exists; otherwise open the check record.
            if (target.installPackageName != null &&
                synchronized(engineLock) { engine.displayedObservation() == null }
            ) {
                openHistory(appContext)
                return
            }
            openPanel(appContext, target.entryKey)
        } else {
            openAppDetails(appContext)
        }
    }

    /** Badge tap: same two-stage model, targeted at its entry. */
    fun onIslandBadgeTap(context: Context, entryKey: String?) {
        val appContext = context.applicationContext
        if (!panelOpen) {
            openPanel(appContext, entryKey)
        } else {
            openAppDetails(appContext)
        }
    }

    /**
     * Second stage: open the app to the relevant details —
     * Threat Details for a danger-backed item, otherwise the
     * in-app island panel.
     */
    fun openAppDetails(context: Context) {
        val appContext = context.applicationContext
        val data = _panel.value?.data
        val dangerId = data?.dangerId
        val intent = if (dangerId != null) {
            val link = com.appcontrol.pro.v2.engine.ThreatDeepLink(
                dangerId = dangerId,
                packageName = data.packageName,
                kind = data.kind ?: DangerKind.BEHAVIOR_ANOMALY,
            )
            SmartRunNotifications.dangerDetailIntent(appContext, link)
        } else {
            Intent(appContext, MainActivity::class.java).apply {
                putExtra(EXTRA_OPEN_PANEL, data?.entryKey ?: PANEL_LATEST)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
        }
        runCatching { appContext.startActivity(intent) }
    }

    fun openDangerMode(context: Context) {
        val intent = Intent(context, MainActivity::class.java).apply {
            putExtra(EXTRA_OPEN_DANGER_MODE, true)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching { context.startActivity(intent) }
    }

    private fun openHistory(context: Context) {
        runCatching { historyPendingIntent(context).send() }
    }

    /**
     * Rebuilds panel data for the current target. A target whose
     * entry resolved closes the panel (nothing stale to act on).
     */
    fun refreshPanelData(context: Context) {
        if (!panelOpen) return
        var target = panelTargetKey
        var entry = target?.let { engine.entryByKey(it) }
        if (target != null && entry == null) {
            // The shown entry was decided. With more decisions
            // waiting, advance to the next one (the decision
            // list) instead of closing on the user. A feed-row
            // target with no entry shows the destination itself.
            val nextKey = nextUnresolvedKey()
            if (nextKey == null && panelDestKey == null) {
                _panel.value = null
                closePanel()
                return
            }
            panelTargetKey = nextKey
            target = nextKey
            entry = nextKey?.let { engine.entryByKey(it) }
        }
        val latest = panelDestKey?.let { engine.observationFor(it) }
            ?: engine.displayedObservation()
        val data = IslandPanelBuilder.build(entry, latest)
        if (data == null) {
            _panel.value = null
            return
        }
        val previous = _panel.value
        _panel.value = IslandPanelUiState(
            data = data,
            evidence = previous?.evidence?.takeIf { previous.data.dangerId == data.dangerId }
                ?: emptyList(),
            pendingConfirm = previous?.pendingConfirm?.takeIf { pending ->
                data.actions.any { it.action == pending }
            },
            busy = previous?.busy ?: false,
            remainingCount = engine.actionableEntries().size,
        )
        loadPanelEvidence(data)
    }

    /**
     * Next entry still waiting for a decision: the top
     * actionable network entry, or the live warning entry
     * (install warnings decide in Threat Details).
     */
    private fun nextUnresolvedKey(): String? {
        engine.topActionableEntry()?.let { return it.key }
        val state = engine.currentState(System.currentTimeMillis())
        return (state as? LiveIslandUiState.Warning)?.entry?.key
    }

    /**
     * After a decision: keep the panel open on the next
     * waiting decision (retarget), or close when none remain.
     * The decided destination never re-presents itself.
     */
    private fun retargetPanelAfterDecision(context: Context, decidedDestKey: String) {
        if (!panelOpen) return
        val next = engine.topActionableEntry()
        if (next != null && next.destKey != decidedDestKey) {
            panelTargetKey = next.key
            panelDestKey = null
            refreshPanelData(context)
        } else {
            closePanel()
        }
    }

    /** Loads danger evidence off the main path (DB read is suspend). */
    private fun loadPanelEvidence(data: IslandPanelData) {
        val dangerId = data.dangerId ?: return
        scope.launch(Dispatchers.IO) {
            val evidence = runCatching {
                AppGraph.db.latestScanReport()?.dangers
                    ?.firstOrNull { it.id == dangerId }
                    ?.let { danger ->
                        listOf(danger.reason, danger.evidence)
                            .map { it.trim() }
                            .filter { it.isNotBlank() }
                            .distinct()
                    }
                    ?: emptyList()
            }.getOrDefault(emptyList())
            val current = _panel.value ?: return@launch
            if (current.data.dangerId == dangerId && current.evidence != evidence) {
                _panel.value = current.copy(evidence = evidence)
            }
        }
    }

    /** Panel action tapped: confirmation gate, then execute. */
    fun requestAction(context: Context, action: LiveIslandAction) {
        val panel = _panel.value ?: return
        val spec = panel.data.actions.firstOrNull { it.action == action } ?: return
        if (spec.requiresConfirmation) {
            _panel.value = panel.copy(pendingConfirm = action)
            if (_render.value.presentation == IslandPresentation.CUSTOM) {
                renderNow(context.applicationContext)
            }
            return
        }
        executeAction(context, action)
    }

    fun confirmPendingAction(context: Context) {
        val action = _panel.value?.pendingConfirm ?: return
        _panel.value = _panel.value?.copy(pendingConfirm = null)
        executeAction(context, action)
    }

    fun cancelPendingAction() {
        _panel.value = _panel.value?.copy(pendingConfirm = null)
    }

    /** Direct (no-confirmation) action from a notification/overlay. */
    fun performDirectAction(context: Context, action: LiveIslandAction, destKey: String, host: String?, ip: String, dangerId: String?) {
        val appContext = context.applicationContext
        scope.launch {
            performDirectActionSuspend(appContext, action, destKey, host, ip, dangerId)
        }
    }

    /** Suspend variant for the broadcast receiver's goAsync window. */
    suspend fun performDirectActionSuspend(
        context: Context,
        action: LiveIslandAction,
        destKey: String,
        host: String?,
        ip: String,
        dangerId: String?,
    ) {
        val appContext = context.applicationContext
        // v2.1.9 guard: releasing a confirmed-malicious site
        // always confirms first. A direct Allow reaching here
        // for a site-malware destination opens the island
        // panel confirmation instead of applying silently.
        if (action == LiveIslandAction.ALLOW_ONCE ||
            action == LiveIslandAction.ALLOW_ALWAYS ||
            action == LiveIslandAction.ALLOW_ADDRESS
        ) {
            val entry = synchronized(engineLock) {
                dangerId?.let { engine.entryByKey("danger:$it") }
                    ?: engine.threatEntries().firstOrNull { it.destKey == destKey }
            }
            if (entry != null && LiveIslandContentBuilder.isSiteMalware(entry)) {
                val intent = Intent(appContext, MainActivity::class.java).apply {
                    putExtra(EXTRA_OPEN_PANEL, entry.key)
                    putExtra(EXTRA_PANEL_ACTION, action.name)
                    addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP,
                    )
                }
                runCatching { appContext.startActivity(intent) }
                return
            }
        }
        val accepted = applyDecision(appContext, action, destKey, host, ip)
        if (!accepted) return
        resolveDanger(appContext, dangerId)
        val now = System.currentTimeMillis()
        synchronized(engineLock) {
            val result = when (action) {
                LiveIslandAction.ALLOW_ONCE -> engine.onAllowOnce(destKey, now)
                LiveIslandAction.ALLOW_ALWAYS -> engine.onAlwaysAllow(destKey, now)
                LiveIslandAction.ALLOW_ADDRESS -> engine.onAllowAddress(destKey, now)
                LiveIslandAction.KEEP_BLOCKED -> engine.onKeepBlocked(destKey, now)
                LiveIslandAction.BLOCK -> engine.onBlockDestination(destKey, now)
                LiveIslandAction.VIEW_DETAILS, LiveIslandAction.VIEW_THREATS -> return
            }
            applyResultLocked(appContext, result)
        }
        retargetPanelAfterDecision(appContext, destKey)
        renderNow(appContext)
        refreshProtectionNotification(appContext)
    }

    private fun executeAction(context: Context, action: LiveIslandAction) {
        val appContext = context.applicationContext
        val panel = _panel.value ?: return
        val data = panel.data
        _panel.value = panel.copy(busy = true)
        scope.launch {
            val accepted = applyDecision(appContext, action, data.destKey, data.host, data.ip)
            if (!accepted) {
                _panel.value = _panel.value?.copy(busy = false)
                return@launch
            }
            resolveDanger(appContext, data.dangerId)
            val now = System.currentTimeMillis()
            synchronized(engineLock) {
                val result = when (action) {
                    LiveIslandAction.ALLOW_ONCE -> engine.onAllowOnce(data.destKey, now)
                    LiveIslandAction.ALLOW_ALWAYS -> engine.onAlwaysAllow(data.destKey, now)
                    LiveIslandAction.ALLOW_ADDRESS -> engine.onAllowAddress(data.destKey, now)
                    LiveIslandAction.KEEP_BLOCKED -> engine.onKeepBlocked(data.destKey, now)
                    LiveIslandAction.BLOCK -> engine.onBlockDestination(data.destKey, now)
                    LiveIslandAction.VIEW_DETAILS, LiveIslandAction.VIEW_THREATS -> return@launch
                }
                applyResultLocked(appContext, result)
            }
            _panel.value = _panel.value?.copy(busy = false)
            // Decisions retarget to the next waiting item
            // (Jit, 9 Dec 2026) — the panel stays open while
            // decisions remain.
            retargetPanelAfterDecision(appContext, data.destKey)
            renderNow(appContext)
            refreshProtectionNotification(appContext)
        }
    }

    /**
     * Writes the firewall decision for [action]. Allow once is a
     * session exception; Always allow persists; Allow address
     * on a flagged-country block creates a per-app country
     * exception (the country stays blocked for every other app
     * — Jit, 9 Dec 2026), falling back to a destination allow
     * only when the app is unknown; Keep blocked / Block
     * persist the user's block. Returns verified engine
     * acceptance — on rejection nothing resolves.
     */
    private suspend fun applyDecision(
        context: Context,
        action: LiveIslandAction,
        destKey: String,
        host: String?,
        ip: String,
    ): Boolean {
        if (ip.isBlank()) return false
        val firewall = AppGraph.tracking.firewallPolicy
        return runCatching {
            when (action) {
                LiveIslandAction.ALLOW_ONCE -> firewall.allowOnce(host, ip)
                LiveIslandAction.ALLOW_ALWAYS -> firewall.allowDestination(host, ip)
                LiveIslandAction.ALLOW_ADDRESS -> {
                    val (pkg, country) = synchronized(engineLock) {
                        engine.packageAndCountryFor(destKey)
                    }
                    val flagged = synchronized(engineLock) {
                        engine.threatEntries().any {
                            it.destKey == destKey &&
                                it is LiveIslandEntry.Danger &&
                                it.flavor == LiveDangerFlavor.FLAGGED_COUNTRY
                        } || engine.reviewEntries().any {
                            it.destKey == destKey &&
                                it is LiveIslandEntry.Danger &&
                                it.flavor == LiveDangerFlavor.FLAGGED_COUNTRY
                        }
                    }
                    if (flagged && pkg != null && country != null) {
                        firewall.allowAppCountry(pkg, country)
                    } else {
                        firewall.allowDestination(host, ip)
                    }
                }
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.BLOCK,
                -> firewall.blockDestination(host, ip)
                LiveIslandAction.VIEW_DETAILS, LiveIslandAction.VIEW_THREATS -> true
            }
        }.getOrDefault(false)
    }

    /** Resolves a danger exactly like the in-app action path. */
    private suspend fun resolveDanger(context: Context, dangerId: String?) {
        if (dangerId == null) return
        val now = System.currentTimeMillis()
        runCatching { DangerNotifier.cancelDanger(context, dangerId) }
        runCatching {
            ScanGate.withLock {
                DangerReportMerger.removeIds(AppGraph.db, setOf(dangerId))
            }
        }
        runCatching { DangerHistoryStore(context).markSolved(listOf(dangerId), now) }
    }

    private fun refreshProtectionNotification(context: Context) {
        runCatching {
            com.appcontrol.pro.network.LocalVpnService.refreshNotification(
                context,
                threatCount = AppGraph.tracking.firewallPolicy.blockedEvents.value
                    .count { it.threatBlocked },
            )
        }
    }

    // -- Rendering ------------------------------------------------------------------

    /** Caller must hold [engineLock] (all engine access is confined). */
    private fun applyResultLocked(context: Context, result: LiveEngineResult) {
        val atMs = result.renderAtMs
        if (atMs != null) {
            val generation = synchronized(this) { ++renderGeneration }
            renderJob?.cancel()
            renderJob = scope.launch {
                val waitMs = atMs - System.currentTimeMillis()
                if (waitMs > 0) delay(waitMs)
                val current = synchronized(this@LiveIsland) { renderGeneration }
                if (current == generation) renderNow(context)
            }
        }
        scheduleTimerLocked(context, result.nextTimerAtMs)
    }

    /**
     * While the custom overlay is up, re-read the overlay
     * permission promptly (5 s cadence) instead of waiting for
     * the next engine timer (up to the 45 s idle wakeup): a
     * mid-session revoke must drop the window to the
     * notification fallback at once (spec §7.1). v2.1.9
     * battery: the recheck re-renders only when the
     * environment it watches actually changed (permission,
     * restriction, keyguard, sensitive foreground, screen,
     * mode, island-off, display options) — an unchanged
     * environment re-arms silently. It stops as soon as the
     * surface is no longer CUSTOM.
     */
    private fun scheduleOverlayRecheckLocked(
        context: Context,
        presentation: IslandPresentation,
    ) {
        recheckJob?.cancel()
        if (presentation != IslandPresentation.CUSTOM) return
        recheckJob = scope.launch {
            delay(OVERLAY_RECHECK_MS)
            val changed = synchronized(engineLock) {
                overlayEnvKey(context) != lastOverlayEnvKey
            }
            if (changed) {
                renderNow(context)
            } else {
                synchronized(engineLock) {
                    scheduleOverlayRecheckLocked(context, IslandPresentation.CUSTOM)
                }
            }
        }
    }

    /** Environment snapshot the overlay recheck watches. */
    private fun overlayEnvKey(context: Context): String = listOf(
        overlayPermitted(context).toString(),
        overlayRestricted(context).toString(),
        keyguardLocked.toString(),
        sensitiveForeground.toString(),
        screenOn.toString(),
        overlayFailed.toString(),
        LiveIslandSettings.mode(context).toString(),
        LiveIslandSettings.temporarilyOff(context).toString(),
        LiveIslandSettings.displayOptions(context).hashCode().toString(),
    ).joinToString("|")

    @Volatile private var lastOverlayEnvKey: String? = null

    /** Last island content key forwarded to the VPN service. */
    @Volatile private var lastForwardedKey: String? = null
    @Volatile private var lastForwardedAtMs: Long = 0L

    /** Caller must hold [engineLock]. (Re)arms the single timer wakeup. */
    private fun scheduleTimerLocked(context: Context, timerAt: Long?) {
        timerJob?.cancel()
        if (timerAt != null) {
            timerJob = scope.launch {
                val waitMs = timerAt - System.currentTimeMillis()
                if (waitMs > 0) delay(waitMs)
                synchronized(engineLock) {
                    applyResultLocked(context, engine.onTimer(System.currentTimeMillis()))
                }
            }
        }
    }

    /**
     * Renders current engine state through the arbiter: exactly
     * one surface (native post / custom overlay / notification
     * fallback via the published [render] flow).
     */
    fun renderNow(context: Context) {
        val appContext = context.applicationContext
        synchronized(engineLock) {
            val now = System.currentTimeMillis()
            val state = engine.currentState(now)
            val islandOff = LiveIslandSettings.temporarilyOff(appContext)
            val mode = LiveIslandSettings.mode(appContext)
            val nativeSupported = isSupported(appContext)
            val permitted = overlayPermitted(appContext)
            // A refused window retries once the environment is
            // clean again (unlocked, permission granted, no
            // sensitive foreground) instead of sticking forever.
            if (overlayFailed && permitted && !keyguardLocked &&
                !sensitiveForeground && screenOn
            ) {
                overlayFailed = false
            }
            val restricted = overlayRestricted(appContext)
            val arbiter = IslandArbiter.resolve(
                mode = mode,
                nativeSupported = nativeSupported,
                overlayPermitted = permitted,
                overlayRestricted = restricted,
                threatWindowActive = IslandAlerts.threatWindow.value,
                // Blocked/danger decisions present on the custom
                // island with real buttons (Jit, 9 Dec 2026).
                decisionPending = engine.decisionPending(now),
                islandTemporarilyOff = islandOff,
            )
            var presentation = arbiter.presentation
            // Decision presented immediately (Jit, 9 Dec 2026): a
            // fresh warning auto-opens the decision panel on the
            // custom island, and forces one native re-post so the
            // pill + card actions appear at once. Once per warning
            // entry — closing the panel is respected afterwards.
            if (state is LiveIslandUiState.Warning) {
                if (state.entry.key != lastWarningPresentedKey) {
                    lastWarningPresentedKey = state.entry.key
                    when (presentation) {
                        IslandPresentation.CUSTOM -> {
                            panelTargetKey = state.entry.key
                            panelOpen = true
                            _overlayPanelOpen.value = true
                            refreshPanelData(appContext)
                        }
                        IslandPresentation.NATIVE -> lastNativeKey = null
                        else -> Unit
                    }
                }
            } else {
                lastWarningPresentedKey = null
            }
            // Dismissal respected until the destination/entry set
            // changes — but only for the live line (spec §5): a
            // warning or an unresolved danger badge punches
            // through dismissal and stays visible/tappable. The
            // capsule hides; the badge (native chip ⚠N + card
            // actions, custom badge beside the hidden capsule)
            // remains until the finding is decided.
            val dismissed = dismissedForKey != null && dismissedForKey == dismissKey(state)
            val badgePunchesThrough = badgePunchesThroughDismissal(state)
            val liveLineDismissed = dismissed && !badgePunchesThrough
            val capsuleDismissed = dismissed && state is LiveIslandUiState.Live &&
                state.badge != null
            if (liveLineDismissed && presentation == IslandPresentation.CUSTOM) {
                presentation = IslandPresentation.NOTIFICATION
            }
            val options = LiveIslandSettings.displayOptions(appContext)
            val render = LiveIslandRender(
                state = state,
                presentation = presentation,
                promoted = arbiter.promoted && !liveLineDismissed,
                mode = mode,
                needsOverlayPermission = arbiter.needsOverlayPermission,
                nativePreferredOverCustom = arbiter.nativePreferredOverCustom,
                nativeSupported = nativeSupported,
                overlayPermitted = permitted,
                overlayRestricted = restricted,
                displayOptions = options,
                fallbackActive = presentation == IslandPresentation.NOTIFICATION &&
                    state !is LiveIslandUiState.Hidden,
                capsuleDismissed = capsuleDismissed,
                liveLineDismissed = liveLineDismissed,
                islandTemporarilyOff = islandOff,
            )
            _render.value = render
            _state.value = state
            _feed.value = engine.feed()

            // Screen-off battery rule: Live-line surface reposts
            // defer to screen-on; transitions always apply.
            val deferSurface = !screenOn && state is LiveIslandUiState.Live
            if (!deferSurface) {
                applySurface(appContext, render, liveLineDismissed)
            }
            engine.confirmRendered(now)
            updateSensitiveWatcher(appContext, presentation)
            lastOverlayEnvKey = overlayEnvKey(appContext)
            scheduleOverlayRecheckLocked(appContext, presentation)
        }
    }

    /**
     * Applies the arbiter's surface. ONE notification exists
     * (Jit, 9 Dec 2026): while the VPN service runs it owns
     * the single notification (FGS) and this only asks it to
     * refresh; standalone (install warnings with monitoring
     * off) LiveIsland posts the same id directly.
     */
    private fun applySurface(context: Context, render: LiveIslandRender, dismissed: Boolean) {
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(
            render.state, strings, render.displayOptions,
        )
        lastContent = content
        when (render.presentation) {
            IslandPresentation.NATIVE -> overlay?.hide()
            IslandPresentation.CUSTOM -> {
                if (content == null) {
                    overlay?.hide()
                } else {
                    val instance = overlay ?: LiveIslandOverlay(context).also { overlay = it }
                    instance.onOverlayPermissionChanged(render.overlayPermitted)
                    val shown = instance.show()
                    if (!shown && !instance.isShowing()) {
                        // System refused the window: fall back to
                        // the notification without interrupting
                        // monitoring; retry on settings change.
                        overlayFailed = true
                        _render.value = render.copy(
                            presentation = IslandPresentation.NOTIFICATION,
                            fallbackActive = true,
                            overlayRestricted = true,
                        )
                    }
                }
            }
            IslandPresentation.NOTIFICATION, IslandPresentation.OFF -> overlay?.hide()
        }
        postUnifiedNotification(context, render, content, dismissed)
    }

    /**
     * Posts/refreshes the single notification. With the VPN
     * service running, the service rebuilds it (protection
     * frame + live content, promoted in NATIVE) under its
     * repost guard. Standalone, LiveIsland posts the same id
     * with the live content only.
     */
    private fun postUnifiedNotification(
        context: Context,
        render: LiveIslandRender,
        content: LiveIslandContent?,
        dismissed: Boolean,
    ) {
        if (com.appcontrol.pro.network.LocalVpnService.isRunning) {
            // v2.1.9 battery: don't wake the service to rebuild
            // an identical notification. Forward only when the
            // island content key changed, or at least every
            // 45 s so time-based frame changes (the 1-minute
            // settle collapse) still land. Threat-count
            // refreshes use their own direct call and are
            // unaffected.
            val forwardKey = content?.let { nativeContentKey(render, it) }
                ?: "none|${render.presentation}|$dismissed"
            val nowMs = System.currentTimeMillis()
            if (forwardKey != lastForwardedKey ||
                nowMs - lastForwardedAtMs >= SERVICE_FORWARD_MIN_INTERVAL_MS
            ) {
                lastForwardedKey = forwardKey
                lastForwardedAtMs = nowMs
                com.appcontrol.pro.network.LocalVpnService.refreshNotification(context)
            }
            return
        }
        if (content == null || dismissed ||
            render.presentation == IslandPresentation.OFF
        ) {
            cancelNative(context)
            return
        }
        // Identical content never re-posts (spec §9):
        // re-rendering the same card would reset the OEM
        // chip/card for no change.
        val key = nativeContentKey(render, content)
        if (key != lastNativeKey) {
            ensureChannel(context)
            val notification = buildUnifiedNotification(
                context, render, content,
                frameTitle = null, frameSuffix = null, publicText = null,
                extraActions = emptyList(),
            )
            val posted = runCatching {
                NotificationManagerCompat.from(context).notify(NOTIF_ID, notification)
            }.isSuccess
            if (posted) lastNativeKey = key
        }
    }

    private fun cancelNative(context: Context) {
        lastNativeKey = null
        runCatching { NotificationManagerCompat.from(context).cancel(NOTIF_ID) }
    }

    /** Everything the unified notification shows, for the repost guard. */
    internal fun nativeContentKey(
        render: LiveIslandRender,
        content: LiveIslandContent,
    ): String = listOf(
        render.promoted.toString(),
        render.capsuleDismissed.toString(),
        content.chipText,
        content.cardTitle,
        content.title,
        content.text,
        content.bigText,
        content.colorArgb.toString(),
        content.actions.joinToString(",") { it.name },
        content.tapTarget.entryKey.orEmpty(),
        content.tapTarget.pendingAction?.name.orEmpty(),
        packageOf(render.state).orEmpty(),
        render.displayOptions.toString(),
    ).joinToString("|")

    /** Internal for render verification (Worker C / Robolectric). */
    internal fun buildNativeNotification(
        context: Context,
        render: LiveIslandRender,
        content: LiveIslandContent,
    ): android.app.Notification = buildUnifiedNotification(
        context, render, content,
        frameTitle = null, frameSuffix = null, publicText = null,
        extraActions = emptyList(),
    )

    /**
     * The single notification (Jit, 9 Dec 2026): live content
     * in full (app, flag + country, host/IP when known,
     * status, counts) with state-appropriate actions; in
     * NATIVE presentation it carries the promotion extras so
     * the same notification is the island pill. The VPN
     * service adds its protection frame (title override +
     * suffix lines + Open/Stop actions) through the params.
     */
    internal fun buildUnifiedNotification(
        context: Context,
        render: LiveIslandRender,
        content: LiveIslandContent,
        frameTitle: String?,
        frameSuffix: String?,
        publicText: String?,
        extraActions: List<NotificationCompat.Action>,
    ): android.app.Notification {
        val promoted = render.presentation == IslandPresentation.NATIVE
        val bigText = listOf(content.bigText, frameSuffix)
            .filter { !it.isNullOrBlank() }
            .joinToString("\n")
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            // Small icon set below from the requesting app
            // (v2.1.9) — see the icon block after the actions.
            // Expanded title = app + flag + country + status,
            // fitted: balanced beside the app icon, never a
            // bare logo with pushed-out text (Jit, 9 Dec 2026
            // design fix). An active Global VPN title
            // overrides it.
            .setContentTitle(
                frameTitle ?: content.expandedTitle.ifBlank { content.cardTitle },
            )
            .setContentText(content.text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigText))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setSilent(true)
            // No traffic data on the lock screen by default: the
            // public version is generic (spec §11).
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(
                if (publicText != null) {
                    NotificationCompat.Builder(context, CHANNEL_ID)
                        .setSmallIcon(R.mipmap.ic_launcher)
                        .setContentTitle(frameTitle ?: content.cardTitle)
                        .setContentText(publicText)
                        .build()
                } else {
                    publicVersion(context)
                },
            )
            .setContentIntent(tapPendingIntent(context, content.tapTarget))
            .setDeleteIntent(dismissPendingIntent(context))
        if (promoted) {
            builder.setRequestPromotedOngoing(render.promoted)
            // Ultra-short pill text (flag + status + counts,
            // grapheme-capped): the full island line clipped
            // into a logo-only side on Vivo's Origin Island
            // (Jit, 9 Dec 2026 design fix). The app identity
            // rides the icon side of the pill.
            builder.setShortCriticalText(
                content.shortText.ifBlank { content.chipText },
            )
        }
        content.colorArgb?.let { builder.setColor(it) }
        // Determinate progress bar (Danger Mode; scans carry
        // their own) — Jit, 9 Dec 2026.
        content.progressPercent?.let { percent ->
            builder.setProgress(100, percent.coerceIn(0, 100), false)
        }
        // Island on/off from the notification itself (Jit,
        // 9 Dec 2026): display only, everything else keeps
        // working; the label flips with the state.
        builder.addAction(islandToggleAction(context))
        // v2.1.9: the pill identifies the requesting app.
        // Small icon = that app's icon; a live destination
        // whose app cannot be resolved gets the neutral
        // generic icon — Amar Security's logo appears only
        // for placeholder/own states, never as a stand-in
        // for another app. The large icon mirrors the same
        // identity on the expanded card.
        val appBitmap = appIconBitmap(context, packageOf(render.state))
        when {
            appBitmap != null -> builder.setSmallIcon(
                IconCompat.createWithBitmap(appBitmap),
            )
            hasLiveDestination(render.state) ->
                builder.setSmallIcon(R.drawable.ic_island_generic_app)
            else -> builder.setSmallIcon(R.mipmap.ic_launcher)
        }
        when {
            appBitmap != null -> builder.setLargeIcon(appBitmap)
            hasLiveDestination(render.state) ->
                builder.setLargeIcon(genericIconBitmap(context))
        }
        val strings = AndroidLiveIslandStrings(context)
        val target = actionTargetOf(render.state)
        val actions = if (promoted) content.actions else content.fallbackActions
        for (action in actions) {
            when (action) {
                LiveIslandAction.ALLOW_ONCE -> if (isSiteMalwareState(render.state)) {
                    // v2.1.9: releasing a confirmed-malicious
                    // site always confirms first — the shade
                    // card's Allow opens the island panel
                    // confirmation, never a silent direct allow.
                    builder.addAction(
                        0,
                        strings.actionAllowOnce(),
                        panelActionPendingIntent(context, content.tapTarget.entryKey, action),
                    )
                } else {
                    target?.let {
                        builder.addAction(0, strings.actionAllowOnce(), actionPendingIntent(context, action, it))
                    }
                }
                LiveIslandAction.KEEP_BLOCKED -> target?.let {
                    builder.addAction(0, strings.actionKeepBlocked(), actionPendingIntent(context, action, it))
                }
                LiveIslandAction.BLOCK -> target?.let {
                    builder.addAction(0, strings.actionBlock(), actionPendingIntent(context, action, it))
                }
                // Permanent allows open the panel confirmation
                // (spec §6) — never a silent direct write.
                LiveIslandAction.ALLOW_ALWAYS -> builder.addAction(
                    0,
                    strings.actionAlwaysAllow(),
                    panelActionPendingIntent(context, content.tapTarget.entryKey, action),
                )
                LiveIslandAction.ALLOW_ADDRESS -> builder.addAction(
                    0,
                    strings.actionAllowAddress(),
                    panelActionPendingIntent(context, content.tapTarget.entryKey, action),
                )
                // View details opens the interactive panel —
                // the card is never a dead end (Jit, 9 Dec 2026).
                LiveIslandAction.VIEW_DETAILS -> builder.addAction(
                    0,
                    strings.actionViewDetails(),
                    tapPendingIntent(context, content.tapTarget),
                )
                // #12: scan threats open the Threats list —
                // the scan system's own surface.
                LiveIslandAction.VIEW_THREATS -> builder.addAction(
                    0,
                    strings.actionViewThreats(),
                    threatsPendingIntent(context),
                )
            }
        }
        extraActions.forEach { builder.addAction(it) }
        val notification = builder.build()
        return notification
    }

    /** True when the state shows a real requesting-app destination. */
    private fun hasLiveDestination(state: LiveIslandUiState): Boolean = when (state) {
        is LiveIslandUiState.Live -> state.displayed != null
        is LiveIslandUiState.Warning -> true
        is LiveIslandUiState.AllowedTransient -> true
        is LiveIslandUiState.InstallSafe -> true
        else -> false
    }

    /** True when the warning is a feed-matched malicious site (v2.1.9). */
    private fun isSiteMalwareState(state: LiveIslandUiState): Boolean =
        state is LiveIslandUiState.Warning &&
            LiveIslandContentBuilder.isSiteMalware(state.entry)

    @Volatile private var genericBitmap: Bitmap? = null

    /** Neutral generic app icon bitmap (unattributed destinations). */
    private fun genericIconBitmap(context: Context): Bitmap? {
        genericBitmap?.let { return it }
        val bitmap = runCatching {
            val drawable = androidx.core.content.ContextCompat.getDrawable(
                context, R.drawable.ic_island_generic_app,
            ) ?: return null
            val size = 96
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            bmp
        }.getOrNull()
        genericBitmap = bitmap
        return bitmap
    }

    private fun publicVersion(context: Context): android.app.Notification =
        NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(context.getString(R.string.v214_live_island_public_title))
            .setContentText(context.getString(R.string.v214_live_island_public_text))
            .build()

    private fun packageOf(state: LiveIslandUiState): String? = when (state) {
        is LiveIslandUiState.Live -> state.displayed?.packageName
        is LiveIslandUiState.Warning -> state.entry.packageName
        is LiveIslandUiState.InstallSafe -> state.packageName
        is LiveIslandUiState.AllowedTransient -> state.packageName
        is LiveIslandUiState.DangerModeProgressState ->
            state.progress.currentPackage
        else -> null
    }

    /** Destination an action applies to (warning entry / badge top). */
    internal data class ActionTarget(
        val destKey: String,
        val host: String?,
        val ip: String,
        val dangerId: String?,
    )

    /**
     * Destination an action applies to: the warning entry, the
     * badge top entry, or — with no badge — the displayed live
     * destination itself, so the Safe card's Block / Allow once
     * act on what the card shows (Jit, 9 Dec 2026).
     */
    internal fun actionTargetOf(state: LiveIslandUiState): ActionTarget? = when (state) {
        is LiveIslandUiState.Warning -> state.entry.destKey?.let { key ->
            ActionTarget(key, state.entry.host, state.entry.ip ?: "", state.entry.dangerId)
        }
        is LiveIslandUiState.Live -> state.badge?.topEntryKey
            ?.let { engine.entryByKey(it) }
            ?.let { entry ->
                entry.destKey?.let { key ->
                    ActionTarget(key, entry.host, entry.ip ?: "", entry.dangerId)
                }
            }
            ?: state.displayed?.let { obs ->
                ActionTarget(obs.destKey, obs.host, obs.ip, null)
            }
        else -> null
    }

    // -- PendingIntents (shared with the fallback notification) -----------------

    /** Direct action broadcast (Allow once / Keep blocked). */
    internal fun actionPendingIntent(context: Context, action: LiveIslandAction, target: ActionTarget): PendingIntent {
        val intent = Intent(context, LiveIslandActionReceiver::class.java).apply {
            this.action = LiveIslandActionReceiver.ACTION_DIRECT
            putExtra(LiveIslandActionReceiver.EXTRA_ACTION, action.name)
            putExtra(LiveIslandActionReceiver.EXTRA_DEST_KEY, target.destKey)
            target.host?.let { putExtra(LiveIslandActionReceiver.EXTRA_HOST, it) }
            putExtra(LiveIslandActionReceiver.EXTRA_IP, target.ip)
            target.dangerId?.let { putExtra(LiveIslandActionReceiver.EXTRA_DANGER_ID, it) }
        }
        return PendingIntent.getBroadcast(
            context,
            (target.destKey + action.name).hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    /** Panel activity intent (island tap / View details / Always allow). */
    fun panelPendingIntent(context: Context, target: LiveIslandTapTarget): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            putExtra(EXTRA_OPEN_PANEL, target.entryKey ?: PANEL_LATEST)
            target.pendingAction?.let { putExtra(EXTRA_PANEL_ACTION, it.name) }
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        return PendingIntent.getActivity(
            context,
            ("panel" + (target.entryKey ?: PANEL_LATEST) + target.pendingAction?.name).hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    /** Panel intent carrying a pending confirmation action. */
    fun panelActionPendingIntent(
        context: Context,
        entryKey: String?,
        action: LiveIslandAction,
    ): PendingIntent = panelPendingIntent(
        context,
        LiveIslandTapTarget(entryKey = entryKey, pendingAction = action),
    )

    /**
     * Island tap intent: install-check Safe opens the app's
     * check record (Threat History); an install-check danger
     * opens its Threat Details directly (Worker M contract);
     * everything else opens the expanded panel.
     */
    fun tapPendingIntent(context: Context, target: LiveIslandTapTarget): PendingIntent {
        target.installPackageName?.let { return historyPendingIntent(context) }
        val entryKey = target.entryKey
        if (entryKey != null && entryKey.startsWith("install:")) {
            val entry = engine.entryByKey(entryKey) as? LiveIslandEntry.Danger
            val dangerId = entry?.dangerId ?: entryKey.removePrefix("install:")
            val link = com.appcontrol.pro.v2.engine.ThreatDeepLink(
                dangerId = dangerId,
                packageName = entry?.packageName,
                kind = entry?.kind ?: DangerKind.BEHAVIOR_ANOMALY,
            )
            return PendingIntent.getActivity(
                context,
                ("install-danger" + dangerId).hashCode(),
                SmartRunNotifications.dangerDetailIntent(context, link),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }
        return panelPendingIntent(context, target)
    }

    /**
     * #12: opens the Threats list (scan system surface) —
     * the shield count's tap target.
     */
    fun threatsPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, com.appcontrol.pro.MainActivity::class.java)
            .putExtra(com.appcontrol.pro.MainActivity.EXTRA_OPEN_THREATS, true)
            .addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
        return PendingIntent.getActivity(
            context,
            "open-threats".hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    /** #12: overlay shield tap → Threats list. */
    fun openThreats(context: Context) {
        runCatching { threatsPendingIntent(context).send() }
    }

    /**
     * #12: syncs the shield count from the stored report —
     * scan-kind dangers only (network reviews carry their own
     * badge). One state truth with the Threats list.
     */
    fun syncScanThreatsFromReport(context: Context) {
        val appContext = context.applicationContext
        scope.launch(Dispatchers.IO) {
            val ids = runCatching {
                AppGraph.db.latestScanReport()?.dangers
                    ?.filter {
                        it.kind != DangerKind.FLAGGED_COUNTRY &&
                            it.kind != DangerKind.NETWORK_THREAT_FEED
                    }
                    ?.map { it.id }
                    ?.toSet() ?: emptySet()
            }.getOrDefault(emptySet())
            synchronized(engineLock) {
                applyResultLocked(
                    appContext,
                    engine.onScanThreatsSynced(ids, System.currentTimeMillis()),
                )
            }
            renderNow(appContext)
        }
    }

    /** Threat History intent (install-check Safe record). */
    fun historyPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            putExtra(MainActivity.EXTRA_OPEN_ROUTE, MainActivity.ROUTE_THREAT_HISTORY)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        return PendingIntent.getActivity(
            context,
            "install-safe-history".hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun dismissPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context, LiveIslandActionReceiver::class.java).apply {
            action = LiveIslandActionReceiver.ACTION_DISMISSED
        }
        return PendingIntent.getBroadcast(
            context,
            NOTIF_ID,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    // -- Sensitive-screen watcher (custom presentation only) ---------------------

    private fun updateSensitiveWatcher(context: Context, presentation: IslandPresentation) {
        if (presentation != IslandPresentation.CUSTOM) {
            sensitiveJob?.cancel()
            sensitiveJob = null
            if (sensitiveForeground) {
                sensitiveForeground = false
            }
            return
        }
        if (sensitiveJob?.isActive == true) return
        sensitiveJob = scope.launch {
            // Battery audit (v2.1.4 Worker F): this watcher is the
            // island's only poll (no public foreground-change
            // callback exists without accessibility). It runs
            // only in CUSTOM presentation, queries only while the
            // screen is on (the foreground cannot become sensitive
            // interactively with the display off; screen-on
            // re-checks immediately via the receiver), and scans
            // only events since the last check.
            var lastCheckMs = System.currentTimeMillis()
            while (true) {
                delay(SENSITIVE_POLL_MS)
                if (!screenOn) continue
                lastCheckMs = checkSensitiveNow(context, lastCheckMs)
            }
        }
    }

    /** Last foreground package seen (retained across checks). */
    @Volatile
    private var lastForegroundPackage: String? = null

    /** One sensitive-foreground check; returns the check time. */
    private fun checkSensitiveNow(context: Context, sinceMs: Long): Long {
        val now = System.currentTimeMillis()
        // Retain the last known foreground when the window holds
        // no new event: an unchanged foreground produces no
        // MOVE_TO_FOREGROUND, and treating "no event" as "not
        // sensitive" would un-hide the island over a banking app
        // that has simply been open a while.
        val foreground = foregroundPackage(context, sinceMs) ?: lastForegroundPackage
        lastForegroundPackage = foreground
        val sensitive = foreground != null && isSensitivePackage(context, foreground)
        if (sensitive != sensitiveForeground) {
            sensitiveForeground = sensitive
            overlay?.onSensitiveScreen(sensitive)
            renderNow(context)
        }
        return now
    }

    private fun isSensitivePackage(context: Context, packageName: String): Boolean =
        packageName in SYSTEM_SENSITIVE_PACKAGES ||
            runCatching { BankingApps.isBankingApp(context, packageName) }.getOrDefault(false)

    /**
     * Foreground package via UsageStats (only when the user has
     * granted usage access; without it the watcher stays inert
     * and keyguard rules still apply).
     */
    private fun foregroundPackage(context: Context, sinceMs: Long): String? = runCatching {
        val appOps = context.getSystemService(android.app.AppOpsManager::class.java)
            ?: return null
        val mode = appOps.checkOpNoThrow(
            android.app.AppOpsManager.OPSTR_GET_USAGE_STATS,
            android.os.Process.myUid(),
            context.packageName,
        )
        if (mode != android.app.AppOpsManager.MODE_ALLOWED) return null
        val usm = context.getSystemService(UsageStatsManager::class.java) ?: return null
        val now = System.currentTimeMillis()
        // Only events since the last check (2 s cadence); the
        // first check looks back one poll interval.
        val from = maxOf(sinceMs, now - SENSITIVE_POLL_MS * 2)
        val events = usm.queryEvents(from, now)
        val event = UsageEvents.Event()
        var latest: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            if (event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND) {
                latest = event.packageName
            }
        }
        latest
    }.getOrNull()

    // -- Icons / channel -----------------------------------------------------------

    private val iconCache = mutableMapOf<String, Bitmap?>()

    /** App icon bitmap for the native card's large icon (cached). */
    /** Test seam: Robolectric cannot load real app icons. */
    internal fun seedAppIconBitmapForTest(packageName: String, bitmap: Bitmap?) {
        synchronized(iconCache) { iconCache[packageName] = bitmap }
    }

    internal fun appIconBitmap(context: Context, packageName: String?): Bitmap? {
        if (packageName.isNullOrBlank()) return null
        synchronized(iconCache) {
            if (iconCache.containsKey(packageName)) return iconCache[packageName]
        }
        val bitmap = runCatching {
            val drawable = context.packageManager.getApplicationIcon(packageName)
            val size = 96
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            bmp
        }.getOrNull()
        synchronized(iconCache) {
            if (iconCache.size > 64) iconCache.clear()
            iconCache[packageName] = bitmap
        }
        return bitmap
    }

    /**
     * Creates the live-island channel (LOW, silent — spec §11).
     * No process-lifetime "already ensured" shortcut:
     * createNotificationChannel is idempotent on Android (an
     * existing channel keeps its frozen settings), and always
     * ensuring recreates the channel if it was deleted or the
     * notification state was reset — a stale flag would leave
     * the promoted notification with no channel to post to.
     */
    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.v214_live_island_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                // Silent by design: the island is a visual surface;
                // alerting belongs to the tiered danger
                // notifications. DND is never bypassed.
                setSound(null, null)
                enableVibration(false)
                setShowBadge(false)
            },
        )
    }

    private val SYSTEM_SENSITIVE_PACKAGES = setOf(
        "com.android.settings",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.android.systemui",
    )

    private const val SENSITIVE_POLL_MS = 2_000L
    private const val OVERLAY_RECHECK_MS = 5_000L

    /** Max gap between service notification forwards (v2.1.9). */
    private const val SERVICE_FORWARD_MIN_INTERVAL_MS = 45_000L
    private const val LABEL_CACHE_TTL_MS = 30_000L

    /**
     * A native-card dismissal within this window after the panel
     * opened is treated as an OEM tap-through artifact, not a
     * swipe (see onUserDismissed).
     */
    internal const val TAP_THROUGH_GUARD_MS = 3_000L
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

/** [LiveIslandStrings] backed by Android resources + Locale names. */
class AndroidLiveIslandStrings(private val context: Context) : LiveIslandStrings {
    override fun placeholderTitle(): String =
        context.getString(R.string.v214_live_island_placeholder_title)

    override fun placeholderText(): String =
        context.getString(R.string.v214_live_island_placeholder_text)

    override fun unknownCountry(): String =
        context.getString(R.string.v214_live_island_unknown_country)

    override fun unknownApp(): String =
        context.getString(R.string.v214_live_island_unknown_app)

    override fun hiddenAddress(): String =
        context.getString(R.string.v214_live_island_hidden_address)

    override fun countryName(code: String?): String {
        val cc = code?.uppercase()?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
            ?: return unknownCountry()
        return Locale("", cc).getDisplayCountry(Locale.getDefault()).ifBlank { cc }
    }

    override fun statusSafe(): String =
        context.getString(R.string.v214_live_island_status_safe)

    override fun statusBlockedByYou(): String =
        context.getString(R.string.v214_live_island_status_blocked_by_you)

    override fun statusAllowedByYou(): String =
        context.getString(R.string.v214_live_island_status_allowed_by_you)

    override fun statusBlocked(): String =
        context.getString(R.string.v214_live_island_status_blocked)

    override fun statusNotBlocked(): String =
        context.getString(R.string.v214_live_island_status_not_blocked)

    override fun statusMalicious(): String =
        context.getString(R.string.v214_live_island_status_malicious)

    override fun statusRisky(): String =
        context.getString(R.string.v216_live_island_status_risky)

    override fun statusDanger(): String =
        context.getString(R.string.v216_live_island_status_danger)

    override fun statusAllowed(): String =
        context.getString(R.string.v216_live_island_status_allowed)

    override fun statusReview(): String =
        context.getString(R.string.v216_live_island_status_review)

    override fun liveLine(parts: List<String>): String =
        parts.joinToString(" · ")

    override fun appText(app: String): String =
        context.getString(R.string.v214_live_island_app_text_fmt, app)

    override fun tapHint(): String =
        context.getString(R.string.v214_live_island_tap_hint)

    override fun idleText(): String =
        context.getString(R.string.v214_live_island_idle_text)

    override fun appLine(app: String): String =
        context.getString(R.string.v214_live_island_app_line_fmt, app)

    override fun addressLine(address: String): String =
        context.getString(R.string.v214_live_island_address_line_fmt, address)

    override fun countryLine(country: String): String =
        context.getString(R.string.v216_live_island_country_line_fmt, country)

    override fun dangerModeTitle(percent: Int): String =
        context.getString(R.string.v216_dm_island_title_fmt, percent)

    override fun dangerModePreparingTitle(): String =
        context.getString(R.string.v216_dm_island_preparing)

    override fun dangerModeRestoringTitle(percent: Int): String =
        context.getString(R.string.v216_dm_island_restoring_fmt, percent)

    override fun dangerModeProgressLine(app: String, done: Int, total: Int): String =
        context.getString(R.string.v216_dm_island_line_fmt, app, done, total)

    override fun dangerModeDoneTitle(): String =
        context.getString(R.string.v216_dm_island_done)

    override fun dangerModeDoneLine(done: Int, skipped: Int, deleted: Int): String =
        context.getString(R.string.v216_dm_island_done_line_fmt, done, skipped, deleted)

    override fun dangerModeCancelledTitle(): String =
        context.getString(R.string.v216_dm_island_cancelled)

    override fun blockedLine(count: Int): String =
        context.resources.getQuantityString(R.plurals.v214_live_island_blocked, count, count)

    override fun unresolvedLine(unresolved: Int, blocked: Int): String =
        context.getString(R.string.v214_live_island_unresolved_fmt, unresolved, blocked)

    override fun latestLine(line: String): String =
        context.getString(R.string.v214_live_island_latest_fmt, line)

    override fun warningRiskyLine(flag: String, destination: String): String =
        context.getString(R.string.v214_live_island_warning_risky_fmt, flag, destination)

    override fun warningDangerLine(flag: String, destination: String, blocked: Boolean): String =
        context.getString(
            if (blocked) R.string.v214_live_island_warning_danger_blocked_fmt
            else R.string.v214_live_island_warning_danger_fmt,
            flag, destination,
        )

    override fun riskyText(app: String, destination: String, country: String): String =
        context.getString(R.string.v214_live_island_risky_text_fmt, app, destination, country)

    override fun riskyWhy(): String =
        context.getString(R.string.v214_live_island_risky_why)

    override fun dangerBadge(count: Int): String =
        context.getString(R.string.v214_live_island_danger_badge_fmt, count)

    override fun dangerTitle(): String =
        context.getString(R.string.v214_live_island_danger_title)

    override fun dangerMalwareText(app: String, destination: String): String =
        context.getString(R.string.v214_live_island_danger_malware_text_fmt, app, destination)

    override fun dangerFlaggedText(app: String, country: String, destination: String): String =
        context.getString(R.string.v214_live_island_danger_flagged_text_fmt, app, country, destination)

    override fun dangerBankingText(app: String, destination: String): String =
        context.getString(R.string.v214_live_island_danger_banking_text_fmt, app, destination)

    override fun dangerRiskyText(app: String, destination: String, country: String): String =
        context.getString(R.string.v214_live_island_danger_risky_text_fmt, app, destination, country)

    override fun allowedTitle(destination: String): String =
        context.getString(R.string.v214_live_island_allowed_title_fmt, destination)

    override fun allowedText(): String =
        context.getString(R.string.v214_live_island_allowed_text)

    override fun installSafeTitle(app: String): String =
        context.getString(R.string.v214_live_island_install_safe_title_fmt, app)

    override fun installSafeGenericTitle(): String =
        context.getString(R.string.v214_live_island_install_safe_generic)

    override fun installSafeText(): String =
        context.getString(R.string.v214_live_island_install_safe_text)

    override fun installDangerTitle(app: String, malware: Boolean): String =
        context.getString(
            if (malware) R.string.v214_live_island_install_malware_title_fmt
            else R.string.v214_live_island_install_danger_title_fmt,
            app,
        )

    override fun installDangerText(app: String, threatsFound: Int, malware: Boolean): String =
        context.resources.getQuantityString(
            if (malware) R.plurals.v214_live_island_install_malware_text
            else R.plurals.v214_live_island_install_danger_text,
            threatsFound, app, threatsFound,
        )

    override fun actionAllowOnce(): String =
        context.getString(R.string.v214_live_island_action_allow_once)

    override fun actionAlwaysAllow(): String =
        context.getString(R.string.v214_live_island_action_always_allow)

    override fun actionKeepBlocked(): String =
        context.getString(R.string.v214_live_island_action_keep_blocked)

    override fun actionBlock(): String =
        context.getString(R.string.v214_live_island_action_block)

    override fun actionAllowAddress(): String =
        context.getString(R.string.v214_live_island_action_allow_address)

    override fun actionViewDetails(): String =
        context.getString(R.string.v214_live_island_action_view_details)

    override fun actionOpen(): String =
        context.getString(R.string.v214_live_island_action_open)

    override fun scanThreatsLine(count: Int): String =
        context.getString(R.string.v215_scan_threats_line_fmt, count)

    override fun actionViewThreats(): String =
        context.getString(R.string.v215_action_view_threats)
}
