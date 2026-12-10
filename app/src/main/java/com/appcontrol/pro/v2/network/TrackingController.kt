package com.appcontrol.pro.v2.network

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.appcontrol.pro.R
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.network.LocalVpnService
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.engine.SmartRunSettingsStore
import com.appcontrol.pro.v2.vpnmode.BlockedEvent
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.FirewallPolicyProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/**
 * Owns the Network Security Tracking lifecycle (v2):
 *
 * - Consent: [prepareIntent] returns the system VPN-consent intent when
 *   Android requires it; [start] reports [StartResult.NeedsConsent] so the
 *   UI can launch it and call [start] again after approval.
 * - Drain loop: every 2 s, `nativeDrainFlows()` → UID→package resolution
 *   → GeoIP country → [FlowStore.record]. A final drain runs on stop and
 *   on revoke so the last aggregates are not lost.
 * - Flagged destinations: when a drained flow's country is in the user's
 *   flagged set (DataStore, default CN/RU/KP/IR), a deduped event fires
 *   on [flaggedEvents] / [onFlaggedDestination] and — when Smart Run is
 *   enabled — a single-package Smart Scan is enqueued for that app.
 * - Honest state: revocation by another (possibly always-on) VPN surfaces
 *   as [TrackingState.RevokedByOtherVpn] with an explanatory message
 *   instead of a silent stop or a restart loop.
 *
 * v2.1 unified engine: the same pipeline feeds either local egress
 * (Network Monitoring) or the Global VPN tunnel. The Rust destination
 * firewall enforces curated threat indicators by default (see
 * [FirewallPolicyProvider]); blocked destinations surface through
 * [blockedEvents] and [FlowRecord.blocked], never silently, and a
 * user-allowed destination never raises a flagged event. Only flow
 * metadata (app, host, IP, country, bytes, times, firewall flags) is
 * stored — payloads are never stored.
 */
class TrackingController(
    context: Context,
    private val flowStore: FlowStore,
    firewallPolicyOverride: FirewallPolicyProvider? = null,
) {
    private val appContext: Context = context.applicationContext

    /** Destination firewall policy + blocked-event surface (G3). */
    val firewallPolicy: FirewallPolicyProvider =
        firewallPolicyOverride ?: FirewallPolicyProvider(appContext)

    /** Recent policy-blocked destinations for the dashboard. */
    val blockedEvents: StateFlow<List<BlockedEvent>> = this.firewallPolicy.blockedEvents

    private val settingsStore = SmartRunSettingsStore(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    sealed interface TrackingState {
        data object Off : TrackingState
        data object Starting : TrackingState
        data class On(val sinceMs: Long) : TrackingState
        data class RevokedByOtherVpn(val message: String) : TrackingState
        data class Error(val message: String) : TrackingState
    }

    sealed interface StartResult {
        data object Started : StartResult
        data class NeedsConsent(val intent: Intent) : StartResult
        data class Failed(val message: String) : StartResult
    }

    private val _state = MutableStateFlow<TrackingState>(TrackingState.Off)
    val state: StateFlow<TrackingState> = _state.asStateFlow()

    /**
     * User monitoring switch (Jit, 8 Dec 00:43): default ON. OFF
     * stops traffic tracking; with Global VPN active the tunnel +
     * firewall keep running and only tracking pauses.
     */
    private val _monitoringEnabled = MutableStateFlow(
        com.appcontrol.pro.v2.platform.MonitoringSettings.isEnabled(appContext),
    )
    val monitoringEnabled: StateFlow<Boolean> = _monitoringEnabled.asStateFlow()

    /**
     * Single source of truth for every monitoring surface (v2.1.2):
     * derived from the ACTUAL service state (LocalVpnService running +
     * egress session + controller phase). The user preference feeds
     * in only as start/stop intent. Dashboard, Network Monitoring,
     * Global VPN and the notification all render from this snapshot,
     * so they can never disagree again.
     */
    private val _monitoringState = MutableStateFlow(computeMonitoringSnapshot())
    val monitoringState: StateFlow<com.appcontrol.pro.v2.platform.MonitoringSnapshot> =
        _monitoringState.asStateFlow()

    init {
        scope.launch { _state.collect { refreshMonitoringState() } }
        scope.launch { _monitoringEnabled.collect { refreshMonitoringState() } }
        scope.launch { LocalVpnService.egressState.collect { refreshMonitoringState() } }
    }

    private fun computeMonitoringSnapshot():
        com.appcontrol.pro.v2.platform.MonitoringSnapshot {
        val phase = when (val current = _state.value) {
            is TrackingState.On ->
                com.appcontrol.pro.v2.platform.MonitoringStateDerivation.ServicePhase.ON
            TrackingState.Starting ->
                com.appcontrol.pro.v2.platform.MonitoringStateDerivation.ServicePhase.STARTING
            is TrackingState.RevokedByOtherVpn ->
                com.appcontrol.pro.v2.platform.MonitoringStateDerivation.ServicePhase.REVOKED
            is TrackingState.Error ->
                com.appcontrol.pro.v2.platform.MonitoringStateDerivation.ServicePhase.ERROR
            TrackingState.Off ->
                com.appcontrol.pro.v2.platform.MonitoringStateDerivation.ServicePhase.OFF
        }
        return com.appcontrol.pro.v2.platform.MonitoringStateDerivation.derive(
            phase = phase,
            userEnabled = _monitoringEnabled.value,
            serviceRunning = LocalVpnService.isRunning,
            egressActive = LocalVpnService.egressState.value !is
                com.appcontrol.pro.v2.vpnmode.VpnSessionState.Idle,
            sinceMs = (_state.value as? TrackingState.On)?.sinceMs,
            message = when (val current = _state.value) {
                is TrackingState.RevokedByOtherVpn -> current.message
                is TrackingState.Error -> current.message
                else -> null
            },
        )
    }

    /**
     * Re-derives [monitoringState] from live service facts. Called on
     * every phase/intent/egress change and on app resume (the service
     * may have stopped or been revoked while the UI was away).
     */
    fun refreshMonitoringState() {
        val pref = com.appcontrol.pro.v2.platform.MonitoringSettings.isEnabled(appContext)
        if (pref != _monitoringEnabled.value) {
            _monitoringEnabled.value = pref
        }
        _monitoringState.value = computeMonitoringSnapshot()
    }

    fun setMonitoringEnabled(enabled: Boolean) {
        com.appcontrol.pro.v2.platform.MonitoringSettings.setEnabled(appContext, enabled)
        _monitoringEnabled.value = enabled
        // Network Protection OFF = no website checking and no
        // related background run (Jit, 19:20 IST): threat-feed
        // updates arm only while protection is on.
        runCatching {
            if (enabled) {
                com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.arm(appContext)
            } else {
                com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.cancel(appContext)
            }
        }
        if (enabled) {
            start()
            return
        }
        val egressActive = LocalVpnService.egressState.value !is
            com.appcontrol.pro.v2.vpnmode.VpnSessionState.Idle
        when (com.appcontrol.pro.v2.platform.MonitoringPolicy.offAction(egressActive)) {
            com.appcontrol.pro.v2.platform.MonitoringPolicy.OffAction.STOP_SERVICE ->
                stop()
            com.appcontrol.pro.v2.platform.MonitoringPolicy.OffAction
                .KEEP_SERVICE_PAUSE_TRACKING -> {
                // The ONE true behavior (v2.1.2): turning monitoring
                // off pauses local traffic tracking only. An active
                // Global VPN tunnel keeps running with its inbuilt
                // threat/browser protections (drainOnce gate +
                // firewall stay live); the notification refreshes
                // its wording to say so.
                runCatching {
                    appContext.startService(
                        Intent(appContext, LocalVpnService::class.java)
                            .setAction(LocalVpnService.ACTION_REFRESH_NOTIFICATION),
                    )
                }
            }
        }
        refreshMonitoringState()
    }

    private val _flaggedEvents = MutableSharedFlow<FlowRecord>(extraBufferCapacity = 64)
    val flaggedEvents: SharedFlow<FlowRecord> = _flaggedEvents.asSharedFlow()

    /**
     * Every recorded drain batch, for the Live Monitoring Island
     * (v2.1.4 Worker K). The island consumes this existing
     * observation stream — never a second drain (a second consumer
     * would steal aggregates from [FlowStore]). Emitted only while
     * flow recording is on (monitoring active).
     */
    private val _flowObservations = MutableSharedFlow<List<FlowRecord>>(extraBufferCapacity = 16)
    val flowObservations: SharedFlow<List<FlowRecord>> = _flowObservations.asSharedFlow()

    private val _geoipReady = MutableStateFlow(false)
    /** False until the bundled GeoIP table loaded; countries stay null meanwhile. */
    val geoipReady: StateFlow<Boolean> = _geoipReady.asStateFlow()

    /**
     * Optional extra flagged-destination callback (invoked on the drain
     * thread after the dedupe check, in addition to [flaggedEvents]).
     */
    @Volatile
    var onFlaggedDestination: ((FlowRecord) -> Unit)? = null

    private val resolver = UidPackageResolver(
        packagesForUid = { uid -> appContext.packageManager.getPackagesForUid(uid) },
        nameForUid = { uid -> appContext.packageManager.getNameForUid(uid) },
    )
    private val deduper = FlaggedEventDeduper()
    private val countryCache = ConcurrentHashMap<String, String>()

    @Volatile
    private var drainJob: Job? = null

    @Volatile
    private var startRequestedAtMs: Long = 0L

    @Volatile
    private var geoipInitAttempted: Boolean = false

    @Volatile
    private var lastPolicyPushMs: Long = 0L

    /**
     * Set synchronously in onRevoked so the onStopped that immediately
     * follows (service calls stopVpn after onRevoked) cannot overwrite the
     * RevokedByOtherVpn state with a plain Off.
     */
    @Volatile
    private var revokeInProgress: Boolean = false

    private val serviceListener = object : LocalVpnService.Listener {
        override fun onEstablished() {
            revokeInProgress = false
            _state.value = TrackingState.On(System.currentTimeMillis())
            // Push the current destination policy into the fresh engine
            // (feed/offline indicators + user allow/block decisions).
            scope.launch { runCatching { firewallPolicy.pushPolicy() } }
            startDrainLoop()
        }

        override fun onRevoked() {
            revokeInProgress = true
            val quick = System.currentTimeMillis() - startRequestedAtMs < QUICK_REVOKE_MS
            scope.launch {
                stopDrainLoop()
                runCatching { drainOnce() }
                delay(300)
                runCatching { drainOnce() }
                _state.value = TrackingState.RevokedByOtherVpn(
                    appContext.getString(
                        if (quick) {
                            R.string.v2_tracking_revoked_always_on
                        } else {
                            R.string.v2_tracking_revoked_other
                        },
                    ),
                )
                revokeInProgress = false
            }
        }

        override fun onEstablishFailed(message: String) {
            stopDrainLoop()
            _state.value = TrackingState.Error(message)
        }

        override fun onStopped() {
            // Screenshot-06 fix: notification Stop (or any service-side
            // stop) must flip state to Off after a final drain. Without
            // this the UI kept showing "Tracking ON" for a dead VPN.
            if (revokeInProgress || _state.value is TrackingState.RevokedByOtherVpn) return
            if (_state.value is TrackingState.Error) return
            if (_state.value is TrackingState.Off) return
            scope.launch {
                stopDrainLoop()
                runCatching { drainOnce() }
                // Engine stop runs on the service's stop thread; the Rust
                // handle survives it, so a second drain after a short
                // delay captures the final aggregates.
                delay(300)
                runCatching { drainOnce() }
                if (!revokeInProgress && _state.value !is TrackingState.Error) {
                    _state.value = TrackingState.Off
                }
            }
        }
    }

    /** System consent intent, or null when consent is already granted. */
    fun prepareIntent(): Intent? = VpnService.prepare(appContext)

    fun isTrackingOn(): Boolean = _state.value is TrackingState.On

    /**
     * Start tracking. When Android needs VPN consent, returns
     * [StartResult.NeedsConsent]; launch that intent and call [start]
     * again after the user approves.
     */
    fun start(): StartResult {
        when (_state.value) {
            is TrackingState.On, TrackingState.Starting -> return StartResult.Started
            else -> Unit
        }
        prepareIntent()?.let { return StartResult.NeedsConsent(it) }
        revokeInProgress = false
        startRequestedAtMs = System.currentTimeMillis()
        _state.value = TrackingState.Starting
        LocalVpnService.listener = serviceListener
        scope.launch {
            ensureGeoip()
            val intent = Intent(appContext, LocalVpnService::class.java)
                .setAction(LocalVpnService.ACTION_START)
            val started = runCatching {
                ContextCompat.startForegroundService(appContext, intent)
            }
            if (started.isFailure) {
                android.util.Log.w(
                    "TrackingController", "Monitoring service start failed",
                    started.exceptionOrNull(),
                )
                _state.value = TrackingState.Error(
                    appContext.getString(R.string.v2_tracking_error_service),
                )
            }
        }
        return StartResult.Started
    }

    /** Stop tracking after a final drain. Safe to call when already off. */
    fun stop() {
        scope.launch { stopSuspend() }
    }

    /**
     * Full stop: stops the shared service/engine and suspends until
     * the state reaches Off (bounded). This is NOT the monitoring
     * toggle path — [setMonitoringEnabled] pauses tracking and keeps
     * an active Global VPN tunnel running.
     */
    suspend fun stopAndAwait(timeoutMs: Long = 5_000L) {
        if (_state.value is TrackingState.Off) return
        stopSuspend()
        // Event-driven wait (Worker M): suspends on the state
        // flow instead of waking every 50 ms to poll.
        withTimeoutOrNull(timeoutMs) {
            _state.first { it is TrackingState.Off }
        }
    }

    private suspend fun stopSuspend() {
        stopDrainLoop()
        // Allow-once session exceptions end with monitoring (v2.1.4).
        runCatching { firewallPolicy.clearAllowOnce() }
        runCatching { drainOnce() }
        val stopIntent = Intent(appContext, LocalVpnService::class.java)
            .setAction(LocalVpnService.ACTION_STOP)
        val sent = runCatching { appContext.startService(stopIntent) }
        if (sent.isFailure) {
            runCatching { appContext.stopService(stopIntent) }
        }
        // The Rust handle survives engine stop, so one last drain
        // captures aggregates from the final moments of traffic.
        delay(300)
        runCatching { drainOnce() }
        if (_state.value !is TrackingState.RevokedByOtherVpn) {
            _state.value = TrackingState.Off
        }
    }

    /** Convenience passthrough for the tracking screen. */
    suspend fun recentDestinations(sinceMs: Long): Map<String, List<FlowRecord>> =
        flowStore.destinationsByApp(sinceMs)

    private fun startDrainLoop() {
        if (drainJob?.isActive == true) return
        drainJob = scope.launch {
            var emptyDrains = 0
            while (true) {
                delay(drainDelayMs(emptyDrains))
                val hadTraffic = runCatching { drainOnce() }.getOrDefault(false)
                emptyDrains = if (hadTraffic) 0 else emptyDrains + 1
            }
        }
    }

    private fun stopDrainLoop() {
        drainJob?.cancel()
        drainJob = null
    }

    private suspend fun ensureGeoip() {
        if (geoipInitAttempted) return
        geoipInitAttempted = true
        val ok = withContext(Dispatchers.IO) {
            runCatching {
                val bytes = appContext.assets.open(GEOIP_ASSET).use { it.readBytes() }
                val reply = JSONObject(NativeBridge.nativeGeoipInit(bytes))
                reply.optBoolean("ok", false)
            }.getOrDefault(false)
        }
        _geoipReady.value = ok
    }

    private fun countryOf(ip: String): String? {
        countryCache[ip]?.let { return it }
        val country = runCatching { parseGeoipCountry(NativeBridge.nativeGeoipCountry(ip)) }
            .getOrNull()
        if (country != null) {
            // Bounded eviction (v2.1.3 Worker F): drop a slice of
            // entries instead of clearing the whole cache, so a busy
            // drain does not re-resolve every known IP via JNI.
            if (countryCache.size >= MAX_COUNTRY_CACHE) {
                val evict = countryCache.keys.take(MAX_COUNTRY_CACHE / 8)
                evict.forEach { countryCache.remove(it) }
            }
            countryCache[ip] = country
        }
        return country
    }

    /** Drains one batch; returns true when traffic was present. */
    private suspend fun drainOnce(): Boolean {
        // Re-push the firewall policy periodically: the offline DB may
        // finish seeding after the engine started, and feed updates
        // land in the background. Time-based (60 s) so the idle
        // backoff cadence keeps the same freshness bound.
        val nowMs = System.currentTimeMillis()
        if (nowMs - lastPolicyPushMs >= POLICY_REPUSH_INTERVAL_MS) {
            lastPolicyPushMs = nowMs
            runCatching { firewallPolicy.pushPolicy() }
        }
        val json = withContext(Dispatchers.IO) {
            runCatching { NativeBridge.nativeDrainFlows() }.getOrDefault("[]")
        }
        val drained = parseDrainJson(json)
        if (drained.isEmpty()) return false

        val records = drained.map { flow ->
            flow.toFlowRecord(
                packageName = resolver.resolve(flow.uid),
                country = countryOf(flow.ip),
            )
        }
        if (!com.appcontrol.pro.v2.platform.MonitoringPolicy
                .shouldRecordFlows(_monitoringEnabled.value)
        ) {
            // Monitoring OFF (Global VPN still protecting): firewall
            // blocks still surface as dangers, but no traffic
            // tracking rows or monitoring alerts are recorded.
            recordBlocked(records)
            return true
        }
        flowStore.record(records)
        recordBlocked(records)
        // Live island observations (v2.1.4): same batch, no second drain.
        _flowObservations.tryEmit(records)
        emitFlagged(records)
        return true
    }

    /** Surface every policy-blocked destination (never silent). */
    private fun recordBlocked(records: List<FlowRecord>) {
        var anyBlocked = false
        for (record in records) {
            if (!record.blocked) continue
            anyBlocked = true
            firewallPolicy.recordBlocked(
                BlockedEvent(
                    host = record.host,
                    ip = record.ip,
                    packageName = record.packageName,
                    atMs = record.lastSeenMs.takeIf { it > 0 } ?: System.currentTimeMillis(),
                    threatBlocked = record.threatMatch,
                ),
            )
        }
        // Keep the persistent VPN notification's threat count live.
        if (anyBlocked) {
            runCatching {
                com.appcontrol.pro.network.LocalVpnService.refreshNotification(
                    appContext,
                    threatCount = firewallPolicy.blockedEvents.value.count { it.threatBlocked },
                )
            }
        }
    }

    // Flagged-country reads are cached (30 s): the drain
    // must not hit DataStore per cycle (v2.1.6).
    @Volatile private var flaggedCache: Set<String>? = null
    @Volatile private var settingsCacheAtMs: Long = 0L

    private suspend fun flaggedCountriesCached(): Set<String> {
        val now = System.currentTimeMillis()
        flaggedCache?.let { if (now - settingsCacheAtMs < SETTINGS_CACHE_TTL_MS) return it }
        val fresh = runCatching { settingsStore.flaggedCountries() }
            .getOrDefault(DEFAULT_FLAGGED)
        flaggedCache = fresh
        settingsCacheAtMs = now
        return fresh
    }

    private suspend fun emitFlagged(records: List<FlowRecord>) {
        val flagged = flaggedCountriesCached()
        if (flagged.isEmpty()) return
        for (record in records) {
            // A destination the user explicitly allowed never raises a
            // flagged event or a Smart Run trigger (G3).
            if (firewallPolicy.decisionFor(record.host, record.ip) ==
                DestinationDecision.ALLOW
            ) {
                continue
            }
            // A per-app country exception (Always Allow on a
            // flagged block) covers this app only: no flagged
            // event for its traffic to that country.
            if (firewallPolicy.isAppCountryAllowed(record.packageName, record.country)) {
                continue
            }
            // Live surfacing (v2.1.1): flagged-country destinations AND
            // threat-database matches (phishing/malicious hosts, incl.
            // browser protection hits) both raise an immediate danger +
            // alert — in Monitoring-only and Global VPN modes alike,
            // because both run through this same pipeline.
            val threatHit = record.threatMatch || record.blocked
            if (!FlaggedEventDeduper.isFlagged(record.country, flagged) && !threatHit) continue
            if (!deduper.shouldEmit(record)) continue
            _flaggedEvents.tryEmit(record)
            runCatching { onFlaggedDestination?.invoke(record) }
            // Immediate danger notification for live flagged traffic
            // (taxonomy: any threat, any case → notify at once).
            runCatching {
                com.appcontrol.pro.v2.platform.DangerNotifier
                    .onFlaggedDestinationAsync(appContext, record)
            }
            // v2.1.9 (Jit, 10 Dec 2026): network events never
            // trigger app scans. The danger + island decision
            // above is the response; the app itself is checked
            // by install/update targeted checks and the
            // 14-day/manual full scans only.
        }
    }

    companion object {
        /**
         * Flow drain cadence while traffic is flowing. 2 s
         * (was 10 s): browsing must reflect on the island
         * promptly, not in 10 s batches (Jit, 9 Dec 2026).
         * Per-drain costs are cached (labels, flagged set).
         */
        const val DRAIN_INTERVAL_MS: Long = 2_000L

        /**
         * Idle drain backoff (v2.1.9, Jit 10 Dec 2026 —
         * minimum battery): consecutive empty drains step
         * the cadence 2 s → 4 s → 8 s; any traffic snaps
         * back to 2 s. Blocking happens at packet time in
         * the engine regardless of drain cadence; the drain
         * only feeds display/records, and danger alerts
         * ride the same batch — worst-case alert latency
         * after a long idle stretch is one idle interval.
         */
        fun drainDelayMs(consecutiveEmptyDrains: Int): Long = when {
            consecutiveEmptyDrains <= 0 -> DRAIN_INTERVAL_MS
            consecutiveEmptyDrains == 1 -> 4_000L
            else -> 8_000L
        }

        const val QUICK_REVOKE_MS: Long = 10_000L
        const val GEOIP_ASSET: String = "geoip_country.bin.deflate"
        const val MAX_COUNTRY_CACHE: Int = 4096

        /** Policy re-push cadence (time-based). */
        const val POLICY_REPUSH_INTERVAL_MS: Long = 60_000L
        const val SETTINGS_CACHE_TTL_MS: Long = 30_000L
        val DEFAULT_FLAGGED: Set<String> = setOf("CN", "RU", "KP", "IR")
    }
}
