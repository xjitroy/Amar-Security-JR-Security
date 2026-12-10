package com.appcontrol.pro.ui.v2

import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.ui.v2.state.AppFlowGroup
import com.appcontrol.pro.ui.v2.state.DestinationItem
import com.appcontrol.pro.ui.v2.state.NetworkTrackingUiState
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.network.TrackingController
import com.appcontrol.pro.v2.vpnmode.DashboardAppRow
import com.appcontrol.pro.v2.vpnmode.DashboardDestination
import com.appcontrol.pro.v2.vpnmode.DashboardStats
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.DestinationStatus
import com.appcontrol.pro.v2.vpnmode.EgressController
import com.appcontrol.pro.v2.vpnmode.EgressUiState
import com.appcontrol.pro.v2.platform.MonitoringStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

/**
 * Network Intelligence ViewModel (v2.1 unified engine). Exposes:
 *  - [state]: monitoring toggle + legacy grouped destinations,
 *  - [egressState]: Global VPN selection/session/pool (service-owned
 *    failover; the UI only observes),
 *  - [dashboardRows] / [dashboardStats]: live per-app rows with
 *    threat status (No known threat / Review / Threat list match /
 *    Blocked / Allowed by you) for the screenshot-13 dashboard.
 *
 * Threat classification per destination, in order: user-allowed →
 * ALLOWED_BY_USER (never alerts); policy-blocked → BLOCKED;
 * threat-flag from the engine or offline-DB match → THREAT_MATCH;
 * flagged-country → REVIEW; otherwise NO_KNOWN_THREAT. Country is
 * destination GeoIP (pre-tunnel metadata), so Global VPN egress does
 * not distort flagged-country evidence (G4).
 */
class TrackingViewModel : ViewModel() {

    private val _state = MutableStateFlow(NetworkTrackingUiState())
    val state: StateFlow<NetworkTrackingUiState> = _state.asStateFlow()

    /** Global VPN egress state (selection, session, pool). */
    val egressState: StateFlow<EgressUiState> = AppGraph.egress.state

    private val _dashboardRows = MutableStateFlow<List<DashboardAppRow>>(emptyList())
    val dashboardRows: StateFlow<List<DashboardAppRow>> = _dashboardRows.asStateFlow()

    private val _dashboardStats = MutableStateFlow(DashboardStats())
    val dashboardStats: StateFlow<DashboardStats> = _dashboardStats.asStateFlow()

    /** Offline-DB destination match cache, keyed host|ip. */
    private val offlineMatchCache = ConcurrentHashMap<String, Boolean>()

    /**
     * v2.1.4 lazy load: flow-group DB reads run only after the
     * tracking/VPN screens were opened once ([ensureLoaded]) —
     * the root-created ViewModel previously queried flow groups
     * at startup and on every monitoring snapshot, visible or not.
     */
    private var everLoaded = false

    /** Starts flow-group loading the first time a tracking screen shows. */
    fun ensureLoaded() {
        // Re-evaluate the island surface on return (e.g. overlay
        // permission just granted in system settings).
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(AppGraph.appContext)
        refreshLiveIslandState()
        if (everLoaded) return
        everLoaded = true
        refreshGroups()
        refreshBypass()
    }

    /**
     * Dynamic Island section state (v2.1.4): both independent
     * systems (threat island alerts + live monitoring island),
     * the presentation mode, the arbiter's current surface and
     * the customization options — all persisted, all immediate.
     */
    fun refreshLiveIslandState() {
        val context = AppGraph.appContext
        val render = com.appcontrol.pro.v2.platform.LiveIsland.render.value
        _state.update {
            it.copy(
                threatIslandEnabled = com.appcontrol.pro.v2.platform
                    .IslandSettings.isEnabled(context),
                islandMode = com.appcontrol.pro.v2.platform
                    .LiveIslandSettings.mode(context),
                islandPresentation = render.presentation,
                islandNativeSupported = render.nativeSupported,
                islandOverlayPermitted = render.overlayPermitted,
                islandNeedsOverlayPermission = render.needsOverlayPermission,
                islandNativePreferred = render.nativePreferredOverCustom,
                islandSystemOff = com.appcontrol.pro.v2.platform
                    .LiveIsland.systemLiveUpdatesOff(context),
                islandDisplayOptions = com.appcontrol.pro.v2.platform
                    .LiveIslandSettings.displayOptions(context),
                islandUpdateSpeed = com.appcontrol.pro.v2.platform
                    .LiveIslandSettings.updateSpeed(context),
                islandHideOnLockScreen = com.appcontrol.pro.v2.platform
                    .LiveIslandSettings.hideOnLockScreen(context),
            )
        }
    }

    /** Threat island alerts toggle (independent system #1). */
    fun onThreatIslandToggle(enabled: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.IslandSettings.setEnabled(context, enabled)
        _state.update { it.copy(threatIslandEnabled = enabled) }
    }

    /** Live island presentation mode (independent system #2). */
    fun onIslandModeChange(mode: com.appcontrol.pro.v2.platform.IslandPresentationMode) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setMode(context, mode)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onShowFlagsChange(show: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setShowFlags(context, show)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onAddressVisibilityChange(
        visibility: com.appcontrol.pro.v2.platform.AddressVisibility,
    ) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings
            .setAddressVisibility(context, visibility)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onUpdateSpeedChange(speed: com.appcontrol.pro.v2.platform.LiveUpdateSpeed) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setUpdateSpeed(context, speed)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onHideAppNamesChange(hide: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setHideAppNames(context, hide)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onHideOnLockScreenChange(hide: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setHideOnLockScreen(context, hide)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onShowStatusWordChange(show: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setShowStatusWord(context, show)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    fun onShowBlockedCountChange(show: Boolean) {
        val context = AppGraph.appContext
        com.appcontrol.pro.v2.platform.LiveIslandSettings.setShowBlockedCount(context, show)
        com.appcontrol.pro.v2.platform.LiveIsland.onSettingsChanged(context)
        refreshLiveIslandState()
    }

    /** Coalesces overlapping refreshGroups calls into one rerun. */
    private var groupsRefreshJob: Job? = null
    private var groupsRefreshDirty = false

    init {
        refreshLiveIslandState()
        viewModelScope.launch {
            runCatching {
                val store = com.appcontrol.pro.v2.engine.SmartRunSettingsStore(AppGraph.appContext)
                val blockState = store.countryBlockState()
                _state.update {
                    it.copy(
                        flaggedCountries = blockState.effective,
                        countryBlockState = blockState,
                    )
                }
                refreshCountryBlockData()
            }
        }
        viewModelScope.launch {
            // v2.1.2 single source of truth: toggle, status hero and
            // protections all derive from the snapshot computed from
            // ACTUAL service state — the same snapshot the dashboard
            // card renders, so the two surfaces can never disagree.
            var lastActiveKey: Pair<Boolean, Boolean>? = null
            AppGraph.tracking.monitoringState.collect { snapshot ->
                _state.update {
                    it.copy(
                        trackingEnabled = snapshot.monitoringActive,
                        monitoringUserEnabled = snapshot.userEnabled,
                        monitoringStatus = snapshot.status,
                        serviceRunning = snapshot.serviceRunning,
                        protectionsActive = snapshot.protectionsActive,
                        egressActive = snapshot.egressActive,
                        starting = snapshot.isStarting,
                        sinceLabel = snapshot.sinceMs?.let { since ->
                            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                                .format(Date(since))
                        },
                        toggleError = snapshot.message,
                    )
                }
                // v2.1.4: flow groups re-read only when tracking
                // actually starts/stops, not per snapshot emission.
                val activeKey = snapshot.monitoringActive to snapshot.serviceRunning
                if (activeKey != lastActiveKey) {
                    lastActiveKey = activeKey
                    refreshGroups()
                }
            }
        }
        viewModelScope.launch {
            AppGraph.tracking.flaggedEvents.collect { refreshGroups() }
        }
        viewModelScope.launch {
            AppGraph.tracking.blockedEvents.collect { events ->
                _state.update {
                    it.copy(threatsBlockedCount = events.count { e -> e.threatBlocked })
                }
                refreshGroups()
            }
        }
        viewModelScope.launch {
            com.appcontrol.pro.v2.vpnmode.BypassStore.get(AppGraph.appContext)
                .bypassed.collect { refreshBypass() }
        }
        viewModelScope.launch {
            // Live dashboard refresh is event-driven (v2.1.4
            // Worker F audit): the monitoring drain batches that
            // feed the island also move these rows/stats, so
            // refresh on each batch instead of polling every
            // 15 s — zero background churn when nothing drained.
            // Window aging between batches is covered by the
            // resume refresh. Gated on first visibility.
            AppGraph.tracking.flowObservations.collect {
                if (everLoaded && _state.value.trackingEnabled) refreshGroups()
            }
        }
    }

    /** Returns a VPN-consent intent when the system needs user approval. */
    fun prepareConsentIntent(): Intent? = AppGraph.tracking.prepareIntent()

    /** Re-derives monitoring state from live service facts (on resume). */
    fun refreshMonitoringState() {
        AppGraph.tracking.refreshMonitoringState()
    }

    /** Same consent flow for Global VPN (MainActivity reuses its launcher). */
    fun prepareVpnConsentIntent(): Intent? = AppGraph.egress.prepareConsentIntent()

    /**
     * Monitoring on/off (Jit, 8 Dec 00:43). OFF stops tracking
     * cleanly; with Global VPN active the tunnel keeps protecting.
     */
    fun onToggle(enable: Boolean) {
        // v2.1.4: same-frame switch feedback. The snapshot
        // collector reconciles every field to actual service
        // state right behind this optimistic update, so the
        // display never stays ahead of reality — it only stops
        // lagging behind the tap. OFF shows PAUSED while the
        // service is still up (the honest transitional state),
        // OFF once it is down.
        _state.update { current ->
            current.copy(
                monitoringUserEnabled = enable,
                starting = enable,
                monitoringStatus = when {
                    enable -> MonitoringStatus.STARTING
                    current.serviceRunning -> MonitoringStatus.PAUSED
                    else -> MonitoringStatus.OFF
                },
                toggleError = null,
            )
        }
        if (enable) {
            AppGraph.tracking.setMonitoringEnabled(true)
            when (val result = AppGraph.tracking.start()) {
                is TrackingController.StartResult.NeedsConsent -> Unit // caller launches consent first
                is TrackingController.StartResult.Failed ->
                    _state.update {
                        it.copy(toggleError = result.message, starting = false)
                    }
                is TrackingController.StartResult.Started -> Unit
            }
        } else {
            AppGraph.tracking.setMonitoringEnabled(false)
        }
        refreshGroups()
    }

    // -- Global VPN egress actions --------------------------------------------

    /** Monitoring-only egress (IP unchanged); inspection keeps running. */
    fun onSelectDirect() {
        AppGraph.egress.selectDirect()
    }

    /**
     * Lock [code] and connect. Also used for nearest-country
     * suggestions: the tap is the permission to move the lock.
     */
    fun onSelectCountry(code: String) {
        when (val result = AppGraph.egress.selectCountry(code)) {
            is EgressController.StartResult.NeedsConsent -> Unit // caller launches consent first
            is EgressController.StartResult.Failed ->
                _state.update { it.copy(toggleError = result.message) }
            is EgressController.StartResult.Started -> Unit
        }
    }

    /** Accept a nearest-country suggestion (explicit permission tap). */
    fun onAcceptSuggestion(code: String) = onSelectCountry(code)

    /** Connect/resume the currently selected country. */
    fun onConnect() {
        // First Global VPN use arms the daily server-list
        // refresh (v2.1.7); non-users get no background work.
        runCatching {
            com.appcontrol.pro.v2.vpnmode.EgressPoolRefreshWorker
                .markUsed(AppGraph.appContext)
        }
        when (val result = AppGraph.egress.connect()) {
            is EgressController.StartResult.NeedsConsent -> Unit
            is EgressController.StartResult.Failed ->
                _state.update { it.copy(toggleError = result.message) }
            is EgressController.StartResult.Started -> Unit
        }
    }

    fun onStopVpn() {
        AppGraph.egress.stopVpn()
    }

    fun onRefreshPool() {
        AppGraph.egress.refreshPoolAsync(force = true)
    }

    fun onSearchQuery(query: String) {
        AppGraph.egress.setSearchQuery(query)
    }

    fun onImportConfig(name: String, text: String) {
        AppGraph.egress.importConfig(name, text)
    }

    fun onRemoveImport(id: String) {
        AppGraph.egress.removeImport(id)
    }

    /** Optional imported configs (id to display name). */
    fun importedConfigs(): List<Pair<String, String>> = AppGraph.egress.importedConfigs()

    // -- Destination firewall actions ------------------------------------------

    fun onAllowDestination(host: String?, ip: String) {
        viewModelScope.launch {
            val allowed = AppGraph.egress.firewallPolicy.allowDestination(host, ip)
            // v2.1.4 (Worker I): allow-decisions are recorded
            // in Threat History ("Allowed risky connection ·
            // <domain>") with a revoke affordance there.
            if (allowed) {
                runCatching {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markAllowedDestination(
                            host, ip, System.currentTimeMillis(),
                        )
                    }
                }
            }
            refreshGroups()
        }
    }

    fun onBlockDestination(host: String?, ip: String) {
        viewModelScope.launch {
            val blocked = AppGraph.egress.firewallPolicy.blockDestination(host, ip)
            // Blocking again revokes any allow-decision: the
            // history record returns to Active (v2.1.4).
            if (blocked) {
                runCatching {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markReactivatedDestination(
                            host, ip, System.currentTimeMillis(),
                        )
                    }
                }
            }
            refreshGroups()
        }
    }

    fun onClearDestinationDecision(host: String?, ip: String) {
        viewModelScope.launch {
            val cleared = AppGraph.egress.firewallPolicy.clearDecision(host, ip)
            if (cleared) {
                runCatching {
                    withContext(Dispatchers.IO) {
                        com.appcontrol.pro.v2.platform.DangerHistoryStore(
                            AppGraph.appContext,
                        ).markReactivatedDestination(
                            host, ip, System.currentTimeMillis(),
                        )
                    }
                }
            }
            refreshGroups()
        }
    }

    // -- Blocked countries (Jit, 9 Dec 2026) -----------------------------------

    /** Blocks or allows one country; applies at packet time at once. */
    fun onSetCountryBlocked(code: String, blocked: Boolean) {
        _state.update { current ->
            val next = current.countryBlockState.withBlocked(code, blocked)
            current.copy(
                countryBlockState = next,
                flaggedCountries = next.effective,
            )
        }
        viewModelScope.launch {
            runCatching {
                com.appcontrol.pro.v2.engine.SmartRunSettingsStore(AppGraph.appContext)
                    .saveCountryBlockState(_state.value.countryBlockState)
            }
            // Re-push the compiled policy so the toggle applies
            // immediately (per-flow cache invalidates by generation).
            runCatching { AppGraph.tracking.firewallPolicy.pushPolicy() }
            refreshCountryBlockData()
        }
        refreshGroups()
    }

    fun onToggleFlaggedCountry(code: String) {
        onSetCountryBlocked(code, code !in _state.value.countryBlockState.effective)
    }

    /** Removes a per-app country exception (country blocks again). */
    fun onRemoveAppCountryAllow(packageName: String, countryCode: String) {
        viewModelScope.launch {
            runCatching {
                AppGraph.tracking.firewallPolicy.clearAppCountryAllow(packageName, countryCode)
            }
            refreshCountryBlockData()
        }
        refreshGroups()
    }

    /** Reloads 7-day blocked counts + per-app exceptions. */
    fun onSetIslandTemporarilyOff(off: Boolean) {
        com.appcontrol.pro.v2.platform.LiveIslandSettings
            .setTemporarilyOff(AppGraph.appContext, off)
        _state.update { it.copy(islandTemporarilyOff = off) }
        com.appcontrol.pro.v2.platform.LiveIsland
            .onSettingsChanged(AppGraph.appContext)
    }

    private suspend fun refreshCountryBlockData() {
        runCatching {
            val counts = AppGraph.flowStore.blockedCountsByCountry(
                System.currentTimeMillis() - COUNTRY_COUNT_WINDOW_MS,
            )
            val allows = AppGraph.tracking.firewallPolicy.appCountryAllows()
                .map { (pkg, country) ->
                    com.appcontrol.pro.ui.v2.state.AppCountryAllowUi(
                        packageName = pkg,
                        appName = AppGraph.inventory.labelOf(pkg) ?: pkg,
                        countryCode = country,
                    )
                }
                .sortedWith(compareBy({ it.appName.lowercase() }, { it.countryCode }))
            val dayStart = java.util.Calendar.getInstance().apply {
                set(java.util.Calendar.HOUR_OF_DAY, 0)
                set(java.util.Calendar.MINUTE, 0)
                set(java.util.Calendar.SECOND, 0)
                set(java.util.Calendar.MILLISECOND, 0)
            }.timeInMillis
            val blockedToday = AppGraph.flowStore
                .blockedCountsByCountry(dayStart).values.sum()
            _state.update {
                it.copy(
                    countryBlockedCounts = counts,
                    appCountryAllows = allows,
                    blockedTodayCount = blockedToday,
                    islandTemporarilyOff = com.appcontrol.pro.v2.platform
                        .LiveIslandSettings.temporarilyOff(AppGraph.appContext),
                )
            }
        }
    }

    // -- Banking bypass (v2.1.1) ----------------------------------------------

    /** Rebuilds the banking-bypass candidate list from installed apps. */
    fun refreshBypass() {
        if (!everLoaded) return
        viewModelScope.launch {
            runCatching {
                val context = AppGraph.appContext
                val bypassed = com.appcontrol.pro.v2.vpnmode.BypassStore.get(context).bypassed.value
                val apps = AppGraph.inventory.listApps()
                val candidates = apps
                    .filter { app ->
                        com.appcontrol.pro.v2.vpnmode.BankingApps.isBankingApp(
                            context, app.packageName,
                        )
                    }
                    .map { app ->
                        com.appcontrol.pro.ui.v2.state.BypassCandidateUi(
                            packageName = app.packageName,
                            appName = app.label,
                            bypassed = app.packageName in bypassed,
                        )
                    }
                    .sortedWith(
                        compareByDescending<com.appcontrol.pro.ui.v2.state.BypassCandidateUi> { it.bypassed }
                            .thenBy { it.appName.lowercase() },
                    )
                _state.update { it.copy(bypassCandidates = candidates) }
            }
        }
    }

    /** User-confirmed per-app bypass toggle; rebuilds the TUN in place. */
    fun onToggleBypass(packageName: String, bypass: Boolean) {
        com.appcontrol.pro.v2.vpnmode.BypassStore.get(AppGraph.appContext)
            .setBypassed(packageName, bypass)
        com.appcontrol.pro.network.LocalVpnService.restartTun(AppGraph.appContext)
        refreshBypass()
    }

    fun onClearData() {
        viewModelScope.launch {
            runCatching { AppGraph.flowStore.clearAll() }
            offlineMatchCache.clear()
            refreshGroups()
        }
    }

    fun refreshGroups() {
        if (!everLoaded) return
        if (groupsRefreshJob?.isActive == true) {
            groupsRefreshDirty = true
            return
        }
        groupsRefreshJob = viewModelScope.launch {
            do {
                groupsRefreshDirty = false
                refreshGroupsOnce()
            } while (groupsRefreshDirty)
        }
    }

    private suspend fun refreshGroupsOnce() {
            runCatching {
                val since = System.currentTimeMillis() - DASHBOARD_WINDOW_MS
                val byApp = AppGraph.flowStore.destinationsByApp(since)
                val flagged = _state.value.flaggedCountries
                val firewall = AppGraph.egress.firewallPolicy

                // Legacy grouped state (flagged-country view).
                val groups = byApp.entries.map { (pkg, flows) ->
                    AppFlowGroup(
                        packageName = pkg,
                        appName = AppGraph.inventory.labelOf(pkg) ?: pkg,
                        destinations = flows.map { flow ->
                            DestinationItem(
                                host = flow.host,
                                ip = flow.ip,
                                countryCode = flow.country,
                                flagged = flow.country != null && flow.country in flagged,
                                bytesLabel = formatBytes(flow.txBytes + flow.rxBytes),
                                lastSeenLabel = formatTime(flow.lastSeenMs),
                            )
                        }.sortedByDescending { it.flagged },
                    )
                }.sortedByDescending { it.flaggedCount }
                _state.update { it.copy(groups = groups) }

                // Live dashboard rows with threat classification.
                val rows = byApp.entries.map { (pkg, flows) ->
                    DashboardAppRow(
                        packageName = pkg,
                        appName = AppGraph.inventory.labelOf(pkg) ?: pkg,
                        destinations = flows.map { flow ->
                            dashboardDestination(flow, flagged, firewall)
                        }.sortedWith(
                            compareByDescending<DashboardDestination> { it.isAlert }
                                .thenByDescending { it.status == DestinationStatus.REVIEW },
                        ),
                    )
                }.sortedWith(
                    compareByDescending<DashboardAppRow> { it.alertCount }
                        .thenByDescending { it.reviewCount }
                        .thenBy { it.appName.lowercase() },
                )
                _dashboardRows.value = rows
                _dashboardStats.value = DashboardStats(
                    activeApps = rows.size,
                    connections = rows.sumOf { it.destinations.size },
                    // Threat = actually blocked only; Review =
                    // flagged-not-blocked awaiting a decision
                    // (Jit, 9 Dec 2026).
                    threatAlerts = rows.sumOf { it.threatCount },
                    reviewAlerts = rows.sumOf { it.reviewCount },
                )
                refreshCountryBlockData()
            }
    }

    private suspend fun dashboardDestination(
        flow: FlowRecord,
        flagged: Set<String>,
        firewall: com.appcontrol.pro.v2.vpnmode.FirewallPolicyProvider,
    ): DashboardDestination {
        val decision = firewall.decisionFor(flow.host, flow.ip)
        val status = when {
            decision == DestinationDecision.ALLOW -> DestinationStatus.ALLOWED_BY_USER
            // Per-app country exception: allowed by the user
            // for this app; never a Review.
            firewall.isAppCountryAllowed(flow.packageName, flow.country) ->
                DestinationStatus.ALLOWED_BY_USER
            flow.blocked || firewall.isBlockedDestination(flow.host, flow.ip) ->
                DestinationStatus.BLOCKED
            flow.threatMatch || offlineMatches(flow.host, flow.ip) ->
                DestinationStatus.THREAT_MATCH
            flow.country != null && flow.country in flagged -> DestinationStatus.REVIEW
            else -> DestinationStatus.NO_KNOWN_THREAT
        }
        return DashboardDestination(
            host = flow.host,
            ip = flow.ip,
            countryCode = flow.country,
            status = status,
            bytesLabel = formatBytes(flow.txBytes + flow.rxBytes),
            lastSeenLabel = formatTime(flow.lastSeenMs),
            viaTunnel = flow.viaTunnel,
            decision = decision,
        )
    }

    /** Offline-DB destination check, cached per destination. */
    private suspend fun offlineMatches(host: String?, ip: String): Boolean {
        val key = "${host ?: ""}|$ip"
        offlineMatchCache[key]?.let { return it }
        val matched = withContext(Dispatchers.IO) {
            runCatching {
                val request = JSONObject()
                    .put("host", host ?: JSONObject.NULL)
                    .put("ip", ip)
                    .toString()
                val reply = JSONObject(NativeBridge.nativeOfflineMatchDestination(request))
                reply.optBoolean("ok", false) &&
                    (reply.optJSONArray("matches")?.length() ?: 0) > 0
            }.getOrDefault(false)
        }
        if (offlineMatchCache.size >= MAX_MATCH_CACHE) offlineMatchCache.clear()
        offlineMatchCache[key] = matched
        return matched
    }

    private fun formatTime(ms: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ms))

    private fun formatBytes(bytes: Long): String = when {
        bytes >= 1_000_000_000 -> "%.1f GB".format(bytes / 1e9)
        bytes >= 1_000_000 -> "%.1f MB".format(bytes / 1e6)
        bytes >= 1_000 -> "%.1f KB".format(bytes / 1e3)
        else -> "$bytes B"
    }

    companion object {
        /** Live dashboard window: last 24 hours of destinations. */
        const val DASHBOARD_WINDOW_MS: Long = 24L * 3600 * 1000

        /** Blocked-country counts window: last 7 days. */
        const val COUNTRY_COUNT_WINDOW_MS: Long = 7L * 24 * 3600 * 1000
        const val MAX_MATCH_CACHE: Int = 4096
    }
}
