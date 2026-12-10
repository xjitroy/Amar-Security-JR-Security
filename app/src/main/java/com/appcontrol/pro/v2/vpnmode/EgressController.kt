package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.appcontrol.pro.network.LocalVpnService
import com.appcontrol.pro.v2.network.TrackingController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Persisted egress desire. [active] distinguishes "country selected
 * but VPN stopped" from "country locked and connecting" so a service
 * restart (START_STICKY) resumes only a live lock — never a stopped
 * one, and never anything after a phone restart (no boot start).
 */
object DesiredEgress {
    const val PREFS_NAME: String = "vpnmode_desired"
    const val KEY_ACTIVE: String = "active"
    const val KEY_COUNTRY: String = "country"

    fun save(context: Context, selection: EgressSelection, active: Boolean) {
        val prefs = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit()
            .putBoolean(KEY_ACTIVE, active && selection is EgressSelection.Country)
            .putString(KEY_COUNTRY, (selection as? EgressSelection.Country)?.countryCode ?: "")
            .apply()
    }

    /** The locked country to resume, or null for monitoring-only. */
    fun activeCountry(context: Context): String? {
        val prefs = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(KEY_ACTIVE, false)) return null
        return prefs.getString(KEY_COUNTRY, "")?.takeIf { it.length == 2 }
    }

    /** Last selected country (even when stopped), for UI restore. */
    fun selectedCountry(context: Context): String? {
        val prefs = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_COUNTRY, "")?.takeIf { it.length == 2 }
    }
}

/**
 * AppGraph-level egress controller (replaces the old XOR
 * VpnModeController). Owns the merged free-server pool state and the
 * user's egress selection; the country-locked failover loop itself
 * lives in [LocalVpnService] (service-owned, background-safe) and is
 * only observed here via [LocalVpnService.egressState].
 *
 * Connect flow is 100% in-app automatic: the app fetches VPN Gate +
 * Riseup itself, probes, connects and GeoIP-verifies. No website, no
 * account, no manual config step exists anywhere in this flow; the
 * optional config import is a silent extra that never blocks it.
 */
class EgressController(
    context: Context,
    private val tracking: TrackingController,
) {
    private val appContext: Context = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pool = PoolRepository(appContext)

    /** Destination firewall (shared with TrackingController). */
    val firewallPolicy: FirewallPolicyProvider get() = tracking.firewallPolicy

    sealed interface StartResult {
        data object Started : StartResult
        data class NeedsConsent(val intent: Intent) : StartResult
        data class Failed(val message: String) : StartResult
    }

    private val _state = MutableStateFlow(EgressUiState())
    val state: StateFlow<EgressUiState> = _state.asStateFlow()

    init {
        val restored = DesiredEgress.selectedCountry(appContext)
        _state.update {
            it.copy(
                selection = restored?.let { code -> EgressSelection.Country(code) }
                    ?: EgressSelection.Direct,
                tunnelCoreAvailable = OpenVpnNative.available && TunnelNative.available,
            )
        }
        applyPool(pool.loadCached(), loading = false)
        scope.launch {
            LocalVpnService.egressState.collect { session ->
                _state.update { it.copy(session = session) }
            }
        }
        refreshPoolAsync(force = false)
    }

    /** System VPN-consent intent, or null when already granted. */
    fun prepareConsentIntent(): Intent? = VpnService.prepare(appContext)

    /** Monitoring-only egress: stop any tunnel, keep inspection on. */
    fun selectDirect() {
        DesiredEgress.save(appContext, EgressSelection.Direct, active = false)
        _state.update { it.copy(selection = EgressSelection.Direct) }
        sendServiceAction(LocalVpnService.ACTION_EGRESS_DIRECT)
    }

    /**
     * Select [code] as the locked country and connect. Tapping a
     * nearest-country suggestion calls this too — the tap is Jit's
     * permission to move the lock. Without a tap, the lock never
     * moves and nothing connects elsewhere.
     */
    fun selectCountry(code: String): StartResult {
        val country = code.uppercase()
        _state.update { it.copy(selection = EgressSelection.Country(country)) }
        return connect()
    }

    /**
     * Start the country-locked connection for the current selection.
     * Starts monitoring first when needed (one unified service), then
     * asks the service to run the failover loop in the background.
     */
    fun connect(): StartResult {
        val selection = _state.value.selection
        val country = (selection as? EgressSelection.Country)?.countryCode
            ?: return StartResult.Failed("No country selected")
        prepareConsentIntent()?.let { return StartResult.NeedsConsent(it) }
        DesiredEgress.save(appContext, selection, active = true)
        // Monitoring must be on for egress to exist; starting it also
        // registers the service listener. The service resumes the
        // persisted lock as soon as the engine is established.
        when (val trackingResult = tracking.start()) {
            is TrackingController.StartResult.NeedsConsent ->
                return StartResult.NeedsConsent(trackingResult.intent)
            is TrackingController.StartResult.Failed ->
                return StartResult.Failed(trackingResult.message)
            is TrackingController.StartResult.Started -> Unit
        }
        val intent = Intent(appContext, LocalVpnService::class.java)
            .setAction(LocalVpnService.ACTION_SET_EGRESS)
            .putExtra(LocalVpnService.EXTRA_COUNTRY, country)
        val sent = runCatching {
            ContextCompat.startForegroundService(appContext, intent)
        }
        if (sent.isFailure) {
            android.util.Log.w(
                "EgressController", "VPN service start failed",
                sent.exceptionOrNull(),
            )
            return StartResult.Failed("Could not start the VPN service")
        }
        return StartResult.Started
    }

    /**
     * Stop the Global VPN tunnel/retry. Monitoring keeps running;
     * the country stays selected (inactive) so Connect can resume it.
     */
    fun stopVpn() {
        val selection = _state.value.selection
        DesiredEgress.save(appContext, selection, active = false)
        sendServiceAction(LocalVpnService.ACTION_STOP_VPN)
    }

    fun setSearchQuery(query: String) {
        _state.update { it.copy(searchQuery = query) }
    }

    fun refreshPoolAsync(force: Boolean) {
        scope.launch { refreshPool(force) }
    }

    suspend fun refreshPool(force: Boolean) {
        _state.update { it.copy(poolLoading = true) }
        val result = runCatching { pool.refresh(force) }.getOrNull()
        if (result == null) {
            _state.update { it.copy(poolLoading = false) }
            return
        }
        applyPool(result, loading = false)
    }

    /** Optional config import (silent extra; never required). */
    fun importConfig(name: String, text: String) {
        val error = pool.importConfig(name, text)
        _state.update { it.copy(importError = error) }
        if (error == null) {
            applyPool(pool.loadCached(), loading = false)
        }
    }

    fun removeImport(id: String) {
        pool.removeImport(id)
        applyPool(pool.loadCached(), loading = false)
    }

    fun importedConfigs(): List<Pair<String, String>> = pool.importedNames()

    /** Nearest-country suggestions for a zero-server selection. */
    fun suggestionsFor(code: String): List<NearestCountries.Suggestion> =
        NearestCountries.suggest(code, _state.value.countries)

    private fun applyPool(result: PoolRepository.PoolResult, loading: Boolean) {
        _state.update {
            it.copy(
                countries = PoolRepository.countriesOf(result.servers),
                poolLoading = loading,
                poolFetchedAtMs = result.fetchedAtMs,
                poolFromCache = result.fromCache,
                poolHttpFallback = result.httpFallback,
                poolError = result.error,
                vpnGateCount = result.vpnGateCount,
                riseupCount = result.riseupCount,
                importedCount = result.importedCount,
            )
        }
    }

    private fun sendServiceAction(action: String) {
        if (!LocalVpnService.isRunning) return
        runCatching {
            appContext.startService(
                Intent(appContext, LocalVpnService::class.java).setAction(action),
            )
        }
    }
}
