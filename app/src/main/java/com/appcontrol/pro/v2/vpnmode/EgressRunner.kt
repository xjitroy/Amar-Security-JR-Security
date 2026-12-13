package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Service-owned country-locked egress loop (Jit 7 Dec 2026 21:53 +
 * 22:04 IST): LocalVpnService creates and owns this runner; the
 * ViewModel only observes [state]. Screen-off, other-app use and UI
 * teardown never touch the loop — only [stop] (notification Stop VPN
 * / UI Stop / switching egress to Direct) ends it. Inspection keeps
 * running in every state; this loop only manages the tunnel egress.
 *
 * Wrong-country verification failures fire the SECURITY ALERT hook
 * ([VpnSecurityEvents]) while failover continues to the next server
 * in the locked country.
 */
class EgressRunner(
    private val connector: VpnConnector,
    private val ipVerifier: IpVerifierPort,
    private val quality: QualityPort,
    private val prober: ServerProber?,
    private val scope: CoroutineScope,
    private val baselineProvider: suspend () -> String?,
    private val refreshServers: suspend (force: Boolean) -> List<VpnServer>,
    private val countryNameOf: (String) -> String,
    private val delayFn: suspend (Long) -> Unit = { delay(it) },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val statsIntervalMs: Long = 2_000L,
) {
    private val _state = MutableStateFlow<VpnSessionState>(VpnSessionState.Idle)
    val state: StateFlow<VpnSessionState> = _state.asStateFlow()

    @Volatile
    private var engineJob: Job? = null
    private var statsJob: Job? = null
    private var transitionJob: Job? = null
    private var generation = 0L

    @Volatile
    private var activeCountry: String? = null

    val isRunning: Boolean get() = engineJob?.isActive == true

    val currentCountry: String? get() = activeCountry

    /**
     * Start (or restart) country-locked failover for [countryCode].
     * Returns immediately; progress is published on [state].
     */
    @Synchronized
    fun start(countryCode: String, initialServers: List<VpnServer>) {
        val previous = cancelCurrent()
        val justStarted = generation
        val country = countryCode.uppercase()
        activeCountry = country
        VpnSecurityEvents.onSelectionChanged()
        val countryName = countryNameOf(country)
        _state.value = VpnSessionState.Connecting(
            countryCode = country,
            countryName = countryName,
            serverHost = "",
            attempt = 0,
            total = FailoverEngine.filterCountry(initialServers, country).size,
            round = 0,
        )
        val engine = FailoverEngine(
            connector = connector,
            ipVerifier = ipVerifier,
            quality = quality,
            prober = prober,
            delayFn = delayFn,
            clock = clock,
        ) { event ->
            synchronized(this) {
                if (generation == justStarted) onEvent(country, countryName, event)
            }
        }
        val job = scope.launch(start = CoroutineStart.LAZY) {
            previous?.join()
            val baseline = withTimeoutOrNull(BASELINE_BUDGET_MS) {
                try {
                    baselineProvider()
                } catch (err: CancellationException) {
                    throw err
                } catch (_: Exception) {
                    null
                }
            }
            coroutineContext.ensureActive()
            try {
                engine.run(country, initialServers, baseline, refreshServers)
            } catch (err: CancellationException) {
                throw err
            } catch (err: Exception) {
                android.util.Log.w("EgressRunner", "VPN engine failed", err)
                synchronized(this@EgressRunner) {
                    if (generation == justStarted) _state.value = VpnSessionState.Failed("VPN engine error")
                }
            }
        }
        engineJob = job
        job.start()
    }

    /** Stop VPN egress: end the loop, tear down the tunnel, go Idle. */
    @Synchronized
    fun stop() {
        cancelCurrent()
        activeCountry = null
        VpnSecurityEvents.onSelectionChanged()
        _state.value = VpnSessionState.Idle
    }

    /** Chain teardown so a cancelled replacement cannot leapfrog its predecessor. */
    private fun cancelCurrent(): Job? {
        generation++
        statsJob?.cancel()
        statsJob = null
        val current = engineJob
        engineJob = null
        if (current == null) return transitionJob
        val predecessor = transitionJob
        current.cancel()
        return scope.launch {
            predecessor?.join()
            current.join() // The engine owns teardown in finally.
        }.also { transitionJob = it }
    }

    private companion object {
        const val BASELINE_BUDGET_MS = 1_200L
    }

    private fun onEvent(country: String, countryName: String, event: FailoverEvent) {
        when (event) {
            is FailoverEvent.Probing -> {
                _state.value = VpnSessionState.Connecting(
                    countryCode = country,
                    countryName = countryName,
                    serverHost = "",
                    attempt = 0,
                    total = event.candidates,
                    round = 0,
                )
            }
            is FailoverEvent.Trying -> {
                _state.value = if (event.reconnecting) {
                    VpnSessionState.Reconnecting(
                        countryCode = country,
                        countryName = countryName,
                        attempt = event.attempt,
                        total = event.total,
                        round = event.round,
                    )
                } else {
                    VpnSessionState.Connecting(
                        countryCode = country,
                        countryName = countryName,
                        serverHost = event.server.hostName,
                        attempt = event.attempt,
                        total = event.total,
                        round = event.round,
                        bestPingMs = event.pingMs,
                    )
                }
            }
            is FailoverEvent.Verifying -> {
                _state.value = VpnSessionState.Verifying(
                    countryCode = country,
                    countryName = countryName,
                    serverHost = event.server.hostName,
                    attempt = event.attempt,
                    total = event.total,
                )
            }
            is FailoverEvent.Connected -> {
                VpnSecurityEvents.onVerified()
                _state.value = VpnSessionState.Connected(
                    countryCode = country,
                    countryName = countryName,
                    serverHost = event.server.hostName,
                    publicIp = event.publicIp,
                    verifiedCountry = event.verifiedCountry,
                    sinceMs = event.sinceMs,
                    txBytes = 0L,
                    rxBytes = 0L,
                    source = event.server.source,
                    pingMs = event.pingMs,
                )
                startStatsTicker()
            }
            is FailoverEvent.AttemptFailed -> {
                // Wrong-country / unknown-country verification failure:
                // SECURITY ALERT (deduped per episode) + failover to the
                // next server in the locked country continues.
                event.verdict?.let { verdict ->
                    VpnSecurityEvents.reportVerificationFailure(
                        verdict = verdict,
                        selectedCountryCode = country,
                        selectedCountryName = countryName,
                        detectedCountryCode = event.detectedCountry,
                        publicIp = event.publicIp,
                        serverHost = event.server.hostName,
                    )
                }
                // Next Trying event follows immediately; keep the
                // current Connecting display.
            }
            is FailoverEvent.SessionDropped -> {
                statsJob?.cancel()
                statsJob = null
                _state.value = VpnSessionState.Reconnecting(
                    countryCode = country,
                    countryName = countryName,
                    attempt = 0,
                    total = 0,
                    round = 0,
                )
            }
            is FailoverEvent.RoundBackoff -> {
                _state.value = VpnSessionState.Waiting(
                    countryCode = country,
                    countryName = countryName,
                    reason = WaitingReason.ROUND_BACKOFF,
                    retryInMs = event.waitMs,
                    round = event.round,
                )
            }
            is FailoverEvent.NoServersWaiting -> {
                _state.value = VpnSessionState.Waiting(
                    countryCode = country,
                    countryName = countryName,
                    reason = WaitingReason.NO_SERVERS,
                    retryInMs = event.waitMs,
                    round = event.round,
                )
            }
            is FailoverEvent.CoolingDown -> {
                _state.value = VpnSessionState.Waiting(
                    countryCode = country,
                    countryName = countryName,
                    reason = WaitingReason.ALL_COOLING_DOWN,
                    retryInMs = event.waitMs,
                    round = 0,
                )
            }
        }
    }

    private fun startStatsTicker() {
        statsJob?.cancel()
        val sessionGeneration = generation
        statsJob = scope.launch {
            while (true) {
                delayFn(statsIntervalMs)
                val observed = _state.value as? VpnSessionState.Connected ?: continue
                val counters = try {
                    connector.stats()
                } catch (err: CancellationException) {
                    throw err
                } catch (_: Exception) {
                    null
                } ?: continue
                synchronized(this@EgressRunner) {
                    if (generation == sessionGeneration) {
                        _state.compareAndSet(observed, observed.copy(
                            txBytes = counters.txBytes,
                            rxBytes = counters.rxBytes,
                        ))
                    }
                }
            }
        }
    }
}

/** Strings the notification mapper needs (Android impl reads resources). */
interface VpnNotificationStrings {
    fun titleLocked(countryName: String): String
    fun probing(countryName: String): String
    fun trying(attempt: Int, total: Int, serverHost: String): String
    fun verifying(serverHost: String): String
    fun connected(countryName: String, publicIp: String): String
    fun reconnecting(attempt: Int, total: Int): String
    fun searching(countryName: String): String
    fun searchingWithSuggestions(countryName: String): String
    fun waitingCooldown(countryName: String, seconds: Long): String
    fun waitingBackoff(seconds: Long): String
    fun failed(message: String): String
}

data class VpnNotificationContent(
    val title: String,
    val text: String,
    val showStopVpn: Boolean,
)

/**
 * Maps egress session state to the persistent foreground-service
 * notification line: country locked + live attempt (x/N), verified
 * country/IP when connected, honest "searching" text while a
 * zero-server country is being searched (never claims connected).
 * Pure — unit-tested.
 */
object VpnNotificationMapper {

    fun map(
        state: VpnSessionState,
        strings: VpnNotificationStrings,
        suggestionsAvailable: Boolean = false,
    ): VpnNotificationContent? = when (state) {
        VpnSessionState.Idle -> null
        is VpnSessionState.Connecting -> VpnNotificationContent(
            title = strings.titleLocked(state.countryName),
            text = if (state.attempt == 0) {
                strings.probing(state.countryName)
            } else {
                strings.trying(state.attempt, state.total, state.serverHost)
            },
            showStopVpn = true,
        )
        is VpnSessionState.Verifying -> VpnNotificationContent(
            title = strings.titleLocked(state.countryName),
            text = strings.verifying(state.serverHost),
            showStopVpn = true,
        )
        is VpnSessionState.Connected -> VpnNotificationContent(
            title = strings.titleLocked(state.countryName),
            text = strings.connected(state.countryName, state.publicIp),
            showStopVpn = true,
        )
        is VpnSessionState.Reconnecting -> VpnNotificationContent(
            title = strings.titleLocked(state.countryName),
            text = strings.reconnecting(state.attempt, state.total),
            showStopVpn = true,
        )
        is VpnSessionState.Waiting -> VpnNotificationContent(
            title = strings.titleLocked(state.countryName),
            text = when (state.reason) {
                WaitingReason.NO_SERVERS -> if (suggestionsAvailable) {
                    strings.searchingWithSuggestions(state.countryName)
                } else {
                    strings.searching(state.countryName)
                }
                WaitingReason.ALL_COOLING_DOWN ->
                    strings.waitingCooldown(state.countryName, state.retryInMs / 1000)
                WaitingReason.ROUND_BACKOFF -> strings.waitingBackoff(state.retryInMs / 1000)
            },
            showStopVpn = true,
        )
        is VpnSessionState.Failed -> VpnNotificationContent(
            title = strings.failed(state.message),
            text = state.message,
            showStopVpn = false,
        )
    }
}
