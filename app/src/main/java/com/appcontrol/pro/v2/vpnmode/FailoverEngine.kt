package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Country-locked automatic failover (Jit 7 Dec 2026 21:36 + 21:52 IST):
 *
 * - COUNTRY LOCK (absolute): attempts only ever use servers whose
 *   country equals the selected country — enforced by filtering at
 *   engine entry and after every refresh. When the country's list is
 *   exhausted or empty, the engine refreshes the server list, re-ranks
 *   by quality, and keeps retrying the SAME country indefinitely
 *   (backoff between rounds) until connected or the user taps Stop.
 *   It never switches country, on initial connect or after a drop.
 * - QUALITY-FIRST: within the country, [QualityPort] ranks by ping,
 *   speed and persisted success/failure history; cooling-down servers
 *   are skipped until their cooldown expires (waiting, never leaving
 *   the country, when every server is cooling).
 * - COUNTRY VERIFICATION: "Connected" is emitted only after IP
 *   verification passes ([IpVerification]: GeoIP must confirm the
 *   selected country). Mismatch/unknown → disconnect, mark the server
 *   bad, try the next server in the same country.
 * - Per-server attempt timeout ~15 s; round backoff 2/5/10/20/30 s.
 *
 * Pure orchestration over [VpnConnector] + [IpVerifierPort] +
 * [QualityPort]; delay/clock injectable for unit tests.
 */
data class FailoverConfig(
    val attemptTimeoutMs: Long = 15_000L,
    val verifyTimeoutMs: Long = 20_000L,
    /** Pre-probe this many top candidates before each round's attempts. */
    val probeTopK: Int = 8,
    val probeConcurrency: Int = 5,
    val probeTimeoutMs: Long = 3_000L,
)

sealed interface FailoverEvent {
    data class Trying(
        val server: VpnServer,
        val attempt: Int,
        val total: Int,
        val round: Int,
        val reconnecting: Boolean,
        /** Measured probe ping of this server (null = not probed). */
        val pingMs: Int? = null,
    ) : FailoverEvent

    data class Verifying(
        val server: VpnServer,
        val attempt: Int,
        val total: Int,
    ) : FailoverEvent

    data class Connected(
        val server: VpnServer,
        val publicIp: String,
        val verifiedCountry: String,
        val sinceMs: Long,
        /** Measured ping of the chosen server (probe or advertised). */
        val pingMs: Int? = null,
    ) : FailoverEvent

    data class AttemptFailed(
        val server: VpnServer,
        val reason: String,
        val attempt: Int,
        val total: Int,
        /** Verification verdict when the failure was a verify failure. */
        val verdict: VerificationVerdict? = null,
        /** GeoIP-detected exit country on verification failure. */
        val detectedCountry: String? = null,
        /** Observed exit IP on verification failure. */
        val publicIp: String? = null,
    ) : FailoverEvent

    data class SessionDropped(val server: VpnServer, val reason: String) : FailoverEvent

    data class RoundBackoff(val round: Int, val waitMs: Long) : FailoverEvent

    /** The selected country currently has no servers in the source list. */
    data class NoServersWaiting(val countryCode: String, val round: Int, val waitMs: Long) : FailoverEvent

    /** Every server in the country is in failure cooldown; waiting. */
    data class CoolingDown(val countryCode: String, val waitMs: Long) : FailoverEvent

    /** Pre-probing top candidates for reachability/latency. */
    data class Probing(val countryCode: String, val candidates: Int) : FailoverEvent
}

class FailoverEngine(
    private val connector: VpnConnector,
    private val ipVerifier: IpVerifierPort,
    private val quality: QualityPort,
    private val prober: ServerProber? = null,
    private val config: FailoverConfig = FailoverConfig(),
    private val delayFn: suspend (Long) -> Unit = { delay(it) },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val onEvent: (FailoverEvent) -> Unit,
) {

    /** Measured probe latencies from the latest probing round. */
    @Volatile
    private var lastProbeLatencies: Map<String, Int?> = emptyMap()

    /**
     * Run country-locked failover for [countryCode] until the calling
     * coroutine is cancelled (user Stop). [refreshServers] must return
     * the freshest known server list (any countries — the engine
     * filters to [countryCode] itself). [baselineIp] is the public IP
     * observed before connecting (null when unavailable).
     */
    suspend fun run(
        countryCode: String,
        initialServers: List<VpnServer>,
        baselineIp: String?,
        refreshServers: suspend (force: Boolean) -> List<VpnServer>,
    ) {
        val country = countryCode.uppercase()
        var servers = filterCountry(initialServers, country)
        var round = 0
        var reconnecting = false
        try {
            while (true) {
                if (servers.isEmpty()) {
                    val wait = backoffForRound(round)
                    onEvent(FailoverEvent.NoServersWaiting(country, round, wait))
                    delayFn(wait)
                    round++
                    servers = filterCountry(
                        runCatching { refreshServers(round >= 1) }.getOrDefault(emptyList()),
                        country,
                    )
                    continue
                }

                val ranked = quality.rank(servers, clock())
                if (ranked.ready.isEmpty()) {
                    val until = ranked.coolingUntilMs ?: (clock() + backoffForRound(round))
                    val wait = (until - clock()).coerceIn(1_000L, MAX_COOLDOWN_WAIT_MS)
                    onEvent(FailoverEvent.CoolingDown(country, wait))
                    delayFn(wait)
                    continue
                }

                // Pre-probe top candidates so the first full attempt
                // usually succeeds (retries are the fallback, not the norm).
                val ordered = probeAndOrder(country, ranked.ready)

                var connectedServer: VpnServer? = null
                var connectedSinceMs = 0L
                for ((index, server) in ordered.withIndex()) {
                    val attempt = index + 1
                    onEvent(
                        FailoverEvent.Trying(
                            server, attempt, ordered.size, round, reconnecting,
                            pingMs = lastProbeLatencies[server.id] ?: server.pingMs,
                        ),
                    )
                    val since = tryAttempt(server, country, baselineIp, attempt, ordered.size)
                    if (since != null) {
                        connectedServer = server
                        connectedSinceMs = since
                        break
                    }
                }

                if (connectedServer != null) {
                    val dropReason = connector.awaitSessionEnd()
                    val duration = clock() - connectedSinceMs
                    quality.recordSessionEnd(connectedServer, duration, dropped = true, clock())
                    onEvent(FailoverEvent.SessionDropped(connectedServer, dropReason))
                    withContext(NonCancellable) { runCatching { connector.disconnect() } }
                    reconnecting = true
                    round = 0
                    // Fresh list + fresh ranking for the reconnect, same country.
                    servers = filterCountry(
                        runCatching { refreshServers(true) }.getOrDefault(servers),
                        country,
                    ).ifEmpty { servers }
                    continue
                }

                val wait = backoffForRound(round)
                onEvent(FailoverEvent.RoundBackoff(round, wait))
                delayFn(wait)
                round++
                // A full round failed: force-refresh the server list
                // (stale entries pruned, new servers appear) before
                // the next round (Jit, 8 Dec 00:39).
                servers = filterCountry(
                    runCatching { refreshServers(true) }.getOrDefault(servers),
                    country,
                ).ifEmpty { servers }
            }
        } catch (e: CancellationException) {
            withContext(NonCancellable) { runCatching { connector.disconnect() } }
            throw e
        }
    }

    /** Probe the top candidates in parallel and re-order best-first. */
    private suspend fun probeAndOrder(country: String, ready: List<VpnServer>): List<VpnServer> {
        val activeProber = prober ?: return ready
        if (ready.size <= 1) return ready
        val candidates = ready.take(config.probeTopK)
        onEvent(FailoverEvent.Probing(country, candidates.size))
        val results = ProbeRanking.probeAll(
            candidates = candidates,
            prober = activeProber,
            concurrency = config.probeConcurrency,
            timeoutMs = config.probeTimeoutMs,
        )
        lastProbeLatencies = results.mapValues { it.value.latencyMs }
        val now = clock()
        return ProbeRanking.order(ready, results) { server, measured ->
            quality.scoreWithPing(server, measured, now)
        }
    }

    /** One connect+verify attempt. Returns connect time when verified. */
    private suspend fun tryAttempt(
        server: VpnServer,
        country: String,
        baselineIp: String?,
        attempt: Int,
        total: Int,
    ): Long? {
        val outcome = withTimeoutOrNull(config.attemptTimeoutMs) {
            connector.connect(server)
        }
        when (outcome) {
            null -> {
                quality.recordFailure(server, clock())
                onEvent(FailoverEvent.AttemptFailed(server, "timeout", attempt, total))
                runCatching { connector.disconnect() }
                return null
            }
            is ConnectOutcome.Failed -> {
                quality.recordFailure(server, clock())
                onEvent(FailoverEvent.AttemptFailed(server, outcome.reason, attempt, total))
                runCatching { connector.disconnect() }
                return null
            }
            ConnectOutcome.Established -> Unit
        }

        onEvent(FailoverEvent.Verifying(server, attempt, total))
        val observation = withTimeoutOrNull(config.verifyTimeoutMs) {
            ipVerifier.observe()
        } ?: IpObservation(null, null)
        // Verify against the SELECTED (locked) country — for normal
        // servers this equals server.countryShort; for blank-country
        // imports it is what enforces the lock (discover + gate).
        val verdict = IpVerification.evaluate(country, baselineIp, observation)
        if (!IpVerification.isSuccess(verdict)) {
            when (verdict) {
                VerificationVerdict.COUNTRY_MISMATCH, VerificationVerdict.GEO_UNKNOWN ->
                    quality.recordCountryFailure(server, verdict, clock())
                else -> quality.recordFailure(server, clock())
            }
            onEvent(
                FailoverEvent.AttemptFailed(
                    server = server,
                    reason = "verify:$verdict",
                    attempt = attempt,
                    total = total,
                    verdict = verdict,
                    detectedCountry = observation.geoCountry?.uppercase(),
                    publicIp = observation.ip,
                ),
            )
            runCatching { connector.disconnect() }
            return null
        }
        val since = clock()
        quality.recordSuccess(server, since)
        onEvent(
            FailoverEvent.Connected(
                server = server,
                publicIp = observation.ip ?: "",
                verifiedCountry = observation.geoCountry?.uppercase() ?: country,
                sinceMs = since,
                pingMs = lastProbeLatencies[server.id] ?: server.pingMs,
            ),
        )
        return since
    }

    companion object {
        /**
         * Country lock enforcement: only the selected country
         * survives. Blank-country servers (user imports whose country
         * could not be inferred) are candidates for the selected
         * country only in the sense that verification then gates
         * them: Connected requires GeoIP == selected country, so a
         * blank-country import can never produce a wrong-country
         * connection.
         */
        fun filterCountry(servers: List<VpnServer>, countryCode: String): List<VpnServer> =
            servers.filter {
                it.countryShort.equals(countryCode, ignoreCase = true) ||
                    it.countryShort.isBlank()
            }

        /** 2 s / 5 s / 10 s / 20 s / 30 s (cap) between failover rounds. */
        fun backoffForRound(round: Int): Long = when {
            round <= 0 -> 2_000L
            round == 1 -> 5_000L
            round == 2 -> 10_000L
            round == 3 -> 20_000L
            else -> 30_000L
        }

        /** Never sleep longer than this waiting out cooldowns (re-rank sooner). */
        const val MAX_COOLDOWN_WAIT_MS: Long = 30_000L
    }
}
