package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.selects.select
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
 * - Bounded probe/handshake/verification stages and a short batch of
 *   candidates before publishing Waiting; round backoff 2/5/10/20/30 s.
 *
 * Pure orchestration over [VpnConnector] + [IpVerifierPort] +
 * [QualityPort]; delay/clock injectable for unit tests.
 */
data class FailoverConfig(
    val attemptTimeoutMs: Long = 15_000L,
    val verifyTimeoutMs: Long = 5_500L,
    /** Pre-probe this many top candidates before each round's attempts. */
    val probeTopK: Int = 8,
    val probeConcurrency: Int = 8,
    val probeTimeoutMs: Long = 850L,
    val attemptsPerRound: Int = 3,
    val refreshTimeoutMs: Long = 8_000L,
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
        val triedThisSweep = mutableSetOf<String>()
        try {
            while (true) {
                if (servers.isEmpty()) {
                    val wait = backoffForRound(round)
                    onEvent(FailoverEvent.NoServersWaiting(country, round, wait))
                    servers = refresh(country, force = round > 0, refreshServers)
                    if (servers.isEmpty()) {
                        delayFn(wait)
                        round++
                    }
                    continue
                }

                val ranked = quality.rank(servers, clock())
                if (ranked.ready.isEmpty()) {
                    val until = ranked.coolingUntilMs ?: (clock() + backoffForRound(round))
                    val wait = (until - clock()).coerceIn(1_000L, MAX_COOLDOWN_WAIT_MS)
                    onEvent(FailoverEvent.CoolingDown(country, wait))
                    delayFn(wait)
                    servers = refresh(country, force = false, refreshServers).ifEmpty { servers }
                    continue
                }

                // Pre-probe top candidates so the first full attempt
                // usually succeeds (retries are the fallback, not the norm).
                val notTried = ranked.ready.filterNot { it.id in triedThisSweep }
                val eligible = notTried.ifEmpty {
                    triedThisSweep.clear()
                    ranked.ready
                }
                val ordered = probeAndOrder(country, eligible).take(config.attemptsPerRound.coerceAtLeast(1))

                var sessionDropped = false
                for ((index, server) in ordered.withIndex()) {
                    triedThisSweep += server.id
                    val attempt = index + 1
                    onEvent(
                        FailoverEvent.Trying(
                            server, attempt, ordered.size, round, reconnecting,
                            pingMs = lastProbeLatencies[server.id] ?: server.pingMs,
                        ),
                    )
                    if (tryAttempt(server, country, baselineIp, attempt, ordered.size)) {
                        sessionDropped = true
                        break
                    }
                }

                if (sessionDropped) {
                    reconnecting = true
                    round = 0
                    // Retry known candidates first rather than blocking on
                    // catalog I/O before trying another same-country tunnel.
                    continue
                }

                val wait = backoffForRound(round)
                onEvent(FailoverEvent.RoundBackoff(round, wait))
                delayFn(wait)
                round++
                if (servers.all { it.id in triedThisSweep } ||
                    quality.rank(servers, clock()).ready.none { it.id !in triedThisSweep }) {
                    // Refresh only when the locally available sweep is exhausted.
                    // A new server, or a server below the first batch, must not
                    // wait on a slow directory request or starve behind top ranks.
                    servers = refresh(country, force = true, refreshServers).ifEmpty { servers }
                    triedThisSweep.retainAll(servers.mapTo(mutableSetOf()) { it.id })
                }
            }
        } finally {
            withContext(NonCancellable) { connector.disconnect() }
        }
    }

    private suspend fun refresh(
        country: String,
        force: Boolean,
        refreshServers: suspend (Boolean) -> List<VpnServer>,
    ): List<VpnServer> = withTimeoutOrNull(config.refreshTimeoutMs) {
        try {
            filterCountry(refreshServers(force), country)
        } catch (err: CancellationException) {
            throw err
        } catch (_: Exception) {
            emptyList()
        }
    }.orEmpty()

    /** Probe the top candidates in parallel and re-order best-first. */
    private suspend fun probeAndOrder(country: String, ready: List<VpnServer>): List<VpnServer> {
        lastProbeLatencies = emptyMap()
        val activeProber = prober ?: return ready
        if (ready.isEmpty()) return ready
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

    /**
     * Try one candidate and own its full verified session. Returns true iff the
     * verified session subsequently dropped, false on failure before verification.
     */
    private suspend fun tryAttempt(
        server: VpnServer,
        country: String,
        baselineIp: String?,
        attempt: Int,
        total: Int,
    ): Boolean = coroutineScope {
        val outcome = withTimeoutOrNull(config.attemptTimeoutMs) {
            connector.connect(server)
        }
        if (outcome != ConnectOutcome.Established) {
            val reason = (outcome as? ConnectOutcome.Failed)?.reason ?: "timeout"
            quality.recordFailure(server, clock())
            onEvent(FailoverEvent.AttemptFailed(server, reason, attempt, total))
            connector.disconnect()
            return@coroutineScope false
        }

        // Observe transport loss while verification is in progress. Never
        // publish Connected for a session already known to have dropped.
        onEvent(FailoverEvent.Verifying(server, attempt, total))
        val ended = async(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { connector.awaitSessionEnd() }
        val verified = async {
            withTimeoutOrNull(config.verifyTimeoutMs) { ipVerifier.observe() }
                ?: IpObservation(null, null)
        }
        val observation = select<IpObservation?> {
            ended.onAwait { null }
            verified.onAwait { it }
        }
        if (observation == null || ended.isCompleted) {
            verified.cancel()
            quality.recordFailure(server, clock())
            onEvent(FailoverEvent.AttemptFailed(server, "transport-lost-before-verification", attempt, total))
            connector.disconnect()
            return@coroutineScope false
        }
        // Verify against the selected country, including blank-country imports.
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
            ended.cancel()
            connector.disconnect()
            return@coroutineScope false
        }
        coroutineContext.ensureActive()
        if (ended.isCompleted) {
            quality.recordFailure(server, clock())
            onEvent(FailoverEvent.AttemptFailed(server, "transport-lost-before-verification", attempt, total))
            connector.disconnect()
            return@coroutineScope false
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
        val dropReason = ended.await()
        quality.recordSessionEnd(server, clock() - since, dropped = true, clock())
        onEvent(FailoverEvent.SessionDropped(server, dropReason))
        connector.disconnect()
        true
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
