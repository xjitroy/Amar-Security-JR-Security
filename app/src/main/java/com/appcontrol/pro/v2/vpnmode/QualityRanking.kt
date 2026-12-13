package com.appcontrol.pro.v2.vpnmode

/**
 * Quality-first server ranking (Jit 7 Dec 2026 21:52 IST):
 * measured ping + advertised speed + persisted per-server
 * success/failure history. Servers that repeatedly fail are
 * deprioritized and skipped during a cooldown; servers that connect
 * well and stay stable rank first.
 *
 * All logic here is pure; persistence lives in [ServerQualityStore].
 */
data class ServerStats(
    val successes: Int = 0,
    val failures: Int = 0,
    val consecutiveFailures: Int = 0,
    val lastSuccessMs: Long = 0L,
    val lastFailureMs: Long = 0L,
    val cooldownUntilMs: Long = 0L,
    /** Total verified-connected time across sessions. */
    val totalSessionMs: Long = 0L,
    /** Sessions that dropped after a verified connect. */
    val drops: Int = 0,
    /** Country-verification failures (mislabeled / unverifiable exit). */
    val countryFailures: Int = 0,
) {
    val attempts: Int get() = successes + failures
    val successRate: Double get() = if (attempts == 0) 0.5 else successes.toDouble() / attempts
    val avgSessionMs: Long get() = if (successes == 0) 0L else totalSessionMs / successes
}

object QualityPolicy {

    /** Base cooldown after a failure; doubles per consecutive failure. */
    const val BASE_COOLDOWN_MS: Long = 30_000L
    const val MAX_COOLDOWN_MS: Long = 10 * 60_000L

    /** Mislabeled-country servers are distrusted for hours. */
    const val BAD_COUNTRY_COOLDOWN_MS: Long = 6 * 60 * 60_000L

    /** GeoIP-unknown exits: unverifiable, medium distrust. */
    const val GEO_UNKNOWN_COOLDOWN_MS: Long = 30 * 60_000L

    fun cooldownForFailure(consecutiveFailures: Int): Long {
        val shift = (consecutiveFailures - 1).coerceIn(0, 10)
        return (BASE_COOLDOWN_MS shl shift).coerceAtMost(MAX_COOLDOWN_MS)
    }

    fun recordFailure(stats: ServerStats, nowMs: Long): ServerStats {
        val consec = stats.consecutiveFailures + 1
        return stats.copy(
            failures = stats.failures + 1,
            consecutiveFailures = consec,
            lastFailureMs = nowMs,
            cooldownUntilMs = nowMs + cooldownForFailure(consec),
        )
    }

    fun recordCountryFailure(stats: ServerStats, verdict: VerificationVerdict, nowMs: Long): ServerStats {
        val cooldown = when (verdict) {
            VerificationVerdict.COUNTRY_MISMATCH -> BAD_COUNTRY_COOLDOWN_MS
            VerificationVerdict.GEO_UNKNOWN -> GEO_UNKNOWN_COOLDOWN_MS
            else -> cooldownForFailure(stats.consecutiveFailures + 1)
        }
        return stats.copy(
            failures = stats.failures + 1,
            consecutiveFailures = stats.consecutiveFailures + 1,
            countryFailures = stats.countryFailures + 1,
            lastFailureMs = nowMs,
            cooldownUntilMs = nowMs + cooldown,
        )
    }

    fun recordSuccess(stats: ServerStats, nowMs: Long): ServerStats = stats.copy(
        successes = stats.successes + 1,
        consecutiveFailures = 0,
        lastSuccessMs = nowMs,
        cooldownUntilMs = 0L,
    )

    fun recordSessionEnd(stats: ServerStats, durationMs: Long, dropped: Boolean): ServerStats =
        stats.copy(
            totalSessionMs = stats.totalSessionMs + durationMs.coerceAtLeast(0L),
            drops = stats.drops + if (dropped) 1 else 0,
        )

    fun isCoolingDown(stats: ServerStats?, nowMs: Long): Boolean =
        stats != null && stats.cooldownUntilMs > nowMs
}

data class RankedServers(
    /** Servers that may be tried now, best first. */
    val ready: List<VpnServer>,
    /** Earliest cooldown expiry among cooling servers, if any. */
    val coolingUntilMs: Long?,
)

object QualityRanking {

    /**
     * Rank [servers] best-first. Cooling-down servers are excluded from
     * [RankedServers.ready] while alternatives exist; the caller waits
     * for [RankedServers.coolingUntilMs] when nothing is ready (country
     * lock: waiting is correct, switching country never is).
     */
    fun rank(
        servers: List<VpnServer>,
        statsById: Map<String, ServerStats>,
        nowMs: Long,
    ): RankedServers {
        val (cooling, ready) = servers.partition { QualityPolicy.isCoolingDown(statsById[it.id], nowMs) }
        val sortedReady = ready.sortedWith(
            compareBy<VpnServer> { if (ProbeRanking.isPreferredPing(it.pingMs)) 0 else 1 }
                .thenByDescending { score(it, statsById[it.id], nowMs) }
                .thenBy { it.pingMs ?: Int.MAX_VALUE }
                .thenBy { it.hostName },
        )
        return RankedServers(
            ready = sortedReady,
            coolingUntilMs = cooling.minOfOrNull { statsById[it.id]?.cooldownUntilMs ?: nowMs },
        )
    }

    /**
     * Composite quality score (higher is better):
     * - ping: 0..40 pts (20 ms → ~39, 100 ms → 30, 300 ms → 10, unknown → 10)
     * - speed: 0..20 pts (log-scaled advertised throughput)
     * - history: 0..30 pts (success rate, weighted by evidence volume)
     * - stability: 0..10 pts (average verified session length, drop penalty)
     * - recency bonus: +5 when the server succeeded within the last day
     * - country-failure penalty: −15 per recorded country failure (cap −45)
     * - trust: known-operator (Riseup) +12, user-imported +6, volunteer 0 —
     *   at equal quality a known operator beats a volunteer relay
     * - UDP OpenVPN remotes +3 (lower latency than TCP relays)
     */
    fun score(server: VpnServer, stats: ServerStats?, nowMs: Long): Double {
        val pingScore = when (val ping = server.pingMs?.takeIf { it > 0 }) {
            null -> 10.0
            else -> (40.0 - (ping / 10.0)).coerceIn(0.0, 40.0)
        }
        val speedScore = if (server.speedBps <= 0) {
            5.0
        } else {
            (kotlin.math.log10(server.speedBps.toDouble()) - 6.0).coerceIn(0.0, 3.0) / 3.0 * 20.0
        }
        val trustBonus = when (server.trust) {
            TrustLabel.KNOWN_OPERATOR -> 12.0
            TrustLabel.USER_IMPORTED -> 6.0
            TrustLabel.VOLUNTEER -> 0.0
        }
        val udpBonus = if (server.protocol == TunnelProtocol.OPENVPN && server.endpointUdp) 3.0 else 0.0
        if (stats == null || stats.attempts == 0) {
            // No history: neutral history/stability so new servers get a
            // fair first chance ranked by ping+speed+trust.
            return pingScore + speedScore + 15.0 + 5.0 + trustBonus + udpBonus
        }
        val evidenceWeight = (stats.attempts / 5.0).coerceIn(0.0, 1.0)
        val historyScore = stats.successRate * 30.0 * evidenceWeight +
            15.0 * (1.0 - evidenceWeight)
        val stabilityScore = when {
            stats.successes == 0 -> 0.0
            else -> {
                val avgMinutes = stats.avgSessionMs / 60_000.0
                val base = (avgMinutes / 30.0).coerceIn(0.0, 1.0) * 10.0
                val dropPenalty = (stats.drops * 1.5).coerceAtMost(6.0)
                (base - dropPenalty).coerceIn(0.0, 10.0)
            }
        }
        val recencyBonus = if (stats.lastSuccessMs > 0 && nowMs - stats.lastSuccessMs < 86_400_000L) 5.0 else 0.0
        val countryPenalty = (stats.countryFailures * 15.0).coerceAtMost(45.0)
        return pingScore + speedScore + historyScore + stabilityScore + recencyBonus -
            countryPenalty + trustBonus + udpBonus
    }
}

/** Port used by the failover engine; backed by [ServerQualityStore]. */
interface QualityPort {
    fun rank(servers: List<VpnServer>, nowMs: Long): RankedServers

    /** Quality score with a locally measured ping substituted in. */
    fun scoreWithPing(server: VpnServer, measuredPingMs: Int?, nowMs: Long): Double

    fun recordFailure(server: VpnServer, nowMs: Long)
    fun recordCountryFailure(server: VpnServer, verdict: VerificationVerdict, nowMs: Long)
    fun recordSuccess(server: VpnServer, nowMs: Long)
    fun recordSessionEnd(server: VpnServer, durationMs: Long, dropped: Boolean, nowMs: Long)
}

/** Pure encode/decode for the persisted stats map (pipe-delimited lines). */
object ServerStatsCodec {

    fun encode(statsById: Map<String, ServerStats>): String =
        statsById.entries.sortedBy { it.key }.joinToString("\n") { (id, s) ->
            listOf(
                id.replace("|", "_").replace("\n", "_"),
                s.successes, s.failures, s.consecutiveFailures,
                s.lastSuccessMs, s.lastFailureMs, s.cooldownUntilMs,
                s.totalSessionMs, s.drops, s.countryFailures,
            ).joinToString("|")
        }

    fun decode(text: String): Map<String, ServerStats> {
        if (text.isBlank()) return emptyMap()
        val out = HashMap<String, ServerStats>()
        for (line in text.lineSequence()) {
            val parts = line.split("|")
            if (parts.size != 10) continue
            val nums = parts.drop(1).map { it.toLongOrNull() ?: continue }
            out[parts[0]] = ServerStats(
                successes = nums[0].toInt(),
                failures = nums[1].toInt(),
                consecutiveFailures = nums[2].toInt(),
                lastSuccessMs = nums[3],
                lastFailureMs = nums[4],
                cooldownUntilMs = nums[5],
                totalSessionMs = nums[6],
                drops = nums[7].toInt(),
                countryFailures = nums[8].toInt(),
            )
        }
        return out
    }
}
