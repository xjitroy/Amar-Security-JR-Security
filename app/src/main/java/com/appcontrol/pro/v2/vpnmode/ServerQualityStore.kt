package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import android.content.SharedPreferences

/**
 * Persisted per-server quality history (successes, failures, cooldowns,
 * session durations, drops) backing [QualityPort]. Survives process
 * death and reboot so ranking improves across sessions. Stored in a
 * dedicated SharedPreferences file via [ServerStatsCodec].
 */
class ServerQualityStore(context: Context) : QualityPort {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Volatile
    private var cache: Map<String, ServerStats> =
        ServerStatsCodec.decode(prefs.getString(KEY_STATS, "") ?: "")

    override fun rank(servers: List<VpnServer>, nowMs: Long): RankedServers =
        QualityRanking.rank(servers, cache, nowMs)

    override fun scoreWithPing(server: VpnServer, measuredPingMs: Int?, nowMs: Long): Double =
        QualityRanking.score(
            server.copy(pingMs = measuredPingMs ?: server.pingMs),
            cache[server.id],
            nowMs,
        )

    override fun recordFailure(server: VpnServer, nowMs: Long) {
        update(server) { QualityPolicy.recordFailure(it, nowMs) }
    }

    override fun recordCountryFailure(server: VpnServer, verdict: VerificationVerdict, nowMs: Long) {
        update(server) { QualityPolicy.recordCountryFailure(it, verdict, nowMs) }
    }

    override fun recordSuccess(server: VpnServer, nowMs: Long) {
        update(server) { QualityPolicy.recordSuccess(it, nowMs) }
    }

    override fun recordSessionEnd(server: VpnServer, durationMs: Long, dropped: Boolean, nowMs: Long) {
        update(server) { QualityPolicy.recordSessionEnd(it, durationMs, dropped) }
    }

    fun statsOf(server: VpnServer): ServerStats? = cache[server.id]

    @Synchronized
    private fun update(server: VpnServer, transform: (ServerStats) -> ServerStats) {
        val next = cache.toMutableMap()
        next[server.id] = transform(next[server.id] ?: ServerStats())
        // Bound growth: VPN Gate hostnames rotate; keep the most recent
        // entries by last activity.
        val bounded = if (next.size > MAX_ENTRIES) {
            next.entries
                .sortedByDescending { maxOf(it.value.lastSuccessMs, it.value.lastFailureMs) }
                .take(MAX_ENTRIES)
                .associate { it.key to it.value }
        } else {
            next
        }
        cache = bounded
        prefs.edit().putString(KEY_STATS, ServerStatsCodec.encode(bounded)).apply()
    }

    companion object {
        const val PREFS_NAME: String = "vpnmode_quality"
        const val KEY_STATS: String = "server_stats_v1"
        const val MAX_ENTRIES: Int = 600
    }
}
