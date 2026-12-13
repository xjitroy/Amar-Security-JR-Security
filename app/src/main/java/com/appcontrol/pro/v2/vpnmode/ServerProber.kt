package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Pre-connect probing (Jit 7 Dec 2026 21:53 IST): candidate servers are
 * probed for reachability + latency BEFORE full connect attempts, in
 * parallel with bounded concurrency, so the first real attempt usually
 * succeeds and retries stay the fallback, not the norm.
 *
 * Probe kinds (chosen from the profile's remote):
 * - UDP OpenVPN: an OpenVPN hard-reset ping (P_CONTROL_HARD_RESET_CLIENT_V2)
 *   — the server answers with its own hard reset; no auth involved.
 * - TCP OpenVPN: a plain TCP connect to the remote port.
 *
 * Probe sockets are protect()ed by the service so they bypass the TUN.
 */
data class ProbeResult(
    val serverId: String,
    val reachable: Boolean,
    val latencyMs: Int?,
)

interface ServerProber {
    /** Probe one server; null when probing does not apply (e.g. WireGuard). */
    suspend fun probe(server: VpnServer): ProbeResult?
}

object ProbeRanking {

    /**
     * Order [ready] (already quality-ranked) by probe outcome:
     * reachable servers first, scored by [scoreWithPing] with the
     * measured latency substituted for the advertised ping; then
     * unprobed servers in quality order; unreachable servers last
     * (still tried eventually — a failed probe is not proof of death,
     * and country lock forbids giving up).
     */
    const val PREFERRED_LATENCY_MS = 500

    fun isPreferredPing(pingMs: Int?): Boolean = pingMs != null && pingMs in 1 until PREFERRED_LATENCY_MS

    fun order(
        ready: List<VpnServer>,
        results: Map<String, ProbeResult>,
        scoreWithPing: (VpnServer, Int?) -> Double,
    ): List<VpnServer> {
        val reachable = ready.filter { results[it.id]?.let { result ->
            result.reachable && (result.latencyMs ?: 0) > 0
        } == true }
        val unreachable = ready.filter { results[it.id]?.reachable == false }
        val unprobed = ready.filter { it !in reachable && it !in unreachable }
        // Best-ping selection (Jit, 8 Dec 00:40): lowest measured
        // ping wins. Among close pings (within 10 ms or 15% of the
        // best), the quality score decides — it carries handshake
        // history, so the fastest-handshaking server goes first.
        val bestLatency = reachable.mapNotNull { results[it.id]?.latencyMs }.minOrNull()
        val reachableSorted = if (bestLatency == null) {
            reachable.sortedBy { ready.indexOf(it) }
        } else {
            val closeThreshold = maxOf(bestLatency + 10, (bestLatency * 1.15).toInt())
            reachable.sortedWith(
                compareBy<VpnServer> {
                    val latency = results[it.id]?.latencyMs ?: Int.MAX_VALUE
                    if (isPreferredPing(latency)) 0 else 1
                }.thenBy {
                    val latency = results[it.id]?.latencyMs ?: Int.MAX_VALUE
                    if (latency <= closeThreshold) 0 else 1
                }.thenByDescending { scoreWithPing(it, results[it.id]?.latencyMs) }
                    .thenBy { results[it.id]?.latencyMs ?: Int.MAX_VALUE }
                    .thenBy { ready.indexOf(it) },
            )
        }
        val (preferredMeasured, otherMeasured) = reachableSorted.partition {
            isPreferredPing(results[it.id]?.latencyMs)
        }
        val (preferredAdvertised, otherUnprobed) = unprobed.partition {
            isPreferredPing(it.pingMs)
        }
        return preferredMeasured + preferredAdvertised + otherMeasured + otherUnprobed + unreachable
    }

    /** Probe [candidates] in parallel with bounded concurrency. */
    suspend fun probeAll(
        candidates: List<VpnServer>,
        prober: ServerProber,
        concurrency: Int,
        timeoutMs: Long,
    ): Map<String, ProbeResult> = coroutineScope {
        val semaphore = Semaphore(concurrency.coerceAtLeast(1))
        candidates.map { server ->
            async {
                semaphore.withPermit {
                    val result = withTimeoutOrNull(timeoutMs) {
                        try {
                            prober.probe(server)
                        } catch (err: CancellationException) {
                            throw err
                        } catch (_: Exception) {
                            ProbeResult(server.id, reachable = false, latencyMs = null)
                        }
                    }
                    server.id to result
                }
            }
        }.awaitAll().mapNotNull { (id, result) -> result?.let { id to it } }.toMap()
    }
}

/** OpenVPN UDP hard-reset probe packet (pure, unit-tested). */
object OvpnProbePacket {

    const val OPCODE_HARD_RESET_CLIENT_V2: Int = 7
    const val OPCODE_HARD_RESET_SERVER_V2: Int = 8

    /**
     * P_CONTROL_HARD_RESET_CLIENT_V2: opcode byte (7<<3 | key_id 0),
     * 8-byte session id, 1-byte ack-array length (0), 4-byte packet id (0).
     */
    fun buildHardResetClient(sessionId: Long): ByteArray {
        val out = ByteArray(1 + 8 + 1 + 4)
        out[0] = (OPCODE_HARD_RESET_CLIENT_V2 shl 3).toByte()
        for (i in 0 until 8) {
            out[1 + i] = (sessionId ushr (56 - 8 * i)).toByte()
        }
        out[9] = 0 // ack array length
        // packet id 0 (bytes 10..13 stay zero)
        return out
    }

    fun isHardResetServerResponse(packet: ByteArray, length: Int): Boolean {
        if (length < 1) return false
        val opcode = (packet[0].toInt() ushr 3) and 0x1F
        return opcode == OPCODE_HARD_RESET_SERVER_V2
    }
}
