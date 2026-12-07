package `in`.amar.security

/**
 * Transport-independent, session-local retry and admission policy.
 * The controller must keep its full-route discard/packet gate closed until
 * [mayForward] is true, and acknowledge actual transport teardown before retry.
 * No socket, Android service or native library is opened by this policy.
 */
internal enum class NormalVpnProtocol { WIREGUARD, OPENVPN }

internal data class ProtocolCandidate(
    val country: VpnCountry,
    val protocol: NormalVpnProtocol,
    val slot: Int,
    val measuredHandshakeMs: Long? = null
)

internal class CountryProtocolFallback(
    private val country: VpnCountry,
    candidates: List<ProtocolCandidate>,
    qualified: Set<NormalVpnProtocol>
) {
    // The upstream caller supplies already validated profiles. Directory ping is
    // NOT a measured handshake. Never mix countries or include unqualified engines.
    private val pool = candidates.filter {
        it.country == country && it.protocol in qualified && it.slot >= 0 &&
            (it.measuredHandshakeMs == null || it.measuredHandshakeMs in 1L..60_000L)
    }.sortedWith(compareBy<ProtocolCandidate> { it.measuredHandshakeMs ?: Long.MAX_VALUE }
        .thenBy { it.protocol.ordinal }.thenBy { it.slot })
        .distinctBy { it.protocol to it.slot }.take(10)
    private var position = 0
    private var generation = 0L
    private var active: Attempt? = null
    private var phase = Phase.IDLE
    private enum class Phase { IDLE, CONNECTING, CHECKING, VERIFIED, CLOSING, STOPPED }
    data class Attempt internal constructor(val generation: Long, val candidate: ProtocolCandidate)

    @Synchronized fun next(): Attempt? {
        if (phase != Phase.IDLE || position >= pool.size || generation == Long.MAX_VALUE) return null
        val attempt = Attempt(++generation, pool[position++])
        active = attempt
        phase = Phase.CONNECTING
        return attempt
    }
    @Synchronized fun linked(token: Long): Boolean {
        if (active?.generation != token || phase != Phase.CONNECTING) return false
        phase = Phase.CHECKING
        return true
    }
    @Synchronized fun verifyCountry(token: Long, observed: String?): Boolean {
        if (active?.generation != token || phase != Phase.CHECKING) return false
        phase = if (observed == country.code) Phase.VERIFIED else Phase.CLOSING
        return phase == Phase.VERIFIED
    }
    @Synchronized fun mayForward(token: Long): Boolean =
        active?.generation == token && phase == Phase.VERIFIED

    @Synchronized fun reverify(token: Long): Boolean {
        if (!mayForward(token)) return false
        phase = Phase.CHECKING
        return true
    }
    @Synchronized fun linkLost(token: Long): Boolean {
        if (active?.generation != token || phase == Phase.STOPPED || phase == Phase.IDLE) return false
        phase = Phase.CLOSING
        return true
    }
    /** Call only after protected sockets, relay worker and old transport are closed. */
    @Synchronized fun transportClosed(token: Long): Boolean {
        if (active?.generation != token || phase != Phase.CLOSING) return false
        active = null
        phase = Phase.IDLE
        return true
    }
    /** Stop invalidates all callbacks; this object must never be reused. */
    @Synchronized fun stop() {
        active = null
        phase = Phase.STOPPED
    }
}
