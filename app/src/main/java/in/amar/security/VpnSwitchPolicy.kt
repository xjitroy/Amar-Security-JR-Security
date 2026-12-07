package `in`.amar.security

/** Android controller policy only. A caller must provide real, qualified tunnel adapters. */
internal enum class RemoteVpnProtocol { WIREGUARD, OPENVPN }
internal data class SwitchCandidate(
    val key: String, val countryCode: String, val protocol: RemoteVpnProtocol,
    val measuredRttMs: Long? = null
) {
    init {
        require(key.isNotBlank() && countryCode.matches(Regex("[A-Z]{2}")))
        require(measuredRttMs == null || measuredRttMs in 1L..60_000L)
    }
}
internal enum class SwitchOutcome { FAILED, STOPPED }
internal data class SwitchAttempt(val generation: Long, val candidate: SwitchCandidate)

/**
 * One active lease at a time; no new tunnel until its predecessor is confirmed closed.
 * Unknown teardown halts the session, even if a later cleanup succeeds.
 * This policy does not establish a tunnel or guarantee traffic containment between attempts.
 */
internal class VpnSwitchPolicy(countryCode: String, candidates: List<SwitchCandidate>) {
    init { require(countryCode.matches(Regex("[A-Z]{2}"))) }
    private val pool = candidates.filter { it.countryCode == countryCode }.also { same ->
        require(same.size <= 10)
        require(same.map { it.key }.distinct().size == same.size)
    }.sortedWith(compareBy<SwitchCandidate> { it.measuredRttMs == null }
        .thenBy { it.measuredRttMs ?: Long.MAX_VALUE }).toList()
    private var pending = mutableListOf<SwitchCandidate>()
    private var active: SwitchAttempt? = null
    private var previous: SwitchCandidate? = null
    private var failedProtocol: RemoteVpnProtocol? = null
    private var generation = 0L
    private var halted = false

    @Synchronized fun acquire(): SwitchAttempt? {
        if (halted || active != null || pool.isEmpty()) return null
        if (pending.isEmpty()) pending = pool.toMutableList()
        val alternatives = pending.filter { it.key != previous?.key }.ifEmpty { pending }
        val chosen = alternatives.firstOrNull { failedProtocol != null && it.protocol != failedProtocol }
            ?: alternatives.first()
        pending.remove(chosen)
        if (generation == Long.MAX_VALUE) { halted = true; return null }
        return SwitchAttempt(++generation, chosen).also { active = it }
    }

    /** A real adapter must verify closed, not infer it from an exception or timeout. */
    @Synchronized fun finish(token: SwitchAttempt, outcome: SwitchOutcome, confirmedClosed: Boolean): Boolean {
        if (active != token) return false
        if (!confirmedClosed) {
            halted = true
            return false
        }
        active = null
        previous = token.candidate
        failedProtocol = if (outcome == SwitchOutcome.FAILED) token.candidate.protocol else null
        if (outcome == SwitchOutcome.STOPPED) halted = true
        return true
    }

    /** Stop prevents further leases immediately; the existing adapter must still tear down. */
    @Synchronized fun requestStop() { halted = true }
}
