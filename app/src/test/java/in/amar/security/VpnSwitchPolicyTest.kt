package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class VpnSwitchPolicyTest {
    private val wg = SwitchCandidate("wg", "CA", RemoteVpnProtocol.WIREGUARD, 20)
    private val ov = SwitchCandidate("ov", "CA", RemoteVpnProtocol.OPENVPN, 40)
    private val wg2 = SwitchCandidate("wg2", "CA", RemoteVpnProtocol.WIREGUARD, 25)
    private val unknown = SwitchCandidate("unknown", "CA", RemoteVpnProtocol.OPENVPN)

    @Test fun choosesMeasuredFastestThenOtherProtocolOnFailure() {
        val policy = VpnSwitchPolicy("CA", listOf(unknown, ov, wg2, wg))
        val first = policy.acquire()!!
        assertEquals(wg, first.candidate)
        assertNull(policy.acquire())
        assertTrue(policy.finish(first, SwitchOutcome.FAILED, true))
        assertEquals(ov, policy.acquire()!!.candidate)
    }
    @Test fun uncertainTeardownBlocksAllFutureAttempts() {
        val policy = VpnSwitchPolicy("CA", listOf(wg, ov))
        val first = policy.acquire()!!
        assertFalse(policy.finish(first, SwitchOutcome.FAILED, false))
        assertNull(policy.acquire())
        assertTrue(policy.finish(first, SwitchOutcome.FAILED, true))
        assertNull(policy.acquire())
    }
    @Test fun rejectsStaleCompletionAndStopPreventsRetry() {
        val policy = VpnSwitchPolicy("CA", listOf(wg, ov))
        val first = policy.acquire()!!
        assertTrue(policy.finish(first, SwitchOutcome.FAILED, true))
        val second = policy.acquire()!!
        assertFalse(policy.finish(first, SwitchOutcome.FAILED, true))
        assertNull(policy.acquire())
        policy.requestStop()
        assertTrue(policy.finish(second, SwitchOutcome.STOPPED, true))
        assertNull(policy.acquire())
    }
    @Test fun countryLockedSnapshotAndFairRounds() {
        val wrong = SwitchCandidate("wrong", "IN", RemoteVpnProtocol.OPENVPN, 1)
        val input = mutableListOf(wg, ov, wg2, wrong)
        val policy = VpnSwitchPolicy("CA", input)
        input.clear()
        repeat(100) {
            val seen = mutableSetOf<SwitchCandidate>()
            repeat(3) {
                val attempt = policy.acquire()!!
                assertTrue(seen.add(attempt.candidate))
                assertTrue(policy.finish(attempt, SwitchOutcome.FAILED, true))
            }
            assertEquals(setOf(wg, ov, wg2), seen)
        }
    }
    @Test fun unknownLatencyIsNotZeroAndEmptyCountryDoesNotConnect() {
        val policy = VpnSwitchPolicy("CA", listOf(unknown, wg))
        assertEquals(wg, policy.acquire()!!.candidate)
        assertNull(VpnSwitchPolicy("IN", listOf(wg)).acquire())
    }
    @Test fun oneCandidateRetriesWithNewGeneration() {
        val policy = VpnSwitchPolicy("CA", listOf(wg))
        val first = policy.acquire()!!
        assertTrue(policy.finish(first, SwitchOutcome.FAILED, true))
        val second = policy.acquire()!!
        assertEquals(wg, second.candidate)
        assertTrue(second.generation > first.generation)
    }
    @Test fun rejectsOversizedPoolAndDuplicateKeys() {
        assertTrue(runCatching {
            VpnSwitchPolicy("CA", List(11) { wg.copy(key = "candidate$it") })
        }.isFailure)
        assertTrue(runCatching { VpnSwitchPolicy("CA", listOf(wg, wg)) }.isFailure)
    }
}
