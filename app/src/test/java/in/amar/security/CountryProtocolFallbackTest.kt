package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class CountryProtocolFallbackTest {
    private val wg = NormalVpnProtocol.WIREGUARD
    private val ov = NormalVpnProtocol.OPENVPN
    private fun candidate(protocol: NormalVpnProtocol, slot: Int, ms: Long? = null,
                          country: VpnCountry = VpnCountry.CANADA) =
        ProtocolCandidate(country, protocol, slot, ms)
    private fun policy(vararg candidates: ProtocolCandidate) =
        CountryProtocolFallback(VpnCountry.CANADA, candidates.toList(), setOf(wg, ov))

    @Test fun ranksMeasuredCandidatesAndNeverChangesCountry() {
        val p = policy(candidate(wg, 0, 80), candidate(ov, 0, 20),
            candidate(wg, 1), candidate(ov, 2, 1, VpnCountry.INDIA))
        val first = p.next()!!
        assertEquals(ov, first.candidate.protocol)
        assertNull(p.next())
        assertTrue(p.linkLost(first.generation))
        assertNull(p.next())
        assertTrue(p.transportClosed(first.generation))
        assertEquals(wg, p.next()!!.candidate.protocol)
    }

    @Test fun countryGateRejectsStaleAndUnverifiedCallbacks() {
        val p = policy(candidate(wg, 0), candidate(ov, 0))
        val first = p.next()!!
        assertFalse(p.mayForward(first.generation))
        assertFalse(p.verifyCountry(first.generation, "CA"))
        assertTrue(p.linked(first.generation))
        assertFalse(p.verifyCountry(first.generation, "IN"))
        assertFalse(p.mayForward(first.generation))
        assertTrue(p.transportClosed(first.generation))
        val second = p.next()!!
        assertFalse(p.linked(first.generation))
        assertFalse(p.verifyCountry(first.generation, "CA"))
        assertTrue(p.linked(second.generation))
        assertTrue(p.verifyCountry(second.generation, "CA"))
        assertTrue(p.mayForward(second.generation))
        assertTrue(p.reverify(second.generation))
        assertFalse(p.mayForward(second.generation))
        assertFalse(p.verifyCountry(second.generation, null))
        assertTrue(p.transportClosed(second.generation))
        assertNull(p.next())
    }

    @Test fun stopAndUnqualifiedEngineAreFailClosed() {
        val p = CountryProtocolFallback(VpnCountry.CANADA,
            listOf(candidate(ov, 0, 1), candidate(wg, 0)), setOf(wg))
        val first = p.next()!!
        assertEquals(wg, first.candidate.protocol)
        assertTrue(p.linked(first.generation))
        assertTrue(p.verifyCountry(first.generation, "CA"))
        p.stop()
        assertFalse(p.mayForward(first.generation))
        assertFalse(p.transportClosed(first.generation))
        assertNull(p.next())
    }

    @Test fun capsPoolAtTenAndDeduplicatesSlots() {
        val candidates = (0..20).map { candidate(wg, it, (it + 1).toLong()) } +
            candidate(wg, 0, 50)
        val p = CountryProtocolFallback(VpnCountry.CANADA, candidates, setOf(wg))
        val slots = mutableListOf<Int>()
        while (true) {
            val a = p.next() ?: break
            slots += a.candidate.slot
            assertTrue(p.linkLost(a.generation))
            assertTrue(p.transportClosed(a.generation))
        }
        assertEquals((0..9).toList(), slots)
    }
}
