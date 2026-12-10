package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.DnsManager
import com.appcontrol.pro.v2.engine.InstallKind
import com.appcontrol.pro.v2.engine.RunHistoryCodec
import com.appcontrol.pro.v2.engine.RunHistoryEntry
import com.appcontrol.pro.v2.platform.IslandStateMachine
import com.appcontrol.pro.v2.platform.TrustedAppsStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Worker M optimization regressions: bounded cert cache,
 * exact-Private-DNS candidate classification, Safe island
 * never preempting a threat island, and install-kind
 * round-tripping through run history.
 */
class WorkerMOptimizationTest {

    @Test
    fun certCacheTrimsStaleAndOverflowEntries() {
        val cache = mutableMapOf<String, Set<String>>()
        // Stale same-package entries (older update times) go first.
        cache["com.example.app@100"] = setOf("old")
        cache["com.example.app@200"] = setOf("new")
        TrustedAppsStore.trimCertCacheEntries(
            cache, "com.example.app", "com.example.app@200",
            maxEntries = 512, trimTo = 384,
        )
        assertEquals(setOf("com.example.app@200"), cache.keys)

        // Overflow slice-evicts back to the trim target and
        // always keeps the just-written entry.
        val big = mutableMapOf<String, Set<String>>()
        repeat(600) { i -> big["com.example.p$i@1"] = setOf("cert$i") }
        big["com.example.keep@1"] = setOf("keep")
        TrustedAppsStore.trimCertCacheEntries(
            big, "com.example.keep", "com.example.keep@1",
            maxEntries = 512, trimTo = 384,
        )
        assertTrue("cache must trim to <= 384, was ${big.size}", big.size <= 384)
        assertTrue(big.containsKey("com.example.keep@1"))
    }

    @Test
    fun exactPrivateDnsCandidateClassification() {
        assertTrue(DnsManager.isExactPrivateDnsCandidate("private-dns-aosp-alias"))
        assertTrue(DnsManager.isExactPrivateDnsCandidate("private-dns-settings"))
        assertTrue(DnsManager.isExactPrivateDnsCandidate("private-dns-vivo"))
        assertFalse(DnsManager.isExactPrivateDnsCandidate("network"))
        assertFalse(DnsManager.isExactPrivateDnsCandidate(null))
        assertFalse(DnsManager.isExactPrivateDnsCandidate(""))
    }

    @Test
    fun safeIslandNeverPreemptsThreatIsland() {
        assertTrue(
            IslandStateMachine.canShowSafe(IslandStateMachine.State.Idle, 1_000L),
        )
        val showing = IslandStateMachine.State.Showing(
            dangerId = "d1", expiresAtMs = 11_000L,
            priority = IslandStateMachine.PRIORITY_STANDARD,
        )
        assertFalse(IslandStateMachine.canShowSafe(showing, 5_000L))
        // Once the threat window expires, Safe may show again.
        assertTrue(IslandStateMachine.canShowSafe(showing, 11_000L))
        assertEquals(0, IslandStateMachine.PRIORITY_SAFE)
        assertTrue(
            IslandStateMachine.PRIORITY_SAFE <
                IslandStateMachine.PRIORITY_STANDARD,
        )
    }

    @Test
    fun runHistoryInstallKindRoundTrips() {
        val entry = RunHistoryEntry.targeted(
            finishedMs = 42_000L,
            packageName = "com.example.app",
            detail = "Example",
            threatsFound = 0,
            installKind = InstallKind.UPDATE,
        )
        val decoded = RunHistoryCodec.decode(RunHistoryCodec.encode(listOf(entry)))
        assertEquals(1, decoded.size)
        assertEquals(InstallKind.UPDATE, decoded.single().installKind)
        assertEquals("com.example.app", decoded.single().packageName)

        // Legacy rows without a kind decode as UNKNOWN.
        val legacy = RunHistoryCodec.decode(
            """[{"id":"tgt-1-com.example.app","type":"TARGETED","finished":1000,""" +
                """"apps":1,"threats":0,"outcome":"CLEAN","detail":"Example",""" +
                """"pkg":"com.example.app"}]""",
        )
        assertEquals(InstallKind.UNKNOWN, legacy.single().installKind)
    }
}
