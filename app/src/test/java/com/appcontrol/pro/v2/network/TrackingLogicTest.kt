package com.appcontrol.pro.v2.network

import com.appcontrol.pro.v2.domain.FlowRecord
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TrackingLogicTest {

    // -- Drain JSON parsing ---------------------------------------------------

    @Test
    fun parseDrainJsonParsesEngineOutput() {
        val json = """
            [
              {"uid":10123,"host":"example.com","ip":"93.184.216.34","protocol":"TCP","tx":150,"rx":400,"first_ms":1000,"last_ms":3000},
              {"uid":-1,"host":null,"ip":"223.5.5.5","protocol":"UDP","tx":60,"rx":120,"first_ms":2000,"last_ms":2500}
            ]
        """.trimIndent()
        val flows = parseDrainJson(json)
        assertEquals(2, flows.size)
        assertEquals(10123, flows[0].uid)
        assertEquals("example.com", flows[0].host)
        assertEquals("93.184.216.34", flows[0].ip)
        assertEquals("TCP", flows[0].protocol)
        assertEquals(150L, flows[0].txBytes)
        assertEquals(400L, flows[0].rxBytes)
        assertEquals(1000L, flows[0].firstMs)
        assertEquals(3000L, flows[0].lastMs)
        assertEquals(-1, flows[1].uid)
        assertNull(flows[1].host)
    }

    @Test
    fun parseDrainJsonCarriesFlaggedBlocked() {
        // Packet-time flagged-country block (Jit, 9 Dec 2026):
        // the engine's "flagged" flag rides the drain JSON into
        // the flow record so the island can offer the decision.
        val json = """
            [
              {"uid":10123,"host":null,"ip":"37.9.64.225","protocol":"TCP","tx":0,"rx":0,"first_ms":1000,"last_ms":1000,"blocked":true,"flagged":true},
              {"uid":10123,"host":null,"ip":"93.184.216.34","protocol":"TCP","tx":150,"rx":400,"first_ms":1000,"last_ms":3000}
            ]
        """.trimIndent()
        val flows = parseDrainJson(json)
        assertEquals(2, flows.size)
        assertTrue(flows[0].blocked)
        assertTrue(flows[0].flaggedBlocked)
        assertFalse(flows[1].flaggedBlocked)
        val record = flows[0].toFlowRecord(
            packageName = "com.android.chrome",
            country = "RU",
        )
        assertTrue(record.flaggedBlocked)
        assertTrue(record.blocked)
    }

    @Test
    fun parseDrainJsonToleratesGarbage() {
        assertTrue(parseDrainJson("[]").isEmpty())
        assertTrue(parseDrainJson("not json").isEmpty())
        assertTrue(parseDrainJson("").isEmpty())
        // Entries without an IP are skipped, valid ones survive.
        val flows = parseDrainJson(
            """[{"uid":1},{"uid":2,"ip":"1.1.1.1","protocol":"udp","tx":-5}]""",
        )
        assertEquals(1, flows.size)
        assertEquals("UDP", flows[0].protocol)
        assertEquals(0L, flows[0].txBytes) // negative clamped
    }

    // -- GeoIP response parsing ------------------------------------------------

    @Test
    fun parseGeoipCountryHandlesHitMissAndGarbage() {
        assertEquals("CN", parseGeoipCountry("""{"country":"CN"}"""))
        assertEquals("US", parseGeoipCountry("""{"country":"us"}"""))
        assertNull(parseGeoipCountry("""{"country":null}"""))
        assertNull(parseGeoipCountry("""{"country":"USA"}"""))
        assertNull(parseGeoipCountry("{}"))
        assertNull(parseGeoipCountry("garbage"))
    }

    // -- UID → package resolution ----------------------------------------------

    @Test
    fun resolverPrefersPackagesForUidAndCaches() {
        var calls = 0
        val resolver = UidPackageResolver(
            packagesForUid = { calls++; arrayOf("com.example.app", "com.example.other") },
            nameForUid = { "com.should.not.win" },
            clock = { 1_000L },
        )
        assertEquals("com.example.app", resolver.resolve(10123))
        assertEquals("com.example.app", resolver.resolve(10123))
        assertEquals(1, calls) // second resolve served from cache
    }

    @Test
    fun resolverFallsBackToNameForUid() {
        val resolver = UidPackageResolver(
            packagesForUid = { null },
            nameForUid = { "com.fallback.app" },
        )
        assertEquals("com.fallback.app", resolver.resolve(10456))

        // Empty package list also falls back; ":process" suffix stripped.
        val resolver2 = UidPackageResolver(
            packagesForUid = { emptyArray() },
            nameForUid = { "com.fallback.app:remote" },
        )
        assertEquals("com.fallback.app", resolver2.resolve(10457))
    }

    @Test
    fun resolverReturnsNullForUnknownAndNegativeUids() {
        val resolver = UidPackageResolver(
            packagesForUid = { null },
            nameForUid = { null },
        )
        assertNull(resolver.resolve(19999))
        assertNull(resolver.resolve(-1))

        // Non-package labels from getNameForUid are rejected.
        val resolver2 = UidPackageResolver(
            packagesForUid = { null },
            nameForUid = { "system" },
        )
        assertNull(resolver2.resolve(1000))
    }

    @Test
    fun resolverCacheExpiresAfterTtl() {
        var now = 0L
        var pkg = "com.first.app"
        val resolver = UidPackageResolver(
            packagesForUid = { arrayOf(pkg) },
            nameForUid = { null },
            cacheTtlMs = 1_000L,
            clock = { now },
        )
        assertEquals("com.first.app", resolver.resolve(10123))
        pkg = "com.second.app"
        now = 500L
        assertEquals("com.first.app", resolver.resolve(10123)) // still cached
        now = 1_500L
        assertEquals("com.second.app", resolver.resolve(10123)) // TTL passed
    }

    @Test
    fun resolverMissRetriesSoon() {
        // v2.1.9: a transient miss (uid not yet resolvable)
        // must not stick for the full hit TTL — the island
        // would show "Unknown app" for minutes.
        var now = 0L
        var pkg: String? = null
        val resolver = UidPackageResolver(
            packagesForUid = { pkg?.let { arrayOf(it) } },
            nameForUid = { null },
            clock = { now },
        )
        assertNull(resolver.resolve(10123))
        pkg = "com.example.app"
        now = UidPackageResolver.MISS_CACHE_TTL_MS - 1
        assertNull(resolver.resolve(10123)) // miss still cached
        now = UidPackageResolver.MISS_CACHE_TTL_MS + 1
        assertEquals("com.example.app", resolver.resolve(10123))
    }

    // -- Flagged dedupe ---------------------------------------------------------

    private fun flow(pkg: String?, ip: String, country: String?) = FlowRecord(
        uid = 10123,
        packageName = pkg,
        host = null,
        ip = ip,
        country = country,
        protocol = "TCP",
        txBytes = 10,
        rxBytes = 20,
        firstSeenMs = 0,
        lastSeenMs = 0,
    )

    @Test
    fun deduperEmitsOncePerWindowPerDestination() {
        var now = 0L
        val deduper = FlaggedEventDeduper(windowMs = 60_000L, clock = { now })
        val f = flow("com.example.app", "223.5.5.5", "CN")
        assertTrue(deduper.shouldEmit(f))
        now = 30_000L
        assertFalse(deduper.shouldEmit(f)) // inside window
        now = 61_000L
        assertTrue(deduper.shouldEmit(f)) // window passed
        // Different IP or app is a different event.
        assertTrue(deduper.shouldEmit(flow("com.example.app", "1.0.32.1", "CN")))
        assertTrue(deduper.shouldEmit(flow("com.other.app", "223.5.5.5", "CN")))
        // Unknown-owner flows dedupe by uid key.
        val unknown = flow(null, "223.5.5.5", "CN")
        assertTrue(deduper.shouldEmit(unknown))
        assertFalse(deduper.shouldEmit(unknown))
    }

    @Test
    fun isFlaggedMatchesConfiguredSetOnly() {
        val flagged = setOf("CN", "RU", "KP", "IR")
        assertTrue(FlaggedEventDeduper.isFlagged("CN", flagged))
        assertTrue(FlaggedEventDeduper.isFlagged("ru", flagged))
        assertFalse(FlaggedEventDeduper.isFlagged("US", flagged))
        assertFalse(FlaggedEventDeduper.isFlagged(null, flagged))
        assertFalse(FlaggedEventDeduper.isFlagged("CN", emptySet()))
    }

    // -- Batch pre-aggregation (v2.1.3 Worker F) -------------------------------

    private fun record(
        uid: Int = 10123,
        pkg: String? = "com.example.app",
        host: String? = "example.com",
        ip: String = "93.184.216.34",
        country: String? = "US",
        tx: Long = 0,
        rx: Long = 0,
        first: Long = 0,
        last: Long = 0,
        blocked: Boolean = false,
        threat: Boolean = false,
        tunnel: Boolean = false,
    ) = FlowRecord(
        uid = uid,
        packageName = pkg,
        host = host,
        ip = ip,
        country = country,
        protocol = "TCP",
        txBytes = tx,
        rxBytes = rx,
        firstSeenMs = first,
        lastSeenMs = last,
        blocked = blocked,
        threatMatch = threat,
        viaTunnel = tunnel,
    )

    /** Sequential store-merge simulation: the pre-optimization behavior. */
    private fun sequentialMerge(flows: List<FlowRecord>): List<FlowRecord> {
        val rows = LinkedHashMap<String, FlowRecord>()
        for (f in flows) {
            val key = "${f.uid}|${f.ip}|${f.host}|${f.protocol}"
            val e = rows[key]
            rows[key] = if (e == null) {
                f
            } else {
                e.copy(
                    packageName = f.packageName ?: e.packageName,
                    country = f.country ?: e.country,
                    txBytes = e.txBytes + f.txBytes,
                    rxBytes = e.rxBytes + f.rxBytes,
                    firstSeenMs = minOf(e.firstSeenMs, f.firstSeenMs),
                    lastSeenMs = maxOf(e.lastSeenMs, f.lastSeenMs),
                    blocked = e.blocked || f.blocked,
                    threatMatch = e.threatMatch || f.threatMatch,
                    viaTunnel = e.viaTunnel || f.viaTunnel,
                )
            }
        }
        return rows.values.toList()
    }

    @Test
    fun preAggregateMatchesSequentialMerge() {
        val flows = listOf(
            record(tx = 100, rx = 0, first = 1000, last = 1000),
            record(tx = 50, rx = 400, first = 500, last = 2000, country = null),
            record(tx = 10, rx = 0, first = 1500, last = 1500, pkg = null, blocked = true),
            record(host = null, tx = 5, rx = 5, first = 100, last = 100),
            record(host = null, tx = 5, rx = 5, first = 200, last = 300, threat = true),
            record(uid = 10456, tx = 7, rx = 7, first = 100, last = 100, tunnel = true),
            record(ip = "8.8.8.8", host = null, tx = 1, rx = 2, first = 100, last = 100),
        )
        val aggregated = preAggregateFlows(flows)
        val expected = sequentialMerge(flows)
        assertEquals(expected.size, aggregated.size)
        assertEquals(expected.toSet(), aggregated.toSet())
        // Spot-check the merged main row.
        val main = aggregated.first { it.host == "example.com" && it.uid == 10123 }
        assertEquals(160L, main.txBytes)
        assertEquals(400L, main.rxBytes)
        assertEquals(500L, main.firstSeenMs)
        assertEquals(2000L, main.lastSeenMs)
        assertEquals("US", main.country) // null country did not erase
        assertEquals("com.example.app", main.packageName)
        assertTrue(main.blocked)
    }

    @Test
    fun preAggregatePreservesSingletonAndEmpty() {
        assertTrue(preAggregateFlows(emptyList()).isEmpty())
        val single = listOf(record(tx = 1))
        assertEquals(single, preAggregateFlows(single))
    }

    @Test
    fun drainedFlowMapsToFlowRecord() {
        val drained = DrainedFlow(
            uid = 10123, host = "example.com", ip = "93.184.216.34",
            protocol = "TCP", txBytes = 150, rxBytes = 400, firstMs = 1000, lastMs = 3000,
        )
        val record = drained.toFlowRecord("com.example.app", "US")
        assertEquals("com.example.app", record.packageName)
        assertEquals("US", record.country)
        assertEquals(150L, record.txBytes)
        assertEquals(3000L, record.lastSeenMs)
    }
}
