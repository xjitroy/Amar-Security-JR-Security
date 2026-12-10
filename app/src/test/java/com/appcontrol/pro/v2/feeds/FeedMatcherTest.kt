package com.appcontrol.pro.v2.feeds

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FeedMatcherTest {

    private fun index(): FeedIndex = FeedIndex(
        rangesByFeed = mapOf(
            "spamhaus_drop" to listOf(
                FeedParsers.RangedIoc(IpMath.parseCidr("185.220.101.0/24")!!, "SBL123456"),
                FeedParsers.RangedIoc(IpMath.parseCidr("185.220.101.128/25")!!, "SBL123457"),
                FeedParsers.RangedIoc(IpMath.parseCidr("45.148.10.0/24")!!, null),
            ),
        ),
        ranges6ByFeed = mapOf(
            "spamhaus_drop_v6" to listOf(
                FeedParsers.Ranged6Ioc(IpMath.parseCidr6("2001:db8:bad::/48")!!, "SBL999"),
            ),
        ),
        hostsByFeed = mapOf(
            "test_feed_a" to mapOf(
                "evil.example.com" to FeedParsers.FeedIocMeta(
                    confidence = 90, isCompromised = true, detail = "ClearFake",
                ),
                "weak.example.net" to FeedParsers.FeedIocMeta(confidence = 30),
            ),
            "phishing_database_active" to mapOf(
                "phish.example.org" to FeedParsers.FeedIocMeta.NONE,
            ),
        ),
        ipsByFeed = mapOf(
            "test_feed_b" to mapOf(
                "203.0.113.7" to FeedParsers.FeedIocMeta(status = "online"),
                "2001:db8::dead" to FeedParsers.FeedIocMeta(status = "offline"),
            ),
        ),
    )

    @Test
    fun rangeMergeAndSearch() {
        val merged = FeedIndex.mergeRanges(
            listOf(
                IpMath.parseCidr("10.0.0.128/25")!!,
                IpMath.parseCidr("10.0.0.0/24")!!,
                IpMath.parseCidr("10.0.2.0/24")!!,
            ),
        )
        assertEquals(2, merged.size)
        assertEquals(IpMath.parseIpv4("10.0.0.0"), merged[0].start)
        assertEquals(IpMath.parseIpv4("10.0.0.255"), merged[0].end)

        val ranges = listOf(
            IpMath.parseCidr("10.0.0.0/24")!!,
            IpMath.parseCidr("10.0.2.0/24")!!,
        )
        assertNotNull(FeedIndex.findRange(ranges, IpMath.parseIpv4("10.0.0.0")!!))
        assertNotNull(FeedIndex.findRange(ranges, IpMath.parseIpv4("10.0.0.255")!!))
        assertNull(FeedIndex.findRange(ranges, IpMath.parseIpv4("10.0.1.5")!!))
        assertNotNull(FeedIndex.findRange(ranges, IpMath.parseIpv4("10.0.2.9")!!))
        assertNull(FeedIndex.findRange(ranges, IpMath.parseIpv4("10.0.3.0")!!))
        assertNull(FeedIndex.findRange(emptyList(), 0L))
    }

    @Test
    fun ipv4RangeMatchWithSbl() {
        val hits = index().match("185.220.101.4", null)
        assertEquals(1, hits.size)
        assertEquals(FeedMatchType.IP_RANGE, hits[0].matchType)
        assertEquals("185.220.101.0/24", hits[0].matchedValue)
        assertTrue(hits[0].detail!!.contains("SBL123456"))
        assertTrue(hits[0].isStrong)
        assertTrue(index().match("185.220.102.4", null).isEmpty())
    }

    @Test
    fun ipv6RangeMatch() {
        val hits = index().match("2001:db8:bad::42", null)
        assertEquals(1, hits.size)
        assertEquals(FeedMatchType.IP6_RANGE, hits[0].matchType)
        assertTrue(hits[0].detail!!.contains("SBL999"))
        assertTrue(index().match("2001:db8:beef::1", null).isEmpty())
    }

    @Test
    fun hostExactAndParentMatch() {
        val exact = index().match(null, "evil.example.com")
        assertEquals(1, exact.size)
        assertEquals(FeedMatchType.HOST, exact[0].matchType)
        assertTrue(exact[0].isCompromised)
        assertEquals(90, exact[0].confidence)

        val parent = index().match(null, "a.b.evil.example.com")
        assertEquals(1, parent.size)
        assertEquals(FeedMatchType.HOST_PARENT, parent[0].matchType)
        assertEquals("evil.example.com", parent[0].matchedValue)

        // Bare TLD never matches; unrelated hosts do not match.
        assertTrue(index().match(null, "example.com").isEmpty())
        assertTrue(index().match(null, "good.example.org").isEmpty())
    }

    @Test
    fun ipExactMatchAndStrength() {
        val online = index().match("203.0.113.7", null)
        assertEquals(1, online.size)
        assertEquals(FeedMatchType.IP_EXACT, online[0].matchType)
        assertTrue(online[0].isStrong)

        val offline = index().match("2001:db8::dead", null)
        assertEquals(1, offline.size)
        assertFalse(offline[0].isStrong)

        val weak = index().match(null, "weak.example.net")
        assertEquals(1, weak.size)
        assertFalse(weak[0].isStrong)
    }

    @Test
    fun hostColumnCarryingIpStillMatches() {
        // FlowRecord.host sometimes carries the IP when no SNI/DNS name was seen.
        val hits = index().match("185.220.101.4", "185.220.101.4")
        assertTrue(hits.any { it.matchType == FeedMatchType.IP_RANGE })
    }

    @Test
    fun multipleFeedsCanHit() {
        val idx = FeedIndex(
            rangesByFeed = mapOf(
                "spamhaus_drop" to listOf(
                    FeedParsers.RangedIoc(IpMath.parseCidr("185.220.101.0/24")!!, "SBL1"),
                ),
            ),
            ranges6ByFeed = emptyMap(),
            hostsByFeed = mapOf(
                "test_feed_a" to mapOf("evil.example.com" to FeedParsers.FeedIocMeta(confidence = 80)),
            ),
            ipsByFeed = emptyMap(),
        )
        val hits = idx.match("185.220.101.4", "evil.example.com")
        assertEquals(2, hits.size)
        assertEquals(setOf("spamhaus_drop", "test_feed_a"), hits.map { it.feedId }.toSet())
    }

    @Test
    fun prefixLengthText() {
        assertEquals("24", FeedIndex.prefixLength(IpMath.parseCidr("10.0.0.0/24")!!))
        assertEquals("32", FeedIndex.prefixLength(IpMath.parseCidr("10.0.0.7")!!))
        assertEquals("48", FeedIndex.prefixLength6(IpMath.parseCidr6("2001:db8:bad::/48")!!))
        assertEquals("128", FeedIndex.prefixLength6(IpMath.parseCidr6("::1")!!))
    }

    // -----------------------------------------------------------------------
    // DoH endpoints
    // -----------------------------------------------------------------------

    @Test
    fun dohMatching() {
        assertEquals("Google", DohEndpoints.match("8.8.8.8", null)?.name)
        assertEquals("Google", DohEndpoints.match(null, "dns.google")?.name)
        assertEquals("Cloudflare", DohEndpoints.match("2606:4700:4700::1111", null)?.name)
        assertEquals("NextDNS", DohEndpoints.match(null, "profile123.dns.nextdns.io")?.name)
        assertEquals("Quad9", DohEndpoints.match("9.9.9.9", "dns.quad9.net")?.name)
        assertNull(DohEndpoints.match("93.184.216.34", "example.com"))
        assertNull(DohEndpoints.match(null, null))
    }

    @Test
    fun dohRetiredFlag() {
        val mullvad = DohEndpoints.match(null, "dns.mullvad.net")
        assertNotNull(mullvad)
        assertTrue(mullvad!!.retired)
        assertFalse(DohEndpoints.match(null, "dns.google")!!.retired)
    }

    @Test
    fun dohExemptions() {
        assertTrue(DohEndpoints.isExemptPackage("com.android.chrome"))
        assertTrue(DohEndpoints.isExemptPackage("org.mozilla.firefox"))
        assertTrue(DohEndpoints.isExemptPackage("com.wireguard.android"))
        assertTrue(DohEndpoints.isExemptPackage("com.appcontrol.pro"))
        assertTrue(DohEndpoints.isExemptPackage("com.example.browser", "com.example.browser"))
        assertFalse(DohEndpoints.isExemptPackage("com.example.game"))
        assertFalse(DohEndpoints.isExemptPackage("com.example.game", "com.android.chrome"))
    }

    // -- v2.1.3 Worker F: hot-path optimization equivalence -------------------

    @Test
    fun overlappingRangesKeepFirstContainingReference() {
        // 185.220.101.200 is inside both the /24 (SBL123456) and the
        // /25 (SBL123457); the legacy first-containing scan returns
        // the /24's reference (earlier start). The slice-based lookup
        // must return the same.
        val hits = index().match("185.220.101.200", null)
        assertEquals(1, hits.size)
        assertTrue(hits[0].detail!!.contains("SBL123456"))
        // 45.148.10.0/24 has a null reference: detail stays null even
        // though the range matches.
        val noRef = index().match("45.148.10.9", null)
        assertEquals(1, noRef.size)
        assertNull(noRef[0].detail)
    }

    @Test
    fun nullReferenceFirstContainingWinsOverLaterReference() {
        // First containing entry (by start order) has no reference; a
        // later overlapping entry has one. Legacy behavior: detail is
        // null (first containing entry decides). Slice lookup must
        // not skip ahead to the referenced entry.
        val idx = FeedIndex(
            rangesByFeed = mapOf(
                "spamhaus_drop" to listOf(
                    FeedParsers.RangedIoc(IpMath.parseCidr("10.0.0.0/24")!!, null),
                    FeedParsers.RangedIoc(IpMath.parseCidr("10.0.0.128/25")!!, "SBL777"),
                ),
            ),
            ranges6ByFeed = emptyMap(),
            hostsByFeed = emptyMap(),
            ipsByFeed = emptyMap(),
        )
        val hits = idx.match("10.0.0.200", null)
        assertEquals(1, hits.size)
        assertNull(hits[0].detail)
    }

    @Test
    fun parentWalkMatchesHostChainSemantics() {
        val idx = index()
        // Exact + parent matches with correct match types.
        val exact = idx.match(null, "evil.example.com")
        assertEquals(FeedMatchType.HOST, exact[0].matchType)
        val parent = idx.match(null, "a.b.evil.example.com")
        assertEquals(FeedMatchType.HOST_PARENT, parent[0].matchType)
        assertEquals("evil.example.com", parent[0].matchedValue)
        // Lookalike and bare-TLD never match.
        assertTrue(idx.match(null, "notevil.example.com").isEmpty())
        assertTrue(idx.match(null, "com").isEmpty())
        assertTrue(idx.match(null, "example.com").isEmpty())
        // Two-label host matches exactly when listed.
        val twoLabel = FeedIndex(
            rangesByFeed = emptyMap(),
            ranges6ByFeed = emptyMap(),
            hostsByFeed = mapOf(
                "test_feed_a" to mapOf("evil.com" to FeedParsers.FeedIocMeta.NONE),
            ),
            ipsByFeed = emptyMap(),
        )
        assertEquals(FeedMatchType.HOST, twoLabel.match(null, "evil.com")[0].matchType)
        assertEquals(
            FeedMatchType.HOST_PARENT,
            twoLabel.match(null, "x.evil.com")[0].matchType,
        )
    }

    @Test
    fun findRangeIndexAgreesWithFindRange() {
        val ranges = FeedIndex.mergeRanges(
            listOf(
                IpMath.parseCidr("10.0.0.0/24")!!,
                IpMath.parseCidr("10.0.2.0/24")!!,
                IpMath.parseCidr("10.0.2.128/25")!!,
                IpMath.parseCidr("192.168.0.0/16")!!,
            ),
        )
        for (probe in listOf("9.255.255.255", "10.0.0.0", "10.0.0.255", "10.0.1.1", "10.0.2.200", "10.0.3.0", "192.168.5.5", "193.0.0.1")) {
            val ip = IpMath.parseIpv4(probe)!!
            val byRange = FeedIndex.findRange(ranges, ip)
            val byIndex = FeedIndex.findRangeIndex(ranges, ip)
            assertEquals(
                "probe $probe",
                byRange,
                if (byIndex >= 0) ranges[byIndex] else null,
            )
        }
    }
}
