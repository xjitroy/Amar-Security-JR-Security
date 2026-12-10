package com.appcontrol.pro.v2.feeds

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class FeedParsersTest {

    // -----------------------------------------------------------------------
    // IpMath
    // -----------------------------------------------------------------------

    @Test
    fun ipv4Parsing() {
        assertEquals(0x01020304L, IpMath.parseIpv4("1.2.3.4"))
        assertEquals(0L, IpMath.parseIpv4("0.0.0.0"))
        assertEquals(0xFFFF_FFFFL, IpMath.parseIpv4("255.255.255.255"))
        assertNull(IpMath.parseIpv4("256.1.1.1"))
        assertNull(IpMath.parseIpv4("01.2.3.4"))
        assertNull(IpMath.parseIpv4("1.2.3"))
        assertNull(IpMath.parseIpv4("1.2.3.4.5"))
        assertNull(IpMath.parseIpv4("a.b.c.d"))
        assertEquals("1.2.3.4", IpMath.formatIpv4(0x01020304L))
    }

    @Test
    fun cidrParsing() {
        val range = IpMath.parseCidr("10.0.0.5/24")!!
        assertEquals(IpMath.parseIpv4("10.0.0.0"), range.start)
        assertEquals(IpMath.parseIpv4("10.0.0.255"), range.end)
        val all = IpMath.parseCidr("0.0.0.0/0")!!
        assertEquals(0L, all.start)
        assertEquals(IpMath.IPV4_MAX, all.end)
        val single = IpMath.parseCidr("1.2.3.4")!!
        assertEquals(single.start, single.end)
        assertNull(IpMath.parseCidr("10.0.0.0/33"))
        assertNull(IpMath.parseCidr("10.0.0.0/x"))
        assertNull(IpMath.parseCidr("bogus"))
    }

    @Test
    fun ipv6ParsingAndFormatting() {
        val loopback = IpMath.parseIpv6("::1")!!
        assertEquals(0L, loopback.first)
        assertEquals(1L, loopback.second)
        assertEquals("::1", IpMath.formatIpv6(loopback.first, loopback.second))

        val doc = IpMath.parseIpv6("2001:db8::1")!!
        assertEquals("2001:db8::1", IpMath.formatIpv6(doc.first, doc.second))

        val mapped = IpMath.parseIpv6("::ffff:1.2.3.4")!!
        assertEquals(0xFFFF01020304L, mapped.second)

        val full = IpMath.parseIpv6("2606:4700:4700:0000:0000:0000:0000:1111")!!
        assertEquals("2606:4700:4700::1111", IpMath.formatIpv6(full.first, full.second))

        assertNull(IpMath.parseIpv6("1.2.3.4"))
        assertNull(IpMath.parseIpv6("2001:::1"))
        assertNull(IpMath.parseIpv6("gggg::1"))
        assertNull(IpMath.parseIpv6("fe80::1%eth0"))
    }

    @Test
    fun cidr6Parsing() {
        val range = IpMath.parseCidr6("2001:db8:abcd::/32")!!
        assertEquals(IpMath.parseIpv6("2001:db8::"), range.startHi to range.startLo)
        assertEquals(IpMath.parseIpv6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), range.endHi to range.endLo)
        assertTrue(range.contains(IpMath.parseIpv6("2001:db8::1")!!.first, IpMath.parseIpv6("2001:db8::1")!!.second))
        val single = IpMath.parseCidr6("::1")!!
        assertEquals(single.startHi, single.endHi)
        assertNull(IpMath.parseCidr6("2001:db8::/129"))
    }

    @Test
    fun hostNormalization() {
        assertEquals("evil.example.com", IpMath.normalizeHost("EVIL.Example.COM."))
        assertEquals("evil.example.com", IpMath.normalizeHost("evil.example.com:443"))
        assertEquals("evil.example.com", IpMath.normalizeHost("https://user@evil.example.com/path?q=1"))
        assertEquals("2001:db8::1", IpMath.normalizeHost("[2001:0db8::1]:443"))
        assertEquals("1.2.3.4", IpMath.normalizeHost("1.2.3.4"))
        assertNull(IpMath.normalizeHost("not a host"))
        assertNull(IpMath.normalizeHost(""))
        assertEquals("evil.example.com", IpMath.hostFromUrl("http://evil.example.com:8080/payload.exe"))
        assertEquals(
            listOf("a.b.evil.com", "b.evil.com", "evil.com"),
            IpMath.hostChain("a.b.evil.com"),
        )
    }

    // -----------------------------------------------------------------------
    // Spamhaus
    // -----------------------------------------------------------------------

    @Test
    fun spamhausJsonParsing() {
        val text = """
            {"type":"metadata","timestamp":"2026-12-07T00:00:00Z","copyright":"(c) 2026 The Spamhaus Project LLC"}
            {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
            {"cidr":"223.255.254.0/24","sblid":"SBL257727"}
            {"cidr":"bogus","sblid":"SBL0"}
            not json at all
        """.trimIndent()
        val parsed = FeedParsers.parseSpamhausDropJson(text)
        assertEquals(2, parsed.ipRanges.size)
        assertEquals("SBL256894", parsed.ipRanges[0].reference)
        assertEquals("2026-12-07T00:00:00Z", parsed.listDate)
        assertTrue(parsed.copyrightText!!.contains("Spamhaus"))
    }

    @Test
    fun spamhausTxtParsing() {
        val text = """
            ; Spamhaus DROP List 2026/12/07 - (c) 2026 The Spamhaus Project LLC
            ; https://www.spamhaus.org/drop/drop.txt
            1.10.16.0/20 ; SBL256894
            223.255.254.0/24 ; SBL257727
            ; EOF
        """.trimIndent()
        val parsed = FeedParsers.parseSpamhausDropTxt(text)
        assertEquals(2, parsed.ipRanges.size)
        assertEquals("2026/12/07", parsed.listDate)
        assertTrue(parsed.copyrightText!!.contains("Spamhaus DROP List"))
    }

    @Test
    fun spamhausV6JsonParsing() {
        val text = """
            {"type":"metadata","timestamp":"2026-12-07T00:00:00Z","copyright":"(c) 2026 The Spamhaus Project LLC"}
            {"cidr":"2001:db8:bad::/48","sblid":"SBL999"}
        """.trimIndent()
        val parsed = FeedParsers.parseSpamhausDropV6Json(text)
        assertEquals(1, parsed.ip6Ranges.size)
        assertEquals("SBL999", parsed.ip6Ranges[0].reference)
    }

    @Test
    fun csvLineSplitting() {
        assertEquals(
            listOf("a", "b,c", "d\"e", "f"),
            FeedParsers.splitCsvLine("\"a\",\"b,c\",\"d\"\"e\",f"),
        )
    }

    // -----------------------------------------------------------------------
    // Phishing.Database
    // -----------------------------------------------------------------------

    @Test
    fun phishingDomainsParsing() {
        val text = """
            evil.example.com
            BAD.Example.NET
            # comment
            not a domain
            singlelabel
            http://phish.example.org/login
            185.220.101.4
        """.trimIndent()
        val parsed = FeedParsers.parsePhishingDomains(text)
        assertEquals(
            setOf("evil.example.com", "bad.example.net", "phish.example.org"),
            parsed.hosts.keys,
        )
        assertEquals(setOf("185.220.101.4"), parsed.ips.keys)
    }

    // -----------------------------------------------------------------------
    // Keyless v2.1.1 feeds (CERT.PL / Block List Project / CyberHost /
    // blocklist.de) — all parse through the plain domain/IP list parser.
    // -----------------------------------------------------------------------

    @Test
    fun certPlPlainDomainListParsing() {
        val parsed = FeedParsers.parsePhishingDomains(
            """
            # CERT.PL Warning List sample
            evil.example.com
            phish.example.net

            login.evil.example.com
            """.trimIndent(),
        )
        assertEquals(3, parsed.hosts.size)
        assertTrue(parsed.hosts.containsKey("evil.example.com"))
        assertTrue(parsed.ips.isEmpty())
    }

    @Test
    fun blocklistDeIpListParsing() {
        val parsed = FeedParsers.parsePhishingDomains(
            """
            185.220.101.4
            45.155.204.7
            185.220.101.4
            """.trimIndent(),
        )
        assertEquals(2, parsed.ips.size)
        assertTrue(parsed.hosts.isEmpty())
    }

    @Test
    fun urlShapedLinesReduceToHosts() {
        val parsed = FeedParsers.parsePhishingDomains(
            "https://phish.example.com/login?x=1",
        )
        assertTrue(parsed.hosts.containsKey("phish.example.com"))
    }

    @Test
    fun mixedDomainListFormatsParseTogether() {
        // Worker M regression: DOMAIN_LIST feeds mix plain
        // lines, hosts-format lines (Block List Project),
        // URL-shaped lines and trailing comments. The sinkhole
        // address itself is never an entry, and a comment token
        // is never the candidate.
        val parsed = FeedParsers.parsePhishingDomains(
            """
            # mixed sample
            plain.example.com
            0.0.0.0 hosts.example.net
            127.0.0.1 loopback-host.example.org
            https://url.example.com/login
            commented.example.com # trailing note
            0.0.0.0 commented-host.example.net # trailing note
            0.0.0.0
            185.220.101.4
            """.trimIndent(),
        )
        assertEquals(
            setOf(
                "plain.example.com",
                "hosts.example.net",
                "loopback-host.example.org",
                "url.example.com",
                "commented.example.com",
                "commented-host.example.net",
            ),
            parsed.hosts.keys,
        )
        assertEquals(setOf("185.220.101.4"), parsed.ips.keys)
    }

    @Test
    fun junkLinesAreIgnored() {
        val parsed = FeedParsers.parsePhishingDomains(
            """
            not a domain
            ;; comment
            localhost
            """.trimIndent(),
        )
        assertTrue(parsed.hosts.isEmpty())
        assertTrue(parsed.ips.isEmpty())
    }
}
