package `in`.amar.security
import org.junit.Assert.*
import org.junit.Test
class PublicNetworkIntelligenceTest{
    @Test fun recommendedFeed(){
        val h="# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)\n"
        assertEquals(setOf("192.0.2.1"),PublicNetworkIntelligence.parseIpFeed(h+"192.0.2.1\n# END 1 entries\n"))
        assertTrue(PublicNetworkIntelligence.parseIpFeed(h+"# END 0 entries\n").isEmpty())
        assertFalse(PublicNetworkIntelligence.validIpv4("256.0.0.1"))
    }
    @Test(expected=IllegalStateException::class) fun truncatedFeed(){
        PublicNetworkIntelligence.parseIpFeed("# Feodo Tracker Botnet C2 IP Blocklist (recommended)\n192.0.2.1\n")
    }
    @Test fun exactDomainOnly(){
        val text=(1..100).joinToString("\n"){"site$it.example"}
        val rows=PublicNetworkIntelligence.parseDomainFeed(text)
        assertEquals(100,rows.size)
        assertTrue("site1.example" in rows)
        assertFalse("not-site1.example" in rows)
        assertFalse("other.site1.example" in rows)
    }
}
