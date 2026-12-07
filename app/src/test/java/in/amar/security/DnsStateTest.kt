package `in`.amar.security

import org.junit.Assert.*
import org.junit.Test

class DnsStateTest {
    @Test fun appliesHostBeforeStrictMode(){
        val before=DnsState(null,null)
        val after=DnsState("hostname","dns.adguard-dns.com")
        val steps=dnsSteps(before,after)
        assertEquals(listOf("private_dns_specifier","private_dns_mode"),steps.map{it.first})
        assertEquals(DnsState(null,after.host),steps.first().second)
        assertEquals(after,steps.last().second)
    }
    @Test fun restoresMissingKeysInSafeOrder(){
        val before=DnsState("hostname","family.adguard-dns.com")
        val after=DnsState(null,null)
        val steps=dnsSteps(before,after)
        assertEquals(listOf("private_dns_mode","private_dns_specifier"),steps.map{it.first})
        assertEquals(after,steps.last().second)
    }
    @Test fun switchesProviderWithoutModeWrite(){
        val before=DnsState("hostname","dns.adguard-dns.com")
        val after=DnsState("hostname","family.adguard-dns.com")
        assertEquals(listOf("private_dns_specifier" to after),dnsSteps(before,after))
    }
    @Test fun rejectsMalformedState(){
        assertFalse(DnsState("hostname",null).valid())
        assertFalse(DnsState("unknown",null).valid())
        listOf("https://dns.example.org","8.8.8.8","-bad.org","a..b","a.org;id","a.org\n").forEach{assertFalse(validDnsHost(it))}
        assertTrue(dnsPresets.all{validDnsHost(it.host)})
        assertEquals(8,dnsPresets.map{it.host}.distinct().size)
    }
    @Test fun recoveryOnlyRecognizesPlannedStates(){
        val before=DnsState("opportunistic",null)
        val after=DnsState("hostname","dns.adguard-dns.com")
        val journal=DnsJournal(before,before,after,"PENDING")
        assertEquals(setOf(before,DnsState("opportunistic",after.host),after),journal.candidates())
        assertFalse(DnsState("hostname","other.example.org") in journal.candidates())
    }
}
