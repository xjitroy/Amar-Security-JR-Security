package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.Parsers
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Strict Private DNS has no plaintext fallback, so only well-formed
 * LDH hostnames may ever reach `private_dns_specifier` (feasibility §5).
 */
class DnsHostnameValidatorTest {

    @Test
    fun acceptsProviderHostnames() {
        assertTrue(Parsers.isValidDnsHostname("dns.adguard-dns.com"))
        assertTrue(Parsers.isValidDnsHostname("dns.quad9.net"))
        assertTrue(Parsers.isValidDnsHostname("one.one.one.one"))
        assertTrue(Parsers.isValidDnsHostname("family.adguard-dns.com"))
        assertTrue(Parsers.isValidDnsHostname("dns.google"))
        assertTrue(Parsers.isValidDnsHostname("a.b"))
        assertTrue(Parsers.isValidDnsHostname("x1-y2.example-domain.org"))
    }

    @Test
    fun rejectsIpLiterals() {
        assertFalse(Parsers.isValidDnsHostname("1.1.1.1"))
        assertFalse(Parsers.isValidDnsHostname("8.8.8.8"))
        assertFalse(Parsers.isValidDnsHostname("192.168.1.1"))
        assertFalse(Parsers.isValidDnsHostname("2606:4700:4700::1111"))
        assertFalse(Parsers.isValidDnsHostname("::1"))
    }

    @Test
    fun rejectsSingleLabelAndNumericTld() {
        assertFalse(Parsers.isValidDnsHostname("localhost"))
        assertFalse(Parsers.isValidDnsHostname("example.123"))
        assertFalse(Parsers.isValidDnsHostname("123.456"))
    }

    @Test
    fun rejectsMalformedLabels() {
        assertFalse(Parsers.isValidDnsHostname("-bad.example.com"))
        assertFalse(Parsers.isValidDnsHostname("bad-.example.com"))
        assertFalse(Parsers.isValidDnsHostname("bad_label.example.com"))
        assertFalse(Parsers.isValidDnsHostname("bad label.example.com"))
        assertFalse(Parsers.isValidDnsHostname("example..com"))
        assertFalse(Parsers.isValidDnsHostname(".example.com"))
        assertFalse(Parsers.isValidDnsHostname("example.com."))
        assertFalse(Parsers.isValidDnsHostname("exam!ple.com"))
    }

    @Test
    fun rejectsEmptyAndOversized() {
        assertFalse(Parsers.isValidDnsHostname(null))
        assertFalse(Parsers.isValidDnsHostname(""))
        assertFalse(Parsers.isValidDnsHostname("   "))
        val longLabel = "a".repeat(64) + ".example.com"
        assertFalse(Parsers.isValidDnsHostname(longLabel))
        val longTotal = ("a".repeat(63) + ".").repeat(5) + "com"
        assertFalse(Parsers.isValidDnsHostname(longTotal))
    }

    @Test
    fun acceptsMaxLengthLabel() {
        assertTrue(Parsers.isValidDnsHostname("a".repeat(63) + ".example.com"))
    }
}
