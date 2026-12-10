package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.data.Parsers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetPolicyParserTest {

    @Test
    fun blacklistWithUids() {
        val out = "Restrict background blacklisted UIDs: 10446 10512 10601"
        assertEquals(setOf(10446, 10512, 10601), Parsers.parseNetPolicyUidList(out))
    }

    @Test
    fun blacklistNone() {
        val out = "Restrict background blacklisted UIDs: none"
        assertEquals(emptySet<Int>(), Parsers.parseNetPolicyUidList(out))
    }

    @Test
    fun whitelistWithUids() {
        val out = "Restrict background whitelisted UIDs: 10001"
        assertEquals(setOf(10001), Parsers.parseNetPolicyUidList(out))
    }

    @Test
    fun extraWhitespaceAndNewlines() {
        val out = "Restrict background blacklisted UIDs:   10446   10512 \n"
        assertEquals(setOf(10446, 10512), Parsers.parseNetPolicyUidList(out))
    }

    @Test
    fun blankAndNullOutput() {
        assertEquals(emptySet<Int>(), Parsers.parseNetPolicyUidList(""))
        assertEquals(emptySet<Int>(), Parsers.parseNetPolicyUidList(null))
        assertEquals(emptySet<Int>(), Parsers.parseNetPolicyUidList("no colon here"))
    }

    @Test
    fun dataSaverTrue() {
        assertEquals(true, Parsers.parseDataSaverEnabled("Restrict background: true"))
    }

    @Test
    fun dataSaverFalse() {
        assertEquals(false, Parsers.parseDataSaverEnabled("Restrict background: false"))
    }

    @Test
    fun dataSaverUnknownIsNull() {
        assertNull(Parsers.parseDataSaverEnabled("unexpected output"))
        assertNull(Parsers.parseDataSaverEnabled(""))
        assertNull(Parsers.parseDataSaverEnabled(null))
    }

    @Test
    fun whitelistUserAndSystemEntries() {
        val out = """
            user,com.example.chat
            system,com.android.systemui
            user,com.example.mail
        """.trimIndent()
        val parsed = Parsers.parseWhitelist(out)
        assertEquals(setOf("com.example.chat", "com.example.mail"), parsed.userEntries)
        assertEquals(setOf("com.android.systemui"), parsed.systemEntries)
        assertTrue(parsed.contains("com.example.chat"))
        assertTrue(parsed.isSystemEntry("com.android.systemui"))
        assertFalse(parsed.isSystemEntry("com.example.chat"))
        assertFalse(parsed.contains("com.example.other"))
    }

    @Test
    fun whitelistBarePackageLinesCountAsUser() {
        val parsed = Parsers.parseWhitelist("com.example.legacy\n")
        assertEquals(setOf("com.example.legacy"), parsed.userEntries)
    }

    @Test
    fun standbyBucketParsesBareInteger() {
        assertEquals(45, Parsers.parseStandbyBucket("45"))
        assertEquals(10, Parsers.parseStandbyBucket("10\n"))
        assertEquals(5, Parsers.parseStandbyBucket("5"))
        assertNull(Parsers.parseStandbyBucket(""))
        assertNull(Parsers.parseStandbyBucket(null))
        assertNull(Parsers.parseStandbyBucket("unknown"))
    }

    @Test
    fun packageListParsesPackagePrefixLines() {
        val out = """
            package:com.example.one
            package:com.example.two
        """.trimIndent()
        assertEquals(
            setOf("com.example.one", "com.example.two"),
            Parsers.parsePackageList(out),
        )
        assertEquals(emptySet<String>(), Parsers.parsePackageList(""))
    }

    @Test
    fun postNotificationsGrantedParsing() {
        val grantedOut = """
            requested permissions:
              android.permission.INTERNET
              android.permission.POST_NOTIFICATIONS: granted=true
        """.trimIndent()
        assertEquals(true, Parsers.parsePostNotificationsGranted(grantedOut))

        val revokedOut = "android.permission.POST_NOTIFICATIONS: granted=false"
        assertEquals(false, Parsers.parsePostNotificationsGranted(revokedOut))

        val absentOut = "android.permission.INTERNET: granted=true"
        assertNull(Parsers.parsePostNotificationsGranted(absentOut))
    }

    @Test
    fun roleHoldersParsing() {
        val out = """
            com.example.launcher
            com.example.other
            not a package line
        """.trimIndent()
        assertEquals(
            listOf("com.example.launcher", "com.example.other"),
            Parsers.parseRoleHolders(out),
        )
        assertEquals(emptyList<String>(), Parsers.parseRoleHolders(""))
    }
}
