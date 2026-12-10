package com.appcontrol.pro.v2.vpnmode

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Banking-app detection + bypass suggestions (v2.1.1, Jit 23:28):
 * known Indian banking/UPI packages are suggested for split-tunnel
 * bypass; the user confirms per app (never silent).
 */
class BankingAppsTest {

    @Test
    fun knownBankingPackagesDetected() {
        assertTrue(BankingApps.isKnownBankingPackage("com.phonepe.app"))
        assertTrue(BankingApps.isKnownBankingPackage("com.google.android.apps.nbu.paisa.user"))
        assertTrue(BankingApps.isKnownBankingPackage("com.sbi.lotusintouch"))
        assertTrue(BankingApps.isKnownBankingPackage("in.org.npci.upiapp"))
    }

    @Test
    fun nonBankingPackagesNotDetected() {
        assertFalse(BankingApps.isKnownBankingPackage("com.example.game"))
        assertFalse(BankingApps.isKnownBankingPackage("org.telegram.messenger"))
    }

    @Test
    fun whatsappExcludedDespiteWhatsappPay() {
        // WhatsApp Pay rides inside WhatsApp; bypassing all of
        // WhatsApp would hide its traffic from inspection.
        assertFalse(BankingApps.isKnownBankingPackage("com.whatsapp"))
    }

    @Test
    fun suggestionsExcludeAlreadyBypassedAndNonBanking() {
        val installed = listOf(
            "com.phonepe.app",
            "com.sbi.lotusintouch",
            "com.example.game",
            "com.whatsapp",
            "com.phonepe.app", // duplicate install entry
        )
        val suggestions = BankingApps.suggestBypassCandidates(
            installed = installed,
            alreadyBypassed = setOf("com.sbi.lotusintouch"),
        )
        assertEquals(listOf("com.phonepe.app"), suggestions)
    }

    @Test
    fun suggestionsEmptyWhenAllBypassed() {
        val suggestions = BankingApps.suggestBypassCandidates(
            installed = listOf("com.phonepe.app"),
            alreadyBypassed = setOf("com.phonepe.app"),
        )
        assertTrue(suggestions.isEmpty())
    }
}
