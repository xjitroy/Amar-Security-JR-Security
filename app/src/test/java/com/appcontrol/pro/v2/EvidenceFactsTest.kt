package com.appcontrol.pro.v2

import com.appcontrol.pro.ui.v2.state.BatteryUsageRank
import com.appcontrol.pro.ui.v2.state.batteryBadgeVisible
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.BatteryUnchangeableReason
import com.appcontrol.pro.v2.engine.NonThreatLogic
import com.appcontrol.pro.v2.engine.ScanThresholds
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Checker round-1 fixes (Role 3): structured evidence facts
 * for localized rendering (D-7), verified Disable
 * availability (D-2), battery badge suppression (A-4).
 */
class EvidenceFactsTest {

    private fun app(pkg: String = "com.example.app") = AppRef(
        packageName = pkg,
        label = "Example",
        uid = 10123,
        isSystem = false,
        versionCode = 1L,
        installer = "com.android.vending",
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = true,
    )

    @Test
    fun excessBgDataCarriesStructuredFacts() {
        val now = 100L * 24 * 60 * 60 * 1000
        val danger = ScanThresholds.excessBgDataDanger(
            app = app(),
            bgBytes7d = 80L * 1024 * 1024,
            totalBytes7d = 100L * 1024 * 1024,
            lastUsedMs = now - 5L * 24 * 60 * 60 * 1000,
            nowMs = now,
        )
        assertNotNull(danger)
        val facts = danger!!.evidenceFacts
        assertNotNull(facts)
        assertEquals(80L * 1024 * 1024, facts!!.bgBytes7d)
        assertEquals(100L * 1024 * 1024, facts.totalBytes7d)
        assertEquals(80, facts.bgSharePercent)
        assertEquals(5, facts.lastOpenedDaysAgo)
    }

    @Test
    fun excessNotificationsCarryStructuredFacts() {
        val danger = ScanThresholds.excessNotificationsDanger(
            app = app(),
            newPerDay = 142.0,
            eventsPerDay = 320.0,
        )
        assertNotNull(danger)
        val facts = danger!!.evidenceFacts
        assertNotNull(facts)
        assertEquals(142.0, facts!!.notifNewPerDay!!, 0.001)
        assertEquals(320.0, facts.notifEventsPerDay!!, 0.001)
        assertNotNull(facts.notifThreshold)
    }

    @Test
    fun excessBgBatteryCarriesStructuredFacts() {
        val now = 100L * 24 * 60 * 60 * 1000
        val danger = ScanThresholds.excessBgBatteryDanger(
            app = app(),
            wakelockMinPer24h = 90.0,
            alarmWakeupsPerDay = 600.0,
            batteryWhitelisted = false,
            standbyBucket = 45,
            lastUsedMs = now - 4L * 24 * 60 * 60 * 1000,
            nowMs = now,
        )
        assertNotNull(danger)
        val facts = danger!!.evidenceFacts
        assertNotNull(facts)
        assertEquals(90.0, facts!!.wakelockMinPer24h!!, 0.001)
        assertEquals(600.0, facts.alarmWakeupsPerDay!!, 0.001)
        assertEquals(45, facts.standbyBucket)
        assertEquals(4, facts.lastOpenedDaysAgo)
    }

    @Test
    fun hiddenAppCarriesOriginFacts() {
        val hidden = app().copy(hasLauncher = false, installer = null)
        val danger = ScanThresholds.hiddenDanger(hidden)
        assertNotNull(danger)
        val facts = danger!!.evidenceFacts
        assertNotNull(facts)
        assertEquals("UNKNOWN", facts!!.origin)
    }

    @Test
    fun disableableRuleMatchesVerifiedAvailability() {
        assertTrue(NonThreatLogic.isDisableable(null))
        assertTrue(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.FIXED_EXEMPTION),
        )
        assertFalse(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.SYSTEM_UID),
        )
        assertFalse(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.PERSISTENT),
        )
        assertFalse(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.ROLE_HOLDER),
        )
        assertFalse(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.DEVICE_OWNER),
        )
        assertFalse(
            NonThreatLogic.isDisableable(BatteryUnchangeableReason.PACKAGE_MISSING),
        )
    }

    @Test
    fun badgeSuppressesSubDecimalTotals() {
        assertFalse(
            batteryBadgeVisible(
                BatteryUsageRank(batteryBgPercent = 0.02, batteryFgPercent = 0.01),
            ),
        )
        assertFalse(batteryBadgeVisible(BatteryUsageRank()))
        assertTrue(
            batteryBadgeVisible(
                BatteryUsageRank(batteryBgPercent = 0.04, batteryFgPercent = 0.02),
            ),
        )
        assertTrue(
            batteryBadgeVisible(
                BatteryUsageRank(batteryBgPercent = 1.1, batteryFgPercent = 2.1),
            ),
        )
    }
}
