package com.appcontrol.pro.v2.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unified scheduling (v2.1.3, Worker B): one automatic full-scan
 * system (7/14/30 days, default 14) replaces the duplicate Smart
 * Run interval radios. Covers the legacy-preference migration
 * mapping and the automatic-scan decision used by the schedule
 * worker.
 */
class UnifiedScanScheduleTest {

    // -----------------------------------------------------------------------
    // Migration mapping: legacy Smart Run interval → unified interval
    // -----------------------------------------------------------------------

    @Test
    fun weeklyDailyCustomMapToSevenDays() {
        assertEquals(7, UnifiedScanMigration.mappedIntervalDays("WEEKLY"))
        assertEquals(7, UnifiedScanMigration.mappedIntervalDays("DAILY"))
        assertEquals(7, UnifiedScanMigration.mappedIntervalDays("CUSTOM"))
    }

    @Test
    fun monthlyMapsToThirtyDays() {
        assertEquals(30, UnifiedScanMigration.mappedIntervalDays("MONTHLY"))
    }

    @Test
    fun automaticDisabledAndUnknownKeepSettingsValue() {
        // AUTOMATIC / absent / unknown → no mapping: the unified
        // interval stays at the Settings value (default 14) and
        // targeted scans keep following the toggles. A legacy
        // "Disabled" schedule still gets automatic full scans —
        // no user silently loses protection.
        assertNull(UnifiedScanMigration.mappedIntervalDays("AUTOMATIC"))
        assertNull(UnifiedScanMigration.mappedIntervalDays(null))
        assertNull(UnifiedScanMigration.mappedIntervalDays(""))
        assertNull(UnifiedScanMigration.mappedIntervalDays("SOMETHING_ELSE"))
    }

    @Test
    fun migrationMappingToleratesCaseAndWhitespace() {
        assertEquals(7, UnifiedScanMigration.mappedIntervalDays(" weekly "))
        assertEquals(30, UnifiedScanMigration.mappedIntervalDays("monthly"))
    }

    @Test
    fun mappedIntervalsAreValidUnifiedOptions() {
        for (legacy in listOf("WEEKLY", "DAILY", "CUSTOM", "MONTHLY")) {
            val mapped = UnifiedScanMigration.mappedIntervalDays(legacy)
            assertTrue("$legacy → $mapped", mapped in ScanSchedule.INTERVAL_OPTIONS)
        }
        assertEquals(14, ScanSchedule.DEFAULT_INTERVAL_DAYS)
    }

    @Test
    fun unifiedDefaultsKeepProtectionOn() {
        // Fresh installs and migrated users alike: automatic
        // protection, danger notifications and new-app checks on.
        assertTrue(SmartRunSettings.DEFAULT.enabled)
        assertTrue(SmartRunSettings.DEFAULT.notifyOnDanger)
        assertTrue(SmartRunSettings.DEFAULT.scanOnNewApp)
    }

    // -----------------------------------------------------------------------
    // Automatic-scan decision (due-check worker)
    // -----------------------------------------------------------------------

    private val dayMs = 86_400_000L
    private val now = 1_800_000_000_000L

    @Test
    fun neverScannedIsDueAndRuns() {
        assertEquals(
            ScanSchedule.AutomaticScanDecision.RUN,
            ScanSchedule.automaticScanDecision(null, now, 14, batteryPct = 80, charging = false),
        )
        assertEquals(
            ScanSchedule.AutomaticScanDecision.RUN,
            ScanSchedule.automaticScanDecision(0L, now, 14, batteryPct = 80, charging = false),
        )
    }

    @Test
    fun insideIntervalIsNotDue() {
        val last = now - 3 * dayMs
        assertEquals(
            ScanSchedule.AutomaticScanDecision.NOT_DUE,
            ScanSchedule.automaticScanDecision(last, now, 14, batteryPct = 80, charging = false),
        )
        // 8 days at the 7-day interval is due…
        val eightDaysAgo = now - 8 * dayMs
        assertEquals(
            ScanSchedule.AutomaticScanDecision.RUN,
            ScanSchedule.automaticScanDecision(eightDaysAgo, now, 7, batteryPct = 80, charging = false),
        )
        // …but not at the 30-day interval.
        assertEquals(
            ScanSchedule.AutomaticScanDecision.NOT_DUE,
            ScanSchedule.automaticScanDecision(eightDaysAgo, now, 30, batteryPct = 80, charging = false),
        )
    }

    @Test
    fun lowBatteryDefersDueScanUnlessCharging() {
        val last = now - 20 * dayMs
        assertEquals(
            ScanSchedule.AutomaticScanDecision.DEFER_LOW_BATTERY,
            ScanSchedule.automaticScanDecision(last, now, 14, batteryPct = 10, charging = false),
        )
        assertEquals(
            ScanSchedule.AutomaticScanDecision.RUN,
            ScanSchedule.automaticScanDecision(last, now, 14, batteryPct = 10, charging = true),
        )
        // Not-due wins over battery: no deferral noise inside the interval.
        assertEquals(
            ScanSchedule.AutomaticScanDecision.NOT_DUE,
            ScanSchedule.automaticScanDecision(now - dayMs, now, 14, batteryPct = 5, charging = false),
        )
    }

    @Test
    fun decisionAgreesWithAutomaticScanAllowed() {
        val cases = listOf(
            Triple(null, 80, false),
            Triple(now - 20 * dayMs, 80, false),
            Triple(now - 20 * dayMs, 5, false),
            Triple(now - dayMs, 80, false),
        )
        for ((last, battery, charging) in cases) {
            val allowed = ScanSchedule.automaticScanAllowed(last, now, 14, battery, charging)
            val decision = ScanSchedule.automaticScanDecision(last, now, 14, battery, charging)
            assertEquals(
                "last=$last battery=$battery",
                allowed,
                decision == ScanSchedule.AutomaticScanDecision.RUN,
            )
        }
    }
}
