package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PackageSnapshotEntry
import com.appcontrol.pro.v2.offline.OfflineMatch
import com.appcontrol.pro.v2.offline.OfflineVerdict
import com.appcontrol.pro.v2.data.db.SnapshotStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Scan scheduling (Jit, 8 Dec 00:13): full scans run automatically
 * every 14 days by default (7/14/30 configurable); opening the app
 * never rescans inside the interval; small changes (permission
 * grants, admin activation) trigger targeted re-checks only;
 * downloads scan individually; low battery defers automatic scans.
 */
class ScanScheduleTest {

    private val dayMs = 86_400_000L
    private val now = 1_700_000_000_000L

    @Test
    fun neverScannedIsDue() {
        assertTrue(ScanSchedule.isDue(null, now, 14))
        assertTrue(ScanSchedule.isDue(0L, now, 14))
    }

    @Test
    fun insideIntervalNotDue() {
        val last = now - 13 * dayMs
        assertFalse(ScanSchedule.isDue(last, now, 14))
        assertTrue(ScanSchedule.isDue(last, now, 7))
    }

    @Test
    fun intervalElapsedIsDue() {
        assertTrue(ScanSchedule.isDue(now - 14 * dayMs, now, 14))
        assertTrue(ScanSchedule.isDue(now - 31 * dayMs, now, 30))
        assertFalse(ScanSchedule.isDue(now - 29 * dayMs, now, 30))
    }

    @Test
    fun nextAutoScanComputed() {
        assertEquals(
            now + 14 * dayMs,
            ScanSchedule.nextAutoScanMs(now, 14),
        )
        assertNull(ScanSchedule.nextAutoScanMs(null, 14))
    }

    @Test
    fun intervalSanitizedToOptions() {
        assertEquals(7, ScanSchedule.sanitizeInterval(7))
        assertEquals(30, ScanSchedule.sanitizeInterval(30))
        assertEquals(14, ScanSchedule.sanitizeInterval(5))
        assertEquals(14, ScanSchedule.sanitizeInterval(365))
    }

    @Test
    fun lowBatteryDefersAutomaticOnly() {
        assertTrue(ScanSchedule.shouldDeferForBattery(10, charging = false))
        assertFalse(ScanSchedule.shouldDeferForBattery(10, charging = true))
        assertFalse(ScanSchedule.shouldDeferForBattery(15, charging = false))
        assertFalse(ScanSchedule.shouldDeferForBattery(80, charging = false))
    }

    @Test
    fun automaticGateCombinesDueAndBattery() {
        val last = now - 20 * dayMs
        assertTrue(
            ScanSchedule.automaticScanAllowed(last, now, 14, 80, charging = false),
        )
        assertFalse(
            ScanSchedule.automaticScanAllowed(last, now, 14, 10, charging = false),
        )
        assertTrue(
            ScanSchedule.automaticScanAllowed(last, now, 14, 10, charging = true),
        )
        assertFalse(
            ScanSchedule.automaticScanAllowed(now - dayMs, now, 14, 80, charging = false),
        )
    }

    // -- Targeted change detection -------------------------------------

    private fun app(pkg: String): AppRef = AppRef(
        packageName = pkg, label = pkg, uid = 10123, isSystem = false,
        versionCode = 1L, installer = "com.android.vending",
        firstInstallMs = 0L, lastUpdateMs = 100L, hasLauncher = true,
    )

    private fun entry(
        pkg: String,
        permDigest: String = "p1",
        flagsDigest: String = "0,0,0,0",
    ): PackageSnapshotEntry = PackageSnapshotEntry(
        packageName = pkg,
        versionCode = 1L,
        firstInstallMs = 0L,
        lastUpdateMs = 100L,
        signingDigest = "sig",
        permDigest = permDigest,
        flagsDigest = flagsDigest,
    )

    @Test
    fun permissionChangeTriggersTargetedRecheckOnly() {
        val previous = mapOf("com.example.app" to entry("com.example.app"))
        val diff = SnapshotStore.diffAgainst(
            previous,
            listOf(app("com.example.app")),
            digests = mapOf("com.example.app" to ("p2" to "0,0,0,0")),
        )
        assertEquals(listOf("com.example.app"), diff.permissionChangedPackages)
        assertTrue(diff.newPackages.isEmpty())
        assertTrue(diff.updatedPackages.isEmpty())
        assertEquals(listOf("com.example.app"), diff.changedPackages)
    }

    @Test
    fun adminActivationTriggersTargetedRecheck() {
        val previous = mapOf("com.example.app" to entry("com.example.app"))
        val diff = SnapshotStore.diffAgainst(
            previous,
            listOf(app("com.example.app")),
            digests = mapOf("com.example.app" to ("p1" to "1,0,0,0")),
        )
        assertEquals(listOf("com.example.app"), diff.permissionChangedPackages)
    }

    @Test
    fun unchangedDigestsProduceNoWork() {
        val previous = mapOf("com.example.app" to entry("com.example.app"))
        val diff = SnapshotStore.diffAgainst(
            previous,
            listOf(app("com.example.app")),
            digests = mapOf("com.example.app" to ("p1" to "0,0,0,0")),
        )
        assertFalse(diff.hasChanges)
    }

    @Test
    fun legacySnapshotWithoutDigestsDoesNotFalseTrigger() {
        val previous = mapOf(
            "com.example.app" to entry("com.example.app", permDigest = "", flagsDigest = ""),
        )
        val diff = SnapshotStore.diffAgainst(
            previous,
            listOf(app("com.example.app")),
            digests = mapOf("com.example.app" to ("p9" to "1,1,1,1")),
        )
        assertTrue(diff.permissionChangedPackages.isEmpty())
    }

    // -- Download danger builder ----------------------------------------

    @Test
    fun downloadDangerBuiltFromMatches() {
        val verdict = OfflineVerdict(
            packageName = "com.evil.dropper",
            sha256 = "deadbeef",
            matches = listOf(
                OfflineMatch(
                    source = "eset", matchKind = "hash",
                    ruleOrIndicator = "deadbeef",
                    severity = DangerSeverity.CRITICAL,
                    evidence = "known malware",
                ),
            ),
            scannedMs = now,
            error = null,
        )
        val danger = DownloadDanger.build(
            "com.evil.dropper", "Evil Dropper", "free-game.apk", verdict,
        )
        assertTrue(danger != null)
        assertEquals("download-com.evil.dropper", danger!!.id)
        assertEquals(DangerSeverity.CRITICAL, danger.severity)
        assertTrue(danger.evidence.contains("free-game.apk"))
        assertTrue(danger.evidence.contains("deadbeef"))
    }

    @Test
    fun cleanDownloadProducesNoDanger() {
        val verdict = OfflineVerdict(
            packageName = "com.clean.app",
            sha256 = "cafe",
            matches = emptyList(),
            scannedMs = now,
            error = null,
        )
        assertNull(DownloadDanger.build("com.clean.app", "Clean", "clean.apk", verdict))
    }

    // -- v2.1.7: stop/failure suppression (Jit's repeat-scan loop) --

    @Test
    fun recentStopSuppressesAutomaticScan() {
        val last = now - 20 * dayMs // due
        val stopped1hAgo = now - 60 * 60 * 1000L
        assertFalse(
            ScanSchedule.automaticScanAllowed(
                last, now, 14, 80, charging = false,
                lastStoppedMs = stopped1hAgo,
            ),
        )
        assertEquals(
            ScanSchedule.AutomaticScanDecision.DEFER_RECENT_STOP,
            ScanSchedule.automaticScanDecision(
                last, now, 14, 80, charging = false,
                lastStoppedMs = stopped1hAgo,
            ),
        )
        val stopped13hAgo = now - 13 * 60 * 60 * 1000L
        assertTrue(
            ScanSchedule.automaticScanAllowed(
                last, now, 14, 80, charging = false,
                lastStoppedMs = stopped13hAgo,
            ),
        )
    }

    @Test
    fun recentFailureBacksOffAutomaticScan() {
        val last = now - 20 * dayMs
        val failed10mAgo = now - 10 * 60 * 1000L
        assertFalse(
            ScanSchedule.automaticScanAllowed(
                last, now, 14, 80, charging = false,
                lastFailedMs = failed10mAgo,
            ),
        )
        assertEquals(
            ScanSchedule.AutomaticScanDecision.DEFER_RECENT_FAILURE,
            ScanSchedule.automaticScanDecision(
                last, now, 14, 80, charging = false,
                lastFailedMs = failed10mAgo,
            ),
        )
        val failed31mAgo = now - 31 * 60 * 1000L
        assertTrue(
            ScanSchedule.automaticScanAllowed(
                last, now, 14, 80, charging = false,
                lastFailedMs = failed31mAgo,
            ),
        )
    }

    @Test
    fun nextAutoScanHonoursSuppression() {
        val last = now - 20 * dayMs // overdue: due was 6 days ago
        val stopped1hAgo = now - 60 * 60 * 1000L
        // Next automatic scan is the suppression end, not "now".
        assertEquals(
            stopped1hAgo + ScanSchedule.STOP_SUPPRESS_MS,
            ScanSchedule.nextAutoScanMs(last, 14, stopped1hAgo, 0L, now),
        )
        val failed10mAgo = now - 10 * 60 * 1000L
        assertEquals(
            failed10mAgo + ScanSchedule.FAILED_BACKOFF_MS,
            ScanSchedule.nextAutoScanMs(last, 14, 0L, failed10mAgo, now),
        )
        // Not due + no suppression: plain due date.
        val recent = now - 2 * dayMs
        assertEquals(
            recent + 14 * dayMs,
            ScanSchedule.nextAutoScanMs(recent, 14, 0L, 0L, now),
        )
        // Never scanned + no suppression: due now (null).
        assertNull(ScanSchedule.nextAutoScanMs(null, 14, 0L, 0L, now))
        // Never scanned + recent stop: suppression end.
        assertEquals(
            stopped1hAgo + ScanSchedule.STOP_SUPPRESS_MS,
            ScanSchedule.nextAutoScanMs(null, 14, stopped1hAgo, 0L, now),
        )
    }

    @Test
    fun decisionOrderNotDueBeatsSuppression() {
        val recent = now - 2 * dayMs
        assertEquals(
            ScanSchedule.AutomaticScanDecision.NOT_DUE,
            ScanSchedule.automaticScanDecision(
                recent, now, 14, 80, charging = false,
                lastStoppedMs = now - 60_000L,
                lastFailedMs = now - 60_000L,
            ),
        )
        assertEquals(
            ScanSchedule.AutomaticScanDecision.RUN,
            ScanSchedule.automaticScanDecision(
                now - 20 * dayMs, now, 14, 80, charging = false,
            ),
        )
    }
}
