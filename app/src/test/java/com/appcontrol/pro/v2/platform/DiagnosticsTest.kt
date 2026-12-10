package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Settings Problem Report (Jit, 9 Dec 2026): report
 * sections/truncation/redaction, problem-rule
 * classification, crash/error log cap + serialization.
 */
@RunWith(RobolectricTestRunner::class)
class DiagnosticsTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private fun snapshot(
        notifications: Boolean? = true,
        monitoringOn: Boolean? = true,
        vpnRunning: Boolean? = true,
        crash: CrashRecord? = null,
        checkpoint: Boolean = false,
        dmBusy: Boolean = false,
        feedsFailed: Int? = 0,
        scanDue: Boolean? = false,
        shizuku: Boolean? = true,
        errors: List<DiagnosticError> = emptyList(),
        events: List<NetworkEventLine> = emptyList(),
    ) = HealthSnapshot(
        versionName = "2.1.6", versionCode = 9,
        deviceModel = "vivo V2502", androidVersion = "16", sdk = 36,
        language = "en",
        notificationsEnabled = notifications,
        overlayPermitted = true,
        batteryOptimized = false,
        monitoringOn = monitoringOn,
        vpnRunning = vpnRunning,
        shizukuConnected = shizuku,
        islandMode = "AUTOMATIC",
        islandNativeSupported = true,
        islandNeedsOverlay = false,
        islandTemporarilyOff = false,
        lastScanMs = 1_000L, scanDue = scanDue,
        dbLastUpdatedMs = 2_000L, dbNextDueMs = null,
        feedsFailed = feedsFailed,
        threatCount = 1, reviewCount = 2, blockedCount = 1,
        blockedCountries = listOf("CN", "IR", "KP", "RU"),
        countryExceptions = 0,
        dangerModeBusy = dmBusy,
        dangerCheckpointExists = checkpoint,
        dangerSnapshotExists = false,
        dangerResumed = false,
        freeStorageBytes = 5_000_000_000L,
        lastCrash = crash,
        recentErrors = errors,
        recentEvents = events,
        checkedAtMs = 100_000L,
    )

    private fun crash() = CrashRecord(
        timeMs = 90_000L, versionName = "2.1.6", versionCode = 9,
        threadName = "main", exceptionClass = "java.lang.IllegalStateException",
        message = "boom", topFrames = listOf("a.B.c(B.kt:1)"),
        processName = "com.appcontrol.pro",
    )

    @Test
    fun reportHasSectionsAndRedactsSafeEvents() {
        val snap = snapshot(
            events = listOf(
                NetworkEventLine(
                    99_000L, "WhatsApp", "com.whatsapp", "IN", "Safe", null,
                ),
                NetworkEventLine(
                    98_000L, "Chat", "com.example.chat", "CN", "Blocked",
                    "203.0.113.9",
                ),
            ),
        )
        val report = ReportBuilder.build(snap, ProblemRules.evaluate(snap))
        assertTrue(report.contains("Amar Security Problem Report"))
        assertTrue(report.contains("Summary:"))
        assertTrue(report.contains("Permissions & services"))
        assertTrue(report.contains("Island"))
        assertTrue(report.contains("Network"))
        assertTrue(report.contains("Scan & database"))
        assertTrue(report.contains("Danger Mode"))
        assertTrue(report.contains("Recent errors (last 20)"))
        assertTrue(report.contains("Recent network events (last 20)"))
        assertTrue(report.contains("Last crash"))
        assertTrue(report.contains("User note:"))
        // Blocked event keeps host/IP; safe event line has none.
        assertTrue(report.contains("203.0.113.9"))
        val safeLine = report.lines().first { it.contains("WhatsApp") }
        // Country + status only: line ends with "Safe" and
        // carries no host/IP after the status.
        assertTrue(
            "safe event must end with status only: $safeLine",
            safeLine.trimEnd().endsWith("Safe"),
        )
    }

    @Test
    fun reportTruncatesToLimit() {
        val manyErrors = (1..100).map {
            DiagnosticError(it.toLong(), "code$it", "x".repeat(300))
        }
        val snap = snapshot(errors = manyErrors, crash = crash())
        val report = ReportBuilder.build(snap, ProblemRules.evaluate(snap))
        assertTrue(report.length <= ReportBuilder.MAX_CHARS)
        assertTrue(report.contains("User note:"))
    }

    @Test
    fun rulesClassifyProblems() {
        assertEquals(
            "Problem",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(crash = crash())),
            ),
        )
        assertEquals(
            "Problem",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(notifications = false)),
            ),
        )
        assertEquals(
            "Problem",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(vpnRunning = false)),
            ),
        )
        assertEquals(
            "Problem",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(checkpoint = true, dmBusy = false)),
            ),
        )
        val repeated = (1..3).map { DiagnosticError(99_000L, "vpn_start", "fail") }
        assertEquals(
            "Problem",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(errors = repeated)),
            ),
        )
        assertEquals(
            "Needs attention",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(feedsFailed = 1)),
            ),
        )
        assertEquals(
            "Needs attention",
            ProblemRules.overallStatus(
                ProblemRules.evaluate(snapshot(scanDue = true)),
            ),
        )
        // Shizuku absent alone = Info, overall OK.
        val infoOnly = ProblemRules.evaluate(snapshot(shizuku = false))
        assertTrue(infoOnly.all { it.severity == ProblemSeverity.INFO })
        assertEquals("OK", ProblemRules.overallStatus(infoOnly))
        assertEquals(
            "OK",
            ProblemRules.overallStatus(ProblemRules.evaluate(snapshot())),
        )
    }

    @Test
    fun errorLogCapsAt100AndRoundTrips() {
        repeat(105) { i ->
            DiagnosticsLog.record(context, "code$i", "message $i")
        }
        val entries = DiagnosticsLog.entries(context)
        assertEquals(100, entries.size)
        assertEquals("code5", entries.first().code)
        assertEquals("code104", entries.last().code)
        val decoded = DiagnosticsLog.decodeErrors(
            DiagnosticsLog.encodeErrors(entries),
        )
        assertEquals(entries, decoded)
    }

    @Test
    fun crashRecordRoundTrips() {
        val record = crash()
        assertEquals(record, CrashCapture.decode(CrashCapture.encode(record)))
    }
}
