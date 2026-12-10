package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Danger Mode island progress + island-off arbiter
 * (Jit, 9 Dec 2026 — Problems 10/11): progress outranks the
 * live line, never a warning; completion summary expires;
 * island-off keeps the notification surface.
 */
class DangerModeIslandTest {

    private fun engine(): LiveIslandEngine {
        val e = LiveIslandEngine()
        e.onMonitoringActive(true, 0L)
        e.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey(null, "142.250.1.2"),
                    host = null, ip = "142.250.1.2", countryCode = "US",
                    appLabel = "Chrome", packageName = "com.android.chrome",
                    verdict = LiveVerdict.NORMAL, lastSeenMs = 0L,
                ),
            ),
            blockedCount = 0, nowMs = 0L,
        )
        return e
    }

    private fun progress(percent: Int = 42) = DangerModeIslandProgress(
        percent = percent,
        currentAppLabel = "WhatsApp",
        currentPackage = "com.whatsapp",
        done = 42, total = 100,
    )

    @Test
    fun progressOutranksLiveLine() {
        val e = engine()
        val result = e.onDangerModeProgress(progress(), nowMs = 1_000L)
        val state = result.state as LiveIslandUiState.DangerModeProgressState
        assertEquals(42, state.progress.percent)
        assertEquals("WhatsApp", state.progress.currentAppLabel)
    }

    @Test
    fun warningOutranksProgress() {
        val e = engine()
        e.onDangerModeProgress(progress(), nowMs = 1_000L)
        val result = e.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey(null, "185.220.101.4"),
                    host = null, ip = "185.220.101.4", countryCode = "RU",
                    appLabel = "Chrome", packageName = "com.android.chrome",
                    verdict = LiveVerdict.RISKY_BLOCKED, lastSeenMs = 2_000L,
                ),
            ),
            blockedCount = 1, nowMs = 2_000L,
        )
        assertTrue(result.state is LiveIslandUiState.Warning)
        // After the warning window, progress resumes.
        val resumed = e.onTimer(12_000L)
        assertTrue(resumed.state is LiveIslandUiState.DangerModeProgressState)
    }

    @Test
    fun doneSummaryShowsThenExpires() {
        val e = engine()
        e.onDangerModeProgress(progress(99), nowMs = 1_000L)
        val done = e.onDangerModeDone(
            DangerModeIslandSummary(done = 90, skipped = 5, deleted = 2),
            nowMs = 2_000L,
        )
        val state = done.state as LiveIslandUiState.DangerModeDoneState
        assertEquals(90, state.summary.done)
        assertEquals(2, state.summary.deleted)
        val expired = e.onTimer(2_000L + LiveIslandEngine.DANGER_MODE_DONE_MS + 1)
        assertTrue(expired.state is LiveIslandUiState.Live)
    }

    @Test
    fun percentChangeRerenders() {
        val e = engine()
        val first = e.onDangerModeProgress(progress(10), nowMs = 1_000L)
        e.confirmRendered(1_000L)
        val second = e.onDangerModeProgress(progress(11), nowMs = 1_100L)
        assertTrue(first.renderAtMs != null)
        assertTrue(second.renderAtMs != null)
        val same = e.onDangerModeProgress(progress(11), nowMs = 1_200L)
        e.confirmRendered(1_100L)
        val unchanged = e.onDangerModeProgress(progress(11), nowMs = 1_300L)
        assertEquals(null, unchanged.renderAtMs)
        assertTrue(same.state is LiveIslandUiState.DangerModeProgressState)
    }

    @Test
    fun islandOffKeepsNotificationSurface() {
        val result = IslandArbiter.resolve(
            mode = IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
            decisionPending = true,
            islandTemporarilyOff = true,
        )
        assertEquals(IslandPresentation.NOTIFICATION, result.presentation)
        assertEquals(false, result.promoted)
    }

    @Test
    fun runStatePercentMath() {
        val running = DangerModeRunState(
            running = true,
            progress = com.appcontrol.pro.v2.engine.DangerModeProgress(
                category = com.appcontrol.pro.v2.engine.DangerModeCategory.PERMISSIONS,
                done = 25, total = 200, currentLabel = "App",
            ),
        )
        assertEquals(12, running.percent)
        val preparing = DangerModeRunState(
            preparing = true, prepareChecked = 50, prepareTotal = 200,
        )
        assertEquals(25, preparing.percent)
        val idle = DangerModeRunState()
        assertEquals(0, idle.percent)
    }
}
