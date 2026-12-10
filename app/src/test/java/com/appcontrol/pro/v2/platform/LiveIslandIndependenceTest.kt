package com.appcontrol.pro.v2.platform

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Two-system independence tests (v2.1.4 Worker K, Jit 10:13):
 * threat island alerts and the Live Monitoring Island have
 * separate persisted preferences and separate state machines;
 * either off never affects the other; both off = no island.
 */
@RunWith(RobolectricTestRunner::class)
class LiveIslandIndependenceTest {

    private val context: Context get() = RuntimeEnvironment.getApplication()

    private fun malwareDanger() = com.appcontrol.pro.v2.domain.Danger(
        id = "m1", app = null,
        kind = com.appcontrol.pro.v2.domain.DangerKind.OFFLINE_MALWARE,
        severity = com.appcontrol.pro.v2.domain.DangerSeverity.CRITICAL,
        title = "t", reason = "r", evidence = "e", action = null,
    )

    @Test
    fun threatOffLeavesLiveIslandWorking() {
        IslandSettings.setEnabled(context, false)
        LiveIslandSettings.setMode(context, IslandPresentationMode.AUTOMATIC)
        assertFalse(IslandSettings.isEnabled(context))
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            LiveIslandSettings.mode(context),
        )
        // Threat state machine refuses (its own toggle off);
        // live engine unaffected.
        assertFalse(
            IslandStateMachine.shouldShow(
                malwareDanger(), false, true,
            ),
        )
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        val result = engine.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey(null, "142.250.1.2"), host = null,
                    ip = "142.250.1.2", countryCode = "US", appLabel = "Chrome",
                    packageName = "com.android.chrome", verdict = LiveVerdict.NORMAL,
                    lastSeenMs = 0L,
                ),
            ),
            blockedCount = 0, nowMs = 0L,
        )
        assertTrue(result.state is LiveIslandUiState.Live)
    }

    @Test
    fun liveOffLeavesThreatAlertsWorking() {
        LiveIslandSettings.setMode(context, IslandPresentationMode.OFF)
        IslandSettings.setEnabled(context, true)
        assertTrue(IslandSettings.isEnabled(context))
        // Live engine hidden; threat machine still eligible.
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        engine.onIslandEnabled(false, 0L)
        assertTrue(engine.currentState(0L) is LiveIslandUiState.Hidden)
        assertTrue(
            IslandStateMachine.shouldShow(
                malwareDanger(), true, true,
            ),
        )
    }

    @Test
    fun bothOffNoIslandAtAll() {
        IslandSettings.setEnabled(context, false)
        LiveIslandSettings.setMode(context, IslandPresentationMode.OFF)
        assertEquals(
            IslandPresentation.OFF,
            IslandArbiter.resolve(
                LiveIslandSettings.mode(context), true, true, false, false,
            ).presentation,
        )
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        engine.onIslandEnabled(false, 0L)
        assertTrue(engine.currentState(0L) is LiveIslandUiState.Hidden)
        // Notifications per taxonomy are unaffected (threat
        // notifications are a separate system entirely).
        assertFalse(IslandSettings.isEnabled(context))
    }

    @Test
    fun prefsAreSeparateStores() {
        val threatPrefs = context.getSharedPreferences(
            "island_alerts", Context.MODE_PRIVATE,
        )
        val livePrefs = context.getSharedPreferences(
            LiveIslandSettings.PREFS_NAME, Context.MODE_PRIVATE,
        )
        IslandSettings.setEnabled(context, false)
        assertFalse(threatPrefs.getBoolean("enabled", true))
        assertFalse(livePrefs.contains("enabled"))
        LiveIslandSettings.setMode(context, IslandPresentationMode.CUSTOM)
        assertEquals("CUSTOM", livePrefs.getString("presentation_mode", null))
        assertFalse(threatPrefs.contains("presentation_mode"))
    }
}
