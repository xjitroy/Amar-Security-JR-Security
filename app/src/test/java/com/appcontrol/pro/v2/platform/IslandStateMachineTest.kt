package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Dynamic Island eligibility + 10 s expiry (v2.1.1, Jit 23:42):
 * only THREAT-tier / CRITICAL detections reach the island; the
 * toggle and phone support gate everything.
 */
class IslandStateMachineTest {

    private fun app(): AppRef = AppRef(
        packageName = "com.evil.app",
        label = "Evil",
        uid = 10555,
        isSystem = false,
        versionCode = 1L,
        installer = null,
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = true,
    )

    private fun danger(
        kind: DangerKind,
        severity: DangerSeverity,
        id: String = "d-1",
    ): Danger = Danger(
        id = id,
        app = app(),
        kind = kind,
        severity = severity,
        title = "t",
        reason = "r",
        evidence = "e",
        action = null,
    )

    @Test
    fun malwareIsIslandEligible() {
        assertTrue(
            IslandStateMachine.isEligible(
                danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.HIGH),
            ),
        )
        assertTrue(
            IslandStateMachine.isEligible(
                danger(DangerKind.KNOWN_STALKERWARE, DangerSeverity.CRITICAL),
            ),
        )
    }

    @Test
    fun routineWarningsNeverReachTheIsland() {
        assertFalse(
            IslandStateMachine.isEligible(
                danger(DangerKind.EXCESS_NOTIFICATIONS, DangerSeverity.LOW),
            ),
        )
        assertFalse(
            IslandStateMachine.isEligible(
                danger(DangerKind.EXCESS_BG_DATA, DangerSeverity.MEDIUM),
            ),
        )
        assertFalse(
            IslandStateMachine.isEligible(
                danger(DangerKind.DEVICE_POSTURE, DangerSeverity.LOW),
            ),
        )
    }

    @Test
    fun criticalSeverityIsEligibleRegardlessOfKind() {
        assertTrue(
            IslandStateMachine.isEligible(
                danger(DangerKind.DEVICE_POSTURE, DangerSeverity.CRITICAL),
            ),
        )
    }

    @Test
    fun toggleAndSupportGateEverything() {
        val threat = danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.HIGH)
        assertTrue(
            IslandStateMachine.shouldShow(
                threat, settingEnabled = true, promotedSupported = true,
            ),
        )
        assertFalse(
            IslandStateMachine.shouldShow(
                threat, settingEnabled = false, promotedSupported = true,
            ),
        )
        assertFalse(
            IslandStateMachine.shouldShow(
                threat, settingEnabled = true, promotedSupported = false,
            ),
        )
    }

    @Test
    fun islandExpiresAfterTenSeconds() {
        val threat = danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.HIGH)
        val showing = IslandStateMachine.onShow(
            IslandStateMachine.State.Idle, threat, nowMs = 1_000L,
        )
        assertEquals(
            IslandStateMachine.State.Showing(
                "d-1", 11_000L, IslandStateMachine.PRIORITY_MALWARE,
            ),
            showing,
        )
        assertEquals(showing, IslandStateMachine.onTick(showing, nowMs = 10_999L))
        assertEquals(
            IslandStateMachine.State.Idle,
            IslandStateMachine.onTick(showing, nowMs = 11_000L),
        )
    }

    @Test
    fun malwareHasHighestIslandPriority() {
        val malware = danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.MEDIUM)
        // MALWARE-category detections are island-eligible at any
        // severity, at the highest priority (v2.1.2).
        assertTrue(IslandStateMachine.isEligible(malware))
        assertEquals(
            IslandStateMachine.PRIORITY_MALWARE,
            IslandStateMachine.priorityOf(malware),
        )
        val criticalPosture = danger(DangerKind.DEVICE_POSTURE, DangerSeverity.CRITICAL)
        assertEquals(
            IslandStateMachine.PRIORITY_STANDARD,
            IslandStateMachine.priorityOf(criticalPosture),
        )
    }

    @Test
    fun ineligibleDangerDoesNotReplaceShowingState() {
        val threat = danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.HIGH)
        val showing = IslandStateMachine.onShow(
            IslandStateMachine.State.Idle, threat, nowMs = 1_000L,
        )
        val warning = danger(
            DangerKind.EXCESS_NOTIFICATIONS, DangerSeverity.LOW, id = "d-2",
        )
        assertEquals(
            showing,
            IslandStateMachine.onShow(showing, warning, nowMs = 2_000L),
        )
    }
}
