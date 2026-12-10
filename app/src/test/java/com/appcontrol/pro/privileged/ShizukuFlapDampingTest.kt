package com.appcontrol.pro.privileged

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Shizuku flap damping (v2.1.4, Worker F jank audit; Worker L
 * owns the connection manager): downgrades from Connected are
 * held for a grace window so a binder death+rebind cycle never
 * reaches the UI as Connected → NotRunning → Connecting →
 * Connected jitter. Upgrades and lateral moves emit at once.
 */
class ShizukuFlapDampingTest {

    private val connected = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true)

    @Test
    fun downgradesFromConnectedAreDamped() {
        assertTrue(ShizukuFlapDamping.isDowngrade(connected, ShizukuStatus.NotRunning))
        assertTrue(ShizukuFlapDamping.isDowngrade(connected, ShizukuStatus.Connecting(13)))
        assertTrue(ShizukuFlapDamping.isDowngrade(connected, ShizukuStatus.PermissionRequired(13)))
        assertTrue(ShizukuFlapDamping.isDowngrade(connected, ShizukuStatus.Error("x")))
        assertTrue(ShizukuFlapDamping.isDowngrade(connected, ShizukuStatus.NotInstalled))
    }

    @Test
    fun upgradesAndLateralMovesEmitImmediately() {
        assertFalse(ShizukuFlapDamping.isDowngrade(ShizukuStatus.NotRunning, connected))
        assertFalse(ShizukuFlapDamping.isDowngrade(ShizukuStatus.Connecting(13), connected))
        assertFalse(ShizukuFlapDamping.isDowngrade(connected, connected))
        assertFalse(ShizukuFlapDamping.isDowngrade(ShizukuStatus.NotRunning, ShizukuStatus.Connecting(13)))
        assertFalse(ShizukuFlapDamping.isDowngrade(ShizukuStatus.Connecting(13), ShizukuStatus.NotRunning))
        assertFalse(ShizukuFlapDamping.isDowngrade(ShizukuStatus.NotInstalled, ShizukuStatus.NotRunning))
    }

    @Test
    fun graceWindowIsSubSecond() {
        // Long enough to absorb a rebind, short enough that a
        // real disconnect still surfaces promptly.
        assertEquals(900L, ShizukuManager.FLAP_GRACE_MS)
        assertTrue(ShizukuManager.FLAP_GRACE_MS < 1_000L)
    }
}
