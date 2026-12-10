package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.2 single-source monitoring state: every surface derives from
 * actual service state; the user preference is only start/stop
 * intent. The v2.1.1 bug case (preference ON, service off) must
 * display Off everywhere.
 */
class MonitoringStateDerivationTest {

    private fun derive(
        phase: MonitoringStateDerivation.ServicePhase,
        userEnabled: Boolean,
        serviceRunning: Boolean,
        egressActive: Boolean = false,
    ): MonitoringSnapshot = MonitoringStateDerivation.derive(
        phase = phase,
        userEnabled = userEnabled,
        serviceRunning = serviceRunning,
        egressActive = egressActive,
        sinceMs = 123L,
    )

    @Test
    fun preferenceOnButServiceOffDisplaysOff() {
        // The exact v2.1.1 dashboard/screen disagreement.
        val snapshot = derive(
            MonitoringStateDerivation.ServicePhase.OFF,
            userEnabled = true,
            serviceRunning = false,
        )
        assertEquals(MonitoringStatus.NEEDS_START, snapshot.status)
        assertFalse(snapshot.monitoringActive)
        assertFalse(snapshot.protectionsActive)
        assertFalse(snapshot.toggleChecked)
        assertFalse(snapshot.isOn)
    }

    @Test
    fun serviceRunningAndIntentOnIsOn() {
        val snapshot = derive(
            MonitoringStateDerivation.ServicePhase.ON,
            userEnabled = true,
            serviceRunning = true,
        )
        assertEquals(MonitoringStatus.ON, snapshot.status)
        assertTrue(snapshot.monitoringActive)
        assertTrue(snapshot.protectionsActive)
        assertTrue(snapshot.toggleChecked)
        assertEquals(123L, snapshot.sinceMs)
    }

    @Test
    fun monitoringOffKeepsGlobalVpnProtections() {
        // The one true behavior: monitoring off pauses tracking; an
        // active Global VPN tunnel keeps protecting.
        val snapshot = derive(
            MonitoringStateDerivation.ServicePhase.ON,
            userEnabled = false,
            serviceRunning = true,
            egressActive = true,
        )
        assertEquals(MonitoringStatus.PAUSED, snapshot.status)
        assertFalse(snapshot.monitoringActive)
        assertTrue(snapshot.protectionsActive)
        assertFalse(snapshot.toggleChecked)
    }

    @Test
    fun userOffAndServiceStoppedIsOff() {
        val snapshot = derive(
            MonitoringStateDerivation.ServicePhase.OFF,
            userEnabled = false,
            serviceRunning = false,
        )
        assertEquals(MonitoringStatus.OFF, snapshot.status)
        assertFalse(snapshot.monitoringActive)
        assertFalse(snapshot.protectionsActive)
    }

    @Test
    fun startingRevokedAndErrorPassThrough() {
        assertEquals(
            MonitoringStatus.STARTING,
            derive(
                MonitoringStateDerivation.ServicePhase.STARTING,
                userEnabled = true, serviceRunning = false,
            ).status,
        )
        assertTrue(
            derive(
                MonitoringStateDerivation.ServicePhase.STARTING,
                userEnabled = true, serviceRunning = false,
            ).toggleChecked,
        )
        assertEquals(
            MonitoringStatus.REVOKED,
            derive(
                MonitoringStateDerivation.ServicePhase.REVOKED,
                userEnabled = true, serviceRunning = false,
            ).status,
        )
        assertEquals(
            MonitoringStatus.ERROR,
            derive(
                MonitoringStateDerivation.ServicePhase.ERROR,
                userEnabled = true, serviceRunning = false,
            ).status,
        )
    }

    @Test
    fun snapshotIsAlwaysSelfConsistent() {
        for (phase in MonitoringStateDerivation.ServicePhase.entries) {
            for (userEnabled in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    for (egress in listOf(true, false)) {
                        val snapshot = derive(phase, userEnabled, running, egress)
                        if (snapshot.monitoringActive) {
                            assertTrue(snapshot.serviceRunning)
                            assertTrue(snapshot.userEnabled)
                            assertTrue(snapshot.protectionsActive)
                        }
                        if (!snapshot.serviceRunning) {
                            assertFalse(snapshot.monitoringActive)
                            assertFalse(snapshot.protectionsActive)
                            assertEquals(null, snapshot.sinceMs)
                        }
                        assertEquals(
                            snapshot.monitoringActive || snapshot.isStarting,
                            snapshot.toggleChecked,
                        )
                    }
                }
            }
        }
    }
}
