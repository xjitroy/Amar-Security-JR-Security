package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Monitoring switch policy (Jit, 8 Dec 00:43): default ON, clean OFF. */
class MonitoringPolicyTest {

    @Test
    fun offStopsServiceInMonitoringOnlyMode() {
        assertEquals(
            MonitoringPolicy.OffAction.STOP_SERVICE,
            MonitoringPolicy.offAction(egressActive = false),
        )
    }

    @Test
    fun offKeepsServiceWhileGlobalVpnActive() {
        assertEquals(
            MonitoringPolicy.OffAction.KEEP_SERVICE_PAUSE_TRACKING,
            MonitoringPolicy.offAction(egressActive = true),
        )
    }

    @Test
    fun autoStartNeedsEnabledAndConsent() {
        assertTrue(MonitoringPolicy.shouldAutoStart(enabled = true, consentGranted = true))
        assertFalse(MonitoringPolicy.shouldAutoStart(enabled = true, consentGranted = false))
        assertFalse(MonitoringPolicy.shouldAutoStart(enabled = false, consentGranted = true))
    }

    @Test
    fun flowsRecordedOnlyWhileEnabled() {
        assertTrue(MonitoringPolicy.shouldRecordFlows(enabled = true))
        assertFalse(MonitoringPolicy.shouldRecordFlows(enabled = false))
    }
}
