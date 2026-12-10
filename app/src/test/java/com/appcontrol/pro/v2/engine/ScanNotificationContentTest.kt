package com.appcontrol.pro.v2.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Scan-progress notification content (v2.1.1, Jit 23:42): the live
 * per-app count and mid-scan threat count flow into the foreground
 * service notification; zero totals render indeterminate.
 */
class ScanNotificationContentTest {

    @Test
    fun contentMirrorsRunState() {
        val content = ScanNotificationContent.from(
            ScanCoordinator.RunState.Running(
                trigger = ScanCoordinator.Trigger.MANUAL,
                progressLabel = "Checking apps…",
                checkedCount = 51,
                totalCount = 499,
                threatsFound = 2,
            ),
        )
        assertEquals(51, content.checkedCount)
        assertEquals(499, content.totalCount)
        assertEquals(2, content.threatsFound)
        assertFalse(content.indeterminate)
    }

    @Test
    fun zeroTotalIsIndeterminate() {
        val content = ScanNotificationContent.from(
            ScanCoordinator.RunState.Running(
                trigger = ScanCoordinator.Trigger.MANUAL,
                progressLabel = "Preparing…",
                checkedCount = 0,
                totalCount = 0,
                threatsFound = 0,
            ),
        )
        assertTrue(content.indeterminate)
    }
}
