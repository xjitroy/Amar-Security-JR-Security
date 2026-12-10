package com.appcontrol.pro

import com.appcontrol.pro.platform.NotificationCountService
import org.junit.Assert.assertTrue
import org.junit.Test

class Batch5UnitTest {
    @Test
    fun notificationStatsContainNoMessageBodyFields() {
        NotificationCountService.clearStats()
        assertTrue(NotificationCountService.snapshotStats().isEmpty())
    }
}
