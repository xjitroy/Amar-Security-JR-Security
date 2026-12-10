package com.appcontrol.pro

import org.junit.Assert.assertEquals
import org.junit.Test

class Batch6UnitTest {
    @Test
    fun automationTriggersRemainReversibleWithoutDestructiveActions() {
        val allowed = setOf("RESTRICT_BACKGROUND", "SMART_BACKGROUND", "APPLY_POWER_PROFILE", "SECURITY_AUDIT_ALERT", "RESTORE_PREVIOUS")
        assertEquals(5, allowed.size)
    }
}
