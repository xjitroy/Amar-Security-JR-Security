package com.appcontrol.pro.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Protection-notification composition (Jit, 9 Dec 2026): the
 * verbose block settles to the compact live line after ~1
 * minute; no checkmark clutter; titles never truncate.
 */
class ProtectionNotificationComposerTest {

    private fun compose(settled: Boolean, threatsBlocked: Int = 0) =
        ProtectionNotificationComposer.composeBigText(
            settled = settled,
            latestLine = "Latest: Chrome · 🇺🇸 142.250.1.2 · Safe",
            modeLine = "Monitoring only · IP unchanged",
            protectionsLine = "Monitoring, threat & browser protection on",
            islandStatusLine = "Live Island: Native Dynamic Island",
            unresolvedLine = "2 unresolved · 1 blocked — tap to review",
            threatsLine = "$threatsBlocked threats blocked",
            threatCount = threatsBlocked,
        )

    @Test
    fun settleBoundaryAtOneMinute() {
        assertFalse(ProtectionNotificationComposer.isSettled(1_000L, 60_999L))
        assertTrue(ProtectionNotificationComposer.isSettled(1_000L, 61_000L))
        assertTrue(ProtectionNotificationComposer.isSettled(1_000L, 3_600_000L))
    }

    @Test
    fun verboseBlockBeforeSettle() {
        val lines = compose(settled = false).lines()
        assertEquals(6, lines.size)
        assertTrue(lines[0].contains("142.250.1.2"))
    }

    @Test
    fun settledKeepsLiveLineDropsClutter() {
        val settled = compose(settled = true, threatsBlocked = 0)
        val lines = settled.lines()
        // Live line + mode + unresolved stay; protections/island
        // detail and the empty threats line settle away.
        assertEquals(3, lines.size)
        assertTrue(lines[0].contains("142.250.1.2"))
        assertFalse(settled.contains("Live Island"))
        assertFalse(settled.contains("protection on"))
        assertFalse(settled.contains("threats blocked"))
        // Unresolved vs blocked counts stay distinguished.
        assertTrue(settled.contains("2 unresolved"))
        assertTrue(settled.contains("1 blocked"))
    }

    @Test
    fun settledKeepsThreatsLineWhenNonZero() {
        val settled = compose(settled = true, threatsBlocked = 4)
        assertTrue(settled.contains("4 threats blocked"))
    }

    @Test
    fun noCheckmarkClutter() {
        for (settled in listOf(false, true)) {
            assertFalse(compose(settled, 3).contains("✓"))
        }
    }
}
