package com.appcontrol.pro.v2.offline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.3 offline-DB next-due computation shown on the Settings
 * "Offline detection database" card: last automatic update +
 * next automatic update due, on the twice-daily (12 h) cadence.
 */
class OfflineDbScheduleTest {

    private val hourMs = 60L * 60 * 1000
    private val now = 1_800_000_000_000L

    @Test
    fun neverCheckedOrUpdatedIsDueNow() {
        assertEquals(0L, OfflineDbSchedule.nextDueMs(0L, 0L))
        assertTrue(OfflineDbSchedule.isDue(0L, now))
    }

    @Test
    fun nextDueAnchorsAtLastUpdateWhenNeverChecked() {
        val updatedAt = now - 3 * hourMs
        assertEquals(
            updatedAt + OfflineDbSchedule.PERIOD_MS,
            OfflineDbSchedule.nextDueMs(lastCheckedMs = 0L, lastUpdatedMs = updatedAt),
        )
    }

    @Test
    fun nextDueAnchorsAtNewerOfCheckAndUpdate() {
        // A check that found the DB up to date still counts as the
        // last automatic activity.
        val updatedAt = now - 30 * hourMs
        val checkedAt = now - 5 * hourMs
        assertEquals(
            checkedAt + OfflineDbSchedule.PERIOD_MS,
            OfflineDbSchedule.nextDueMs(checkedAt, updatedAt),
        )
    }

    @Test
    fun periodIsTwelveHours() {
        assertEquals(12 * hourMs, OfflineDbSchedule.PERIOD_MS)
    }

    @Test
    fun notDueBeforeTwelveHours() {
        val checkedAt = now - 11 * hourMs
        val due = OfflineDbSchedule.nextDueMs(checkedAt, checkedAt)
        assertFalse(OfflineDbSchedule.isDue(due, now))
    }

    @Test
    fun dueAtAndAfterTwelveHours() {
        val checkedAt = now - 12 * hourMs
        val due = OfflineDbSchedule.nextDueMs(checkedAt, checkedAt)
        assertEquals(now, due)
        assertTrue(OfflineDbSchedule.isDue(due, now))
        assertTrue(OfflineDbSchedule.isDue(due, now + hourMs))
    }
}
