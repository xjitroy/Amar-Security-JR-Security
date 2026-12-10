package com.appcontrol.pro.v2.feeds

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.3 feed-state resolution: a feed row stuck on
 * "Downloading automatically…" must resolve to Updated(time, count),
 * Failed(reason, retry) or Never — never to endless downloading.
 * Covers the stuck-downloading recovery, legacy-row mapping and
 * next-due computation.
 */
class FeedStateResolverTest {

    private val hourMs = 60L * 60 * 1000
    private val now = 1_800_000_000_000L

    private fun snapshot(
        status: String = FeedDb.Status.NEVER_UPDATED,
        updatedAtMs: Long = 0L,
        entryCount: Int = 0,
        lastCheckedMs: Long = 0L,
        lastError: String? = null,
        attemptStartedMs: Long = 0L,
    ) = FeedMetaSnapshot(
        status = status,
        updatedAtMs = updatedAtMs,
        entryCount = entryCount,
        lastCheckedMs = lastCheckedMs,
        lastError = lastError,
        attemptStartedMs = attemptStartedMs,
    )

    // -- Never ----------------------------------------------------------------

    @Test
    fun nullMetaResolvesToNever() {
        assertEquals(
            FeedDisplayState.Never,
            FeedStateResolver.resolve(null, minFetchIntervalMs = 0L, nowMs = now),
        )
    }

    @Test
    fun untouchedRowResolvesToNever() {
        assertEquals(
            FeedDisplayState.Never,
            FeedStateResolver.resolve(snapshot(), minFetchIntervalMs = 0L, nowMs = now),
        )
    }

    // -- Updated --------------------------------------------------------------

    @Test
    fun healthyRowResolvesToUpdatedWithCountAndNextDue() {
        val updatedAt = now - 3 * hourMs
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.OK,
                updatedAtMs = updatedAt,
                entryCount = 1_688,
                lastCheckedMs = updatedAt,
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertEquals(
            FeedDisplayState.Updated(
                updatedAtMs = updatedAt,
                entryCount = 1_688,
                lastCheckedMs = updatedAt,
                nextDueMs = updatedAt + FeedSchedule.PERIOD_MS,
            ),
            state,
        )
    }

    @Test
    fun checkedAfterUpdateAnchorsNextDueAtCheckTime() {
        val updatedAt = now - 20 * hourMs
        val checkedAt = now - 2 * hourMs
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.OK,
                updatedAtMs = updatedAt,
                entryCount = 500,
                lastCheckedMs = checkedAt,
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        ) as FeedDisplayState.Updated
        assertEquals(checkedAt + FeedSchedule.PERIOD_MS, state.nextDueMs)
    }

    // -- Downloading / stuck recovery ------------------------------------------

    @Test
    fun freshDownloadingStaysDownloading() {
        val started = now - 2 * 60_000L
        assertEquals(
            FeedDisplayState.Downloading(startedMs = started),
            FeedStateResolver.resolve(
                snapshot(status = FeedDb.Status.DOWNLOADING, attemptStartedMs = started),
                minFetchIntervalMs = 0L,
                nowMs = now,
            ),
        )
    }

    @Test
    fun staleDownloadingResolvesToInterruptedFailure() {
        val started = now - FeedDb.STALE_DOWNLOADING_MS - 1
        val state = FeedStateResolver.resolve(
            snapshot(status = FeedDb.Status.DOWNLOADING, attemptStartedMs = started),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertEquals(
            FeedDisplayState.Failed(
                reason = FeedDb.INTERRUPTED_ERROR,
                lastCheckedMs = started,
                staleUpdatedAtMs = 0L,
                staleEntryCount = 0,
                nextDueMs = 0L,
            ),
            state,
        )
    }

    @Test
    fun staleDownloadingKeepsLastGoodDataVisible() {
        val updatedAt = now - 30 * hourMs
        val started = now - FeedDb.STALE_DOWNLOADING_MS - 5_000L
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.DOWNLOADING,
                updatedAtMs = updatedAt,
                entryCount = 2_000,
                lastCheckedMs = updatedAt,
                attemptStartedMs = started,
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        ) as FeedDisplayState.Failed
        assertEquals(FeedDb.INTERRUPTED_ERROR, state.reason)
        assertEquals(updatedAt, state.staleUpdatedAtMs)
        assertEquals(2_000, state.staleEntryCount)
    }

    @Test
    fun downloadingWithoutStartTimeIsStaleImmediately() {
        assertTrue(
            FeedDb.isStaleDownloading(
                snapshot(status = FeedDb.Status.DOWNLOADING, attemptStartedMs = 0L),
                nowMs = now,
            ),
        )
    }

    @Test
    fun downloadingAtThresholdBoundaryIsNotStaleYet() {
        val started = now - FeedDb.STALE_DOWNLOADING_MS
        assertFalse(
            FeedDb.isStaleDownloading(
                snapshot(status = FeedDb.Status.DOWNLOADING, attemptStartedMs = started),
                nowMs = now,
            ),
        )
    }

    // -- Failed ----------------------------------------------------------------

    @Test
    fun errorWithDataResolvesToFailedWithStaleData() {
        val updatedAt = now - 26 * hourMs
        val checkedAt = now - hourMs
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.ERROR,
                updatedAtMs = updatedAt,
                entryCount = 750,
                lastCheckedMs = checkedAt,
                lastError = "Server returned HTTP 503",
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertEquals(
            FeedDisplayState.Failed(
                reason = "Server returned HTTP 503",
                lastCheckedMs = checkedAt,
                staleUpdatedAtMs = updatedAt,
                staleEntryCount = 750,
                nextDueMs = checkedAt + FeedSchedule.PERIOD_MS,
            ),
            state,
        )
    }

    @Test
    fun errorWithoutDataResolvesToFailedNotDownloading() {
        // The exact pre-v2.1.3 stuck row: attempted, failed, zero
        // entries. The old UI showed "Downloading automatically…"
        // for this forever.
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.ERROR,
                lastCheckedMs = now - hourMs,
                lastError = "network error",
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertTrue(state is FeedDisplayState.Failed)
    }

    @Test
    fun legacyCheckedButDatalessRowResolvesToFailed() {
        // Legacy rows written before DOWNLOADING existed: a check
        // was recorded but no data ever landed and no terminal
        // error was persisted. Must not render as downloading.
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.NEVER_UPDATED,
                lastCheckedMs = now - 5 * hourMs,
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertTrue(state is FeedDisplayState.Failed)
    }

    @Test
    fun okStatusWithZeroEntriesIsNotUpdated() {
        // Defensive: sanity floors prevent 0-entry OK rows, but if
        // one ever appears it must not claim "Updated · 0 entries".
        val state = FeedStateResolver.resolve(
            snapshot(
                status = FeedDb.Status.OK,
                updatedAtMs = now - hourMs,
                entryCount = 0,
                lastCheckedMs = now - hourMs,
            ),
            minFetchIntervalMs = 0L,
            nowMs = now,
        )
        assertFalse(state is FeedDisplayState.Updated)
    }

    // -- FeedSchedule ------------------------------------------------------------

    @Test
    fun nextDueIsZeroWhenNeverChecked() {
        assertEquals(0L, FeedSchedule.nextDueMs(0L, 0L, minFetchIntervalMs = 0L))
        assertTrue(FeedSchedule.isDue(0L, now))
    }

    @Test
    fun nextDueUsesTwelveHourCadence() {
        val base = now - 4 * hourMs
        assertEquals(
            base + 12 * hourMs,
            FeedSchedule.nextDueMs(base, 0L, minFetchIntervalMs = 0L),
        )
        assertFalse(FeedSchedule.isDue(base + 12 * hourMs, now))
    }

    @Test
    fun nextDueHonoursLongerPerFeedGate() {
        // Spamhaus: 24 h gate wins over the 12 h periodic cadence.
        val base = now - 13 * hourMs
        val due = FeedSchedule.nextDueMs(base, base, minFetchIntervalMs = 24 * hourMs)
        assertEquals(base + 24 * hourMs, due)
        assertFalse(FeedSchedule.isDue(due, now))
        assertTrue(FeedSchedule.isDue(due, base + 24 * hourMs))
    }

    @Test
    fun overdueNextDueIsDue() {
        val base = now - 13 * hourMs
        val due = FeedSchedule.nextDueMs(base, 0L, minFetchIntervalMs = 0L)
        assertTrue(FeedSchedule.isDue(due, now))
    }
}
