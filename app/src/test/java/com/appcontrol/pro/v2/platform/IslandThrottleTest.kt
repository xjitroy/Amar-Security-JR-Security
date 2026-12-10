package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Island repost throttle (v2.1.4, Worker F latency/battery
 * standard): event-driven updates, ≤1 repost/sec, MALWARE
 * preempts instantly. The tiered alert notification is never
 * throttled — only the island surface's notify() reposts are.
 */
class IslandThrottleTest {

    private val standard = IslandStateMachine.PRIORITY_STANDARD
    private val malware = IslandStateMachine.PRIORITY_MALWARE

    @Test
    fun firstPostIsImmediate() {
        assertEquals(
            IslandThrottle.Decision.PostNow,
            IslandThrottle.decide(nowMs = 10_000L, lastPostMs = 0L, priority = standard),
        )
    }

    @Test
    fun standardBurstDefersToOnePerSecond() {
        // 200 ms after the last post → defer the remaining 800 ms.
        assertEquals(
            IslandThrottle.Decision.Defer(800L),
            IslandThrottle.decide(nowMs = 10_200L, lastPostMs = 10_000L, priority = standard),
        )
        // 999 ms → defer 1 ms (trailing edge, latest content).
        assertEquals(
            IslandThrottle.Decision.Defer(1L),
            IslandThrottle.decide(nowMs = 10_999L, lastPostMs = 10_000L, priority = standard),
        )
    }

    @Test
    fun postAfterIntervalIsImmediate() {
        assertEquals(
            IslandThrottle.Decision.PostNow,
            IslandThrottle.decide(nowMs = 11_000L, lastPostMs = 10_000L, priority = standard),
        )
        assertEquals(
            IslandThrottle.Decision.PostNow,
            IslandThrottle.decide(nowMs = 25_000L, lastPostMs = 10_000L, priority = standard),
        )
    }

    @Test
    fun malwarePreemptsInstantlyInsideThrottleWindow() {
        // 1 ms after a standard post, malware still posts now:
        // danger never waits behind a throttle window.
        assertEquals(
            IslandThrottle.Decision.PostNow,
            IslandThrottle.decide(nowMs = 10_001L, lastPostMs = 10_000L, priority = malware),
        )
        assertEquals(
            IslandThrottle.Decision.PostNow,
            IslandThrottle.decide(nowMs = 10_500L, lastPostMs = 10_000L, priority = malware),
        )
    }

    @Test
    fun intervalIsOneSecond() {
        assertEquals(1_000L, IslandThrottle.MIN_REPOST_INTERVAL_MS)
    }
}
