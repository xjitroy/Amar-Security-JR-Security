package com.appcontrol.pro.v2.engine

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Thermal pacing (Jit, 9 Dec 2026 19:20 IST): a full scan must
 * complete without heating problems. These tests pin the pacing
 * policy with a fake thermal status: cool = full speed, warm =
 * slowed, hot = heavy work waits for cooldown (capped so the
 * scan still finishes).
 */
class ThermalPacerTest {

    private class Harness(var status: Int) {
        var nowMs = 1_000_000L
        val delays = mutableListOf<Long>()
        var yields = 0

        val pacer = ThermalPacer(
            statusProvider = { status },
            delayFn = { ms ->
                delays += ms
                nowMs += ms
            },
            yieldFn = { yields++ },
            nowMs = { nowMs },
        )
    }

    @Test
    fun levelMapping() {
        assertEquals(ThermalPacer.Level.COOL, ThermalPacer.levelFor(0))
        assertEquals(ThermalPacer.Level.COOL, ThermalPacer.levelFor(1))
        assertEquals(ThermalPacer.Level.WARM, ThermalPacer.levelFor(2))
        assertEquals(ThermalPacer.Level.HOT, ThermalPacer.levelFor(3))
        assertEquals(ThermalPacer.Level.CRITICAL, ThermalPacer.levelFor(4))
        assertEquals(ThermalPacer.Level.CRITICAL, ThermalPacer.levelFor(6))
    }

    @Test
    fun parallelismFollowsTemperature() {
        assertEquals(2, Harness(0).pacer.parallelism())
        assertEquals(1, Harness(2).pacer.parallelism())
        assertEquals(1, Harness(3).pacer.parallelism())
        assertEquals(1, Harness(5).pacer.parallelism())
    }

    @Test
    fun coolHeavyWorkOnlyYields() = runBlocking {
        val h = Harness(0)
        h.pacer.paceBeforeHeavyWork()
        assertEquals(1, h.yields)
        assertTrue(h.delays.isEmpty())
    }

    @Test
    fun warmHeavyWorkPauses() = runBlocking {
        val h = Harness(2)
        h.pacer.paceBeforeHeavyWork()
        assertEquals(listOf(ThermalPacer.WARM_PAUSE_MS), h.delays)
    }

    @Test
    fun hotWaitsForCooldownThenPauses() = runBlocking {
        val h = Harness(3)
        // Cool down after the third poll.
        var polls = 0
        val pacer = ThermalPacer(
            statusProvider = {
                polls++
                if (polls > 3) 1 else 3
            },
            delayFn = { ms -> h.delays += ms; h.nowMs += ms },
            yieldFn = { h.yields++ },
            nowMs = { h.nowMs },
        )
        pacer.paceBeforeHeavyWork()
        // Two 1 s polls while hot, then the post-cooldown pause.
        assertEquals(
            listOf(1_000L, 1_000L, ThermalPacer.HOT_PAUSE_MS),
            h.delays,
        )
    }

    @Test
    fun hotWaitIsCappedSoScanStillCompletes() = runBlocking {
        val h = Harness(3) // never cools
        h.pacer.paceBeforeHeavyWork()
        val waited = h.delays.dropLast(1).sum()
        assertTrue(
            "wait $waited must reach the cap but not exceed it by a poll",
            waited >= ThermalPacer.HOT_WAIT_CAP_MS &&
                waited < ThermalPacer.HOT_WAIT_CAP_MS + ThermalPacer.POLL_MS,
        )
        assertEquals(ThermalPacer.HOT_PAUSE_MS, h.delays.last())
    }

    @Test
    fun criticalWaitCapIsLonger() = runBlocking {
        val h = Harness(4)
        h.pacer.paceBeforeHeavyWork()
        val waited = h.delays.dropLast(1).sum()
        assertTrue(waited >= ThermalPacer.CRITICAL_WAIT_CAP_MS)
        assertEquals(ThermalPacer.CRITICAL_PAUSE_MS, h.delays.last())
    }

    @Test
    fun lightPacingScalesWithHeat() = runBlocking {
        val cool = Harness(0)
        cool.pacer.paceLight()
        assertTrue(cool.delays.isEmpty())

        val warm = Harness(2)
        warm.pacer.paceLight()
        assertEquals(listOf(ThermalPacer.WARM_LIGHT_PAUSE_MS), warm.delays)

        val hot = Harness(3)
        hot.pacer.paceLight()
        assertEquals(listOf(ThermalPacer.HOT_LIGHT_PAUSE_MS), hot.delays)
    }
}
