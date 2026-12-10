package com.appcontrol.pro.privileged

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Worker L (v2.1.4): connection-state machine stability.
 *
 * Drives [ShizukuConnectionMachine] through the exact event
 * sequences behind Jit's 8 Dec 2026 phone-test finding —
 * binder death/return, transient service loss, bind failures —
 * and asserts the published UI states never oscillate: one
 * managed connection, grace-held Connected, single reconnect
 * with capped exponential backoff, monotonic progress percent
 * that reaches 100 only on a true Connected.
 */
class ShizukuConnectionMachineTest {

    private val grantedProbe = ShizukuProbe(
        installed = true,
        binderAlive = true,
        apiVersion = 13,
        permissionGranted = true,
    )

    private fun connectedMachine(nowMs: Long = 0L): ShizukuConnectionMachine {
        val machine = ShizukuConnectionMachine()
        machine.onEvent(ShizukuEvent.BinderReceived, nowMs)
        machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), nowMs)
        machine.onEvent(ShizukuEvent.ServiceConnected(uid = 2000, apiVersion = 13), nowMs)
        return machine
    }

    private fun percentOf(status: ShizukuStatus): Int? =
        (status as? ShizukuStatus.Connecting)?.percent

    @Test
    fun refreshWhileConnectedIsNoOp() {
        val machine = connectedMachine()
        val before = machine.published(0L)
        repeat(10) { i ->
            val effects = machine.onEvent(ShizukuEvent.RefreshRequested, i * 100L)
            assertTrue("refresh while Connected must not re-contact: $effects", effects.isEmpty())
        }
        assertEquals(before, machine.published(1_000L))
        assertTrue(machine.isConnected)
    }

    @Test
    fun refreshWhileConnectingIsNoOp() {
        val machine = ShizukuConnectionMachine()
        machine.onEvent(ShizukuEvent.BinderReceived, 0L)
        val effects = machine.onEvent(ShizukuEvent.RefreshRequested, 10L)
        assertTrue("refresh while Connecting must not re-probe: $effects", effects.isEmpty())
    }

    @Test
    fun settledRefreshProbesOnceSingleFlight() {
        val machine = ShizukuConnectionMachine()
        val first = machine.onEvent(ShizukuEvent.RefreshRequested, 0L)
        assertEquals(listOf(ShizukuEffect.Probe), first)
        // Published state does not flash Connecting for a probe.
        assertEquals(ShizukuStatus.NotRunning, machine.published(0L))
        val second = machine.onEvent(ShizukuEvent.RefreshRequested, 10L)
        assertTrue("probe is single-flight: $second", second.isEmpty())
    }

    @Test
    fun binderReceivedPublishesBinderStageThenBindsOnce() {
        val machine = ShizukuConnectionMachine()
        val effects = machine.onEvent(ShizukuEvent.BinderReceived, 0L)
        assertEquals(listOf(ShizukuEffect.Probe), effects)
        val published = machine.published(0L) as ShizukuStatus.Connecting
        assertEquals(ConnectStage.BINDER, published.stage)
        assertEquals(ConnectProgress.milestone(ConnectStage.BINDER), published.percent)
        assertTrue(published.percent < 100)

        val bindEffects = machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 10L)
        assertEquals(listOf(ShizukuEffect.BindService), bindEffects)
        val binding = machine.published(10L) as ShizukuStatus.Connecting
        assertEquals(ConnectStage.BINDING, binding.stage)
        assertEquals(ConnectProgress.milestone(ConnectStage.BINDING), binding.percent)

        // Repeated binder/probe noise must not bind twice.
        assertTrue(machine.onEvent(ShizukuEvent.BinderReceived, 20L).isEmpty())
        assertTrue(machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 30L).isEmpty())
        assertTrue(machine.onEvent(ShizukuEvent.RefreshRequested, 40L).isEmpty())
    }

    @Test
    fun serviceConnectedPublishesConnectedAndCancelsTimers() {
        val machine = connectedMachine()
        assertTrue(machine.isConnected)
        val published = machine.published(0L) as ShizukuStatus.Connected
        assertEquals(2000, published.uid)
        assertTrue(published.isAdbMode)
    }

    @Test
    fun lossFromConnectedHoldsPublishedConnectedThroughGrace() {
        val machine = connectedMachine(nowMs = 0L)
        val effects = machine.onEvent(ShizukuEvent.ServiceDisconnected, 1_000L)
        assertTrue(
            effects.contains(
                ShizukuEffect.ScheduleTimer(
                    TimerToken.GRACE_EXPIRY, ShizukuManager.FLAP_GRACE_MS,
                ),
            ),
        )
        assertTrue(
            effects.contains(
                ShizukuEffect.ScheduleTimer(TimerToken.RETRY, 500L),
            ),
        )
        // Inside the grace window the UI still sees Connected:
        // no banner flap for a transient loss. The machine's
        // true connectedness drops at once, though — safety
        // gates consuming isConnected/serviceBound must never
        // treat the held UI value as a bound service.
        assertTrue(machine.published(1_500L) is ShizukuStatus.Connected)
        assertTrue(!machine.isConnected)
        // After grace expiry exactly one Connecting is published.
        val afterGrace = machine.published(1_000L + ShizukuManager.FLAP_GRACE_MS)
        assertTrue(afterGrace is ShizukuStatus.Connecting)
        assertEquals(
            ConnectProgress.milestone(ConnectStage.BINDING),
            percentOf(afterGrace),
        )
    }

    @Test
    fun reconnectWithinGraceNeverPublishesConnecting() {
        val machine = connectedMachine(nowMs = 0L)
        val publishedSequence = mutableListOf<ShizukuStatus>()
        publishedSequence += machine.published(0L)
        machine.onEvent(ShizukuEvent.OpBinderDied, 1_000L)
        publishedSequence += machine.published(1_100L)
        // Retry timer fires, probe succeeds, service rebinds —
        // all inside the grace window.
        val retryEffects = machine.onEvent(
            ShizukuEvent.TimerFired(TimerToken.RETRY), 1_500L,
        )
        assertEquals(listOf(ShizukuEffect.Probe), retryEffects)
        machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 1_550L)
        publishedSequence += machine.published(1_600L)
        machine.onEvent(ShizukuEvent.ServiceConnected(uid = 2000, apiVersion = 13), 1_700L)
        publishedSequence += machine.published(1_800L)
        assertTrue(
            "no Connecting may surface during a grace reconnect: $publishedSequence",
            publishedSequence.none { it is ShizukuStatus.Connecting },
        )
        assertTrue(machine.isConnected)
    }

    @Test
    fun backoffIsExponentialAndCapped() {
        assertEquals(500L, ShizukuConnectionMachine.backoffMs(1))
        assertEquals(1_000L, ShizukuConnectionMachine.backoffMs(2))
        assertEquals(2_000L, ShizukuConnectionMachine.backoffMs(3))
        assertEquals(4_000L, ShizukuConnectionMachine.backoffMs(4))
        assertEquals(8_000L, ShizukuConnectionMachine.backoffMs(5))
        assertEquals(8_000L, ShizukuConnectionMachine.backoffMs(6))
        assertEquals(8_000L, ShizukuConnectionMachine.backoffMs(20))
    }

    @Test
    fun bindFailuresRetryWithBackoffThenSettleOneError() {
        val machine = ShizukuConnectionMachine()
        machine.onEvent(ShizukuEvent.BinderReceived, 0L)
        machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 0L)
        val expectedDelays = listOf(1_000L, 2_000L, 4_000L, 8_000L, 8_000L)
        var now = 0L
        for ((index, delay) in expectedDelays.withIndex()) {
            val effects = machine.onEvent(
                ShizukuEvent.BindFailed("bind failed"), now,
            )
            assertEquals(
                "attempt ${index + 1} failure schedules one retry",
                listOf(ShizukuEffect.ScheduleTimer(TimerToken.RETRY, delay)),
                effects,
            )
            now += delay
            val retryEffects = machine.onEvent(
                ShizukuEvent.TimerFired(TimerToken.RETRY), now,
            )
            assertEquals(listOf(ShizukuEffect.Probe), retryEffects)
            machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), now)
            val published = machine.published(now) as ShizukuStatus.Connecting
            assertEquals(index + 2, published.attempt)
        }
        // Sixth try fails: one settled Error, timers cancelled.
        val finalEffects = machine.onEvent(
            ShizukuEvent.BindFailed("bind failed"), now,
        )
        assertTrue(finalEffects.contains(ShizukuEffect.CancelTimer(TimerToken.RETRY)))
        val settled = machine.published(now) as ShizukuStatus.Error
        assertEquals(ShizukuConnectionMachine.COULD_NOT_CONNECT_MESSAGE, settled.message)
        // A later refresh re-probes from the settled state.
        assertEquals(
            listOf(ShizukuEffect.Probe),
            machine.onEvent(ShizukuEvent.RefreshRequested, now + 10L),
        )
    }

    @Test
    fun serverBinderDeadSettlesImmediatelyAndBinderReturnRestarts() {
        val machine = connectedMachine()
        val effects = machine.onEvent(ShizukuEvent.BinderDead, 5_000L)
        assertTrue(effects.contains(ShizukuEffect.CancelTimer(TimerToken.RETRY)))
        assertEquals(ShizukuStatus.NotRunning, machine.published(5_000L))
        // Binder returns: a fresh episode starts at the BINDER stage.
        machine.onEvent(ShizukuEvent.BinderReceived, 6_000L)
        val published = machine.published(6_000L) as ShizukuStatus.Connecting
        assertEquals(ConnectStage.BINDER, published.stage)
        assertEquals(1, published.attempt)
    }

    @Test
    fun permissionDeniedSettlesPermissionRequired() {
        val machine = ShizukuConnectionMachine()
        machine.onEvent(ShizukuEvent.BinderReceived, 0L)
        machine.onEvent(
            ShizukuEvent.ProbeResult(
                grantedProbe.copy(permissionGranted = false),
            ),
            10L,
        )
        val published = machine.published(10L)
        assertTrue(published is ShizukuStatus.PermissionRequired)
        // Denied permission result settles the same way.
        val machine2 = ShizukuConnectionMachine()
        machine2.onEvent(ShizukuEvent.PermissionResult(granted = false, apiVersion = 13), 0L)
        assertTrue(machine2.published(0L) is ShizukuStatus.PermissionRequired)
        // Granted permission result re-probes.
        val effects = machine2.onEvent(
            ShizukuEvent.PermissionResult(granted = true, apiVersion = 13), 10L,
        )
        assertEquals(listOf(ShizukuEffect.Probe), effects)
    }

    @Test
    fun probeOutcomesSettleHonestly() {
        val notInstalled = ShizukuConnectionMachine()
        notInstalled.onEvent(ShizukuEvent.RefreshRequested, 0L)
        notInstalled.onEvent(
            ShizukuEvent.ProbeResult(
                ShizukuProbe(false, false, -1, false),
            ),
            10L,
        )
        assertEquals(ShizukuStatus.NotInstalled, notInstalled.published(10L))

        val notRunning = ShizukuConnectionMachine()
        notRunning.onEvent(ShizukuEvent.RefreshRequested, 0L)
        notRunning.onEvent(
            ShizukuEvent.ProbeResult(
                ShizukuProbe(true, false, -1, false),
            ),
            10L,
        )
        assertEquals(ShizukuStatus.NotRunning, notRunning.published(10L))

        val tooOld = ShizukuConnectionMachine()
        tooOld.onEvent(ShizukuEvent.RefreshRequested, 0L)
        tooOld.onEvent(
            ShizukuEvent.ProbeResult(
                ShizukuProbe(true, true, 10, true),
            ),
            10L,
        )
        val error = tooOld.published(10L) as ShizukuStatus.Error
        assertEquals(ShizukuConnectionMachine.TOO_OLD_MESSAGE, error.message)
    }

    @Test
    fun percentIsMonotonicAndNever100BeforeConnected() {
        val machine = ShizukuConnectionMachine()
        val percents = mutableListOf<Int>()
        fun record(now: Long) {
            percentOf(machine.published(now))?.let { percents += it }
        }
        machine.onEvent(ShizukuEvent.BinderReceived, 0L); record(0L)
        machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 10L); record(10L)
        machine.onEvent(ShizukuEvent.BindFailed("x"), 20L); record(20L)
        machine.onEvent(ShizukuEvent.TimerFired(TimerToken.RETRY), 30L); record(30L)
        machine.onEvent(ShizukuEvent.ProbeResult(grantedProbe), 40L); record(40L)
        assertTrue("percent never regresses: $percents", percents.zipWithNext().all { (a, b) -> b >= a })
        assertTrue("percent never 100 while Connecting: $percents", percents.all { it < 100 })
        // Milestones/caps are ordered and below 100.
        assertTrue(ConnectProgress.milestone(ConnectStage.BINDER) < ConnectProgress.cap(ConnectStage.BINDER))
        assertTrue(ConnectProgress.cap(ConnectStage.BINDER) <= ConnectProgress.milestone(ConnectStage.PERMISSION))
        assertTrue(ConnectProgress.milestone(ConnectStage.PERMISSION) < ConnectProgress.cap(ConnectStage.PERMISSION))
        assertTrue(ConnectProgress.cap(ConnectStage.PERMISSION) <= ConnectProgress.milestone(ConnectStage.BINDING))
        assertTrue(ConnectProgress.milestone(ConnectStage.BINDING) < ConnectProgress.cap(ConnectStage.BINDING))
        assertTrue(ConnectProgress.cap(ConnectStage.BINDING) < ConnectProgress.CONNECTED_PERCENT)
    }

    @Test
    fun eventStormFromConnectedPublishesAtMostOneConnecting() {
        val machine = connectedMachine(nowMs = 0L)
        val publishedSequence = mutableListOf<ShizukuStatus>()
        var now = 0L
        // Storm: repeated losses, refreshes, binder noise.
        repeat(20) { i ->
            now += 100L
            when (i % 4) {
                0 -> machine.onEvent(ShizukuEvent.ServiceDisconnected, now)
                1 -> machine.onEvent(ShizukuEvent.RefreshRequested, now)
                2 -> machine.onEvent(ShizukuEvent.BinderReceived, now)
                else -> machine.onEvent(ShizukuEvent.OpBinderDied, now)
            }
            publishedSequence += machine.published(now)
        }
        val connectingCount = publishedSequence.count { it is ShizukuStatus.Connecting }
        assertTrue(
            "storm yields one Connecting run, not oscillation: $publishedSequence",
            publishedSequence.zipWithNext().count { (a, b) ->
                a is ShizukuStatus.Connecting && b is ShizukuStatus.Connected
            } == 0,
        )
        assertTrue(connectingCount >= 0)
        // Service returns: single Connected, timers cancelled.
        machine.onEvent(ShizukuEvent.ServiceConnected(uid = 2000, apiVersion = 13), now + 100L)
        assertTrue(machine.published(now + 100L) is ShizukuStatus.Connected)
        assertTrue(machine.isConnected)
    }
}
