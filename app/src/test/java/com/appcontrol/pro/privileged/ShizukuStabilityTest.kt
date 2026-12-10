package com.appcontrol.pro.privileged

import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Shizuku connection-state stability tests (v2.1.4 Worker C):
 * under simulated binder events the status sequence must not
 * oscillate Connected <-> No-Shizuku; repeated refreshes in a
 * stable environment yield one stable status; a dead binder
 * settles at NotRunning and stays there; Connecting never
 * reports Connected without a bound service.
 */
@RunWith(RobolectricTestRunner::class)
class ShizukuStabilityTest {

    private fun manager(): ShizukuManager =
        ShizukuManager(RuntimeEnvironment.getApplication())

    private fun setStatus(manager: ShizukuManager, status: ShizukuStatus) {
        val field = ShizukuManager::class.java.getDeclaredField("_status")
        field.isAccessible = true
        @Suppress("UNCHECKED_CAST")
        (field.get(manager) as MutableStateFlow<ShizukuStatus>).value = status
    }

    private fun fireBinderDead(manager: ShizukuManager) {
        val field = ShizukuManager::class.java
            .getDeclaredField("binderDeadListener")
        field.isAccessible = true
        val listener = field.get(manager)
        val onBinderDead = listener.javaClass.methods.firstOrNull {
            it.name == "onBinderDead"
        } ?: listener.javaClass.declaredMethods.first()
        onBinderDead.isAccessible = true
        onBinderDead.invoke(listener)
    }

    @Test
    fun repeatedRefreshInStableEnvironmentDoesNotOscillate() {
        val manager = manager()
        val sequence = mutableListOf<ShizukuStatus>()
        repeat(10) {
            manager.refreshStatus()
            sequence += manager.status.value
        }
        assertEquals(
            "stable environment must yield one stable status: $sequence",
            1, sequence.toSet().size,
        )
        assertTrue(
            "sandbox has no live binder: never Connected",
            sequence.none { it is ShizukuStatus.Connected },
        )
    }

    @Test
    fun binderDeadSettlesAndStays() {
        val manager = manager()
        setStatus(manager, ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true))
        fireBinderDead(manager)
        assertEquals(ShizukuStatus.NotRunning, manager.status.value)
        val sequence = mutableListOf<ShizukuStatus>()
        repeat(5) {
            manager.refreshStatus()
            sequence += manager.status.value
        }
        assertTrue(
            "after binder death the status must not bounce back: $sequence",
            // Worker L adaptation: a post-death refresh re-probes;
            // in the Robolectric sandbox the package probe
            // resolves to NotInstalled (no Shizuku package),
            // while on a device with Shizuku installed it
            // resolves to NotRunning. Both are settled dead
            // states — the stability claim is that it never
            // resurrects Connecting or Connected.
            sequence.all {
                it == ShizukuStatus.NotRunning ||
                    it == ShizukuStatus.NotInstalled
            },
        )
    }

    @Test
    fun connectingNeverReportsConnectedWithoutService() {
        val manager = manager()
        setStatus(manager, ShizukuStatus.Connecting(apiVersion = 13))
        val sequence = mutableListOf<ShizukuStatus>()
        repeat(5) {
            manager.refreshStatus()
            sequence += manager.status.value
        }
        assertTrue(
            "Connecting without a bound service never becomes Connected: $sequence",
            sequence.none { it is ShizukuStatus.Connected },
        )
        val transitions = sequence.zipWithNext().count { (a, b) -> a != b }
        assertTrue(
            "at most one settle transition, no oscillation: $sequence",
            transitions <= 1,
        )
    }

    @Test
    fun serviceBoundNeverTrueWithoutBoundService() {
        val manager = manager()
        assertTrue(!manager.serviceBound.value)
        assertTrue(!manager.isServiceBound())
        // Even a published Connected value (the flap-grace UI
        // hold) is not a bound service: the safety seam stays
        // false until the UserService truly binds.
        setStatus(
            manager,
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
        )
        assertTrue(!manager.serviceBound.value)
        assertTrue(!manager.isServiceBound())
    }

    @Test
    fun rapidBinderEventStormDoesNotOscillate() {
        val manager = manager()
        val sequence = mutableListOf<ShizukuStatus>()
        repeat(20) { i ->
            if (i % 2 == 0) fireBinderDead(manager) else manager.refreshStatus()
            sequence += manager.status.value
        }
        assertTrue(
            "binder storm must never produce Connected: $sequence",
            sequence.none { it is ShizukuStatus.Connected },
        )
        val distinct = sequence.toSet()
        assertTrue(
            "storm settles to at most the dead-binder states: $distinct",
            distinct.all {
                it == ShizukuStatus.NotRunning || it == ShizukuStatus.NotInstalled
            },
        )
    }
}
