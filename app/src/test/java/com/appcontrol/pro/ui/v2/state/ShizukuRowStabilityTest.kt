package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.stableDirectControl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Worker L (v2.1.4): row-state + tier stability.
 *
 * Jit's phone test showed rows flipping Allowed <-> Unknown
 * while Shizuku reconnected. These tests pin the merge rules:
 * a fresh unresolved read never overwrites a resolved row, a
 * fresh resolved read always wins, and the control-path tier
 * holds through a Connecting episode.
 */
class ShizukuRowStabilityTest {

    private fun bulkItem(
        state: BulkAppState,
        detail: String? = null,
    ) = BulkAppItem(
        packageName = "com.example.app",
        appName = "Example",
        state = state,
        detailLabel = detail,
    )

    @Test
    fun freshUnknownKeepsPreviousResolvedBulkState() {
        assertEquals(
            BulkAppState.ALLOWED,
            resolveStableBulkState(BulkAppState.UNKNOWN, BulkAppState.ALLOWED),
        )
        assertEquals(
            BulkAppState.RESTRICTED,
            resolveStableBulkState(BulkAppState.UNKNOWN, BulkAppState.RESTRICTED),
        )
    }

    @Test
    fun freshKnownBulkStateAlwaysWins() {
        assertEquals(
            BulkAppState.RESTRICTED,
            resolveStableBulkState(BulkAppState.RESTRICTED, BulkAppState.ALLOWED),
        )
        assertEquals(
            BulkAppState.ALLOWED,
            resolveStableBulkState(BulkAppState.ALLOWED, BulkAppState.UNKNOWN),
        )
    }

    @Test
    fun unknownWithoutPreviousStaysUnknown() {
        assertEquals(
            BulkAppState.UNKNOWN,
            resolveStableBulkState(BulkAppState.UNKNOWN, null),
        )
        assertEquals(
            BulkAppState.UNKNOWN,
            resolveStableBulkState(BulkAppState.UNKNOWN, BulkAppState.UNKNOWN),
        )
    }

    @Test
    fun stableBulkItemKeepsStateAndDetailPairTogether() {
        val previous = bulkItem(BulkAppState.ALLOWED, "Background data: 34 MB today")
        val fresh = bulkItem(
            BulkAppState.UNKNOWN,
            "No background data today · State needs Shizuku",
        )
        val merged = stableBulkItem(fresh, previous)
        assertEquals(BulkAppState.ALLOWED, merged.state)
        assertEquals("Background data: 34 MB today", merged.detailLabel)
    }

    @Test
    fun stableBulkItemFreshKnownReplacesPair() {
        val previous = bulkItem(BulkAppState.ALLOWED, "Background data: 34 MB today")
        val fresh = bulkItem(BulkAppState.RESTRICTED, "Background data: 0 MB today")
        val merged = stableBulkItem(fresh, previous)
        assertEquals(BulkAppState.RESTRICTED, merged.state)
        assertEquals("Background data: 0 MB today", merged.detailLabel)
    }

    @Test
    fun stableBulkItemWithoutPreviousIsFresh() {
        val fresh = bulkItem(BulkAppState.UNKNOWN, "State needs Shizuku")
        assertEquals(fresh, stableBulkItem(fresh, null))
    }

    @Test
    fun batteryUnreadableKeepsPreviousMode() {
        val (mode, known) = resolveStableBatteryMode(
            freshMode = BatteryMode.SMART,
            freshKnown = false,
            previousMode = BatteryMode.DISABLE,
            previousKnown = true,
        )
        assertEquals(BatteryMode.DISABLE, mode)
        assertTrue(known)
    }

    @Test
    fun batteryFreshKnownWinsAndUnknownWithoutPreviousStays() {
        val (mode, known) = resolveStableBatteryMode(
            freshMode = BatteryMode.ALWAYS_ALLOW,
            freshKnown = true,
            previousMode = BatteryMode.DISABLE,
            previousKnown = true,
        )
        assertEquals(BatteryMode.ALWAYS_ALLOW, mode)
        assertTrue(known)

        val (mode2, known2) = resolveStableBatteryMode(
            freshMode = BatteryMode.SMART,
            freshKnown = false,
            previousMode = null,
            previousKnown = false,
        )
        assertEquals(BatteryMode.SMART, mode2)
        assertFalse(known2)
    }

    @Test
    fun stableBatteryItemKeepsModeBucketAndReasonTogether() {
        val previous = BatteryAppItem(
            packageName = "com.example.app",
            appName = "Example",
            mode = BatteryMode.DISABLE,
            modeKnown = true,
            bucketInfo = "Standby: Rare",
            stateReasonLabel = null,
        )
        val fresh = BatteryAppItem(
            packageName = "com.example.app",
            appName = "Example",
            mode = BatteryMode.SMART,
            modeKnown = false,
            bucketInfo = "",
            stateReasonLabel = "State needs Shizuku",
        )
        val merged = stableBatteryItem(fresh, previous)
        assertEquals(BatteryMode.DISABLE, merged.mode)
        assertTrue(merged.modeKnown)
        assertEquals("Standby: Rare", merged.bucketInfo)
        assertEquals(null, merged.stateReasonLabel)
    }

    @Test
    fun tierHoldsThroughConnecting() {
        val connecting = ShizukuStatus.Connecting(apiVersion = 13)
        assertTrue(stableDirectControl(connecting, previousDirect = true))
        assertFalse(stableDirectControl(connecting, previousDirect = false))
        assertTrue(
            stableDirectControl(
                ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                previousDirect = false,
            ),
        )
        assertFalse(stableDirectControl(ShizukuStatus.NotRunning, previousDirect = true))
        assertFalse(stableDirectControl(ShizukuStatus.NotInstalled, previousDirect = true))
        assertFalse(
            stableDirectControl(
                ShizukuStatus.PermissionRequired(13),
                previousDirect = true,
            ),
        )
        assertFalse(
            stableDirectControl(ShizukuStatus.Error("x"), previousDirect = true),
        )
    }

    @Test
    fun tierSequenceNeverOscillatesAcrossReconnect() {
        val statuses = listOf(
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
            ShizukuStatus.Connecting(apiVersion = 13),
            ShizukuStatus.Connecting(apiVersion = 13),
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
        )
        var direct = false
        val tiers = statuses.map { status ->
            direct = stableDirectControl(status, direct)
            direct
        }
        assertEquals(listOf(true, true, true, true), tiers)
    }
}
