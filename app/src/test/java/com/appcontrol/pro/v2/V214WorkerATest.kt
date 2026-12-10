package com.appcontrol.pro.v2

import com.appcontrol.pro.ui.v2.BatteryApplyMessage
import com.appcontrol.pro.ui.v2.batteryApplyOutcome
import com.appcontrol.pro.ui.v2.screens.BatteryGuidanceKind
import com.appcontrol.pro.ui.v2.screens.BatteryTableGeometry
import com.appcontrol.pro.ui.v2.screens.BatteryTapAction
import com.appcontrol.pro.ui.v2.screens.batteryGuidanceKind
import com.appcontrol.pro.ui.v2.screens.batteryTapAction
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.v2.data.BatteryAvailabilityResolver
import com.appcontrol.pro.v2.data.Tier0Actions
import com.appcontrol.pro.v2.data.Tier0BatteryModeResolver
import com.appcontrol.pro.v2.domain.BatteryUnchangeableReason
import com.appcontrol.pro.v2.domain.OpResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.4 Worker A: Background Apps selector geometry, tap
 * behavior, No-Shizuku state reflection, availability, Shizuku
 * readback outcome, and battery deep-link route order.
 */
class V214WorkerATest {

    // -- Selector geometry (oval + header root causes) ---------------------

    @Test
    fun selectorBlockFitsNarrowestCardRow() {
        // 320 dp phone, widest theme insets (Halo 18 + 18).
        assertTrue(BatteryTableGeometry.selectorBlockFits(320, 18, 18))
        // Orbit (14 + 14) and Classic (16 + 16) at 320 dp.
        assertTrue(BatteryTableGeometry.selectorBlockFits(320, 14, 14))
        assertTrue(BatteryTableGeometry.selectorBlockFits(320, 16, 16))
        // Phone widths.
        assertTrue(BatteryTableGeometry.selectorBlockFits(360, 18, 18))
        assertTrue(BatteryTableGeometry.selectorBlockFits(393, 18, 18))
        // Large font scales widen the column but still fit 320 dp.
        assertTrue(BatteryTableGeometry.selectorBlockFits(320, 18, 18, fontScale = 1.3f))
        assertTrue(BatteryTableGeometry.selectorBlockFits(320, 18, 18, fontScale = 2.0f))
        // Touch target stays at the 48 dp minimum or above.
        assertTrue(BatteryTableGeometry.SELECTOR_TOUCH_DP >= 48)
        assertTrue(
            BatteryTableGeometry.MODE_COLUMN_DP >= BatteryTableGeometry.SELECTOR_TOUCH_DP,
        )
    }

    @Test
    fun modeColumnGrowsWithFontScale() {
        assertEquals(56, BatteryTableGeometry.modeColumnDp(1.0f))
        assertEquals(56, BatteryTableGeometry.modeColumnDp(1.3f))
        assertEquals(64, BatteryTableGeometry.modeColumnDp(1.5f))
        // Capped so the block still fits the narrowest card row.
        assertEquals(76, BatteryTableGeometry.modeColumnDp(2.0f))
        assertEquals(76, BatteryTableGeometry.modeColumnDp(3.0f))
    }

    @Test
    fun headerLabelStepsDownAtLargeFontScale() {
        assertEquals(0, BatteryTableGeometry.headerLabelTier(1.0f))
        assertEquals(0, BatteryTableGeometry.headerLabelTier(1.15f))
        assertEquals(1, BatteryTableGeometry.headerLabelTier(1.3f))
        assertEquals(1, BatteryTableGeometry.headerLabelTier(1.6f))
        assertEquals(2, BatteryTableGeometry.headerLabelTier(2.0f))
    }

    // -- Filter taxonomy (A4) --------------------------------------------------

    @Test
    fun smartFilterMatchesOnlyKnownSmartApps() {
        val state = com.appcontrol.pro.ui.v2.state.BatteryUiState(
            filter = com.appcontrol.pro.ui.v2.state.BatteryFilter.SMART,
            apps = listOf(
                com.appcontrol.pro.ui.v2.state.BatteryAppItem(
                    "com.example.smart", "Smart App", mode = BatteryMode.SMART,
                ),
                com.appcontrol.pro.ui.v2.state.BatteryAppItem(
                    "com.example.off", "Off App", mode = BatteryMode.DISABLE,
                ),
                com.appcontrol.pro.ui.v2.state.BatteryAppItem(
                    "com.example.unknown", "Unknown", mode = BatteryMode.SMART,
                    modeKnown = false,
                ),
            ),
        )
        assertEquals(
            listOf("com.example.smart"),
            state.visibleApps.map { it.packageName },
        )
    }

    // -- Tap behavior --------------------------------------------------------

    @Test
    fun shizukuTapAppliesAutomatically() {
        assertEquals(
            BatteryTapAction.APPLY,
            batteryTapAction(
                directControl = true, changeable = true, modeKnown = true,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.DISABLE,
                applying = false,
            ),
        )
        // Unknown current mode still applies (the write + readback decides).
        assertEquals(
            BatteryTapAction.APPLY,
            batteryTapAction(
                directControl = true, changeable = true, modeKnown = false,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.SMART,
                applying = false,
            ),
        )
    }

    @Test
    fun shizukuTapOnSelectedModeOrWhileApplyingIsIgnored() {
        assertEquals(
            BatteryTapAction.IGNORE,
            batteryTapAction(
                directControl = true, changeable = true, modeKnown = true,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.SMART,
                applying = false,
            ),
        )
        assertEquals(
            BatteryTapAction.IGNORE,
            batteryTapAction(
                directControl = true, changeable = true, modeKnown = true,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.DISABLE,
                applying = true,
            ),
        )
    }

    @Test
    fun noShizukuTapAlwaysShowsGuidance() {
        // Every mode, including the already-selected one and the
        // unreadable state: no dead taps on the guided path.
        for (tapped in BatteryMode.entries) {
            assertEquals(
                BatteryTapAction.SHOW_GUIDANCE,
                batteryTapAction(
                    directControl = false, changeable = true, modeKnown = true,
                    currentMode = BatteryMode.SMART, tappedMode = tapped,
                    applying = false,
                ),
            )
            assertEquals(
                BatteryTapAction.SHOW_GUIDANCE,
                batteryTapAction(
                    directControl = false, changeable = true, modeKnown = false,
                    currentMode = BatteryMode.SMART, tappedMode = tapped,
                    applying = false,
                ),
            )
        }
    }

    @Test
    fun unchangeableAppsNeverActOnTaps() {
        assertEquals(
            BatteryTapAction.IGNORE,
            batteryTapAction(
                directControl = false, changeable = false, modeKnown = true,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.DISABLE,
                applying = false,
            ),
        )
        assertEquals(
            BatteryTapAction.IGNORE,
            batteryTapAction(
                directControl = true, changeable = false, modeKnown = true,
                currentMode = BatteryMode.SMART, tappedMode = BatteryMode.DISABLE,
                applying = false,
            ),
        )
    }

    @Test
    fun guidanceKindMatchesState() {
        assertEquals(
            BatteryGuidanceKind.ALREADY_SET,
            batteryGuidanceKind(true, BatteryMode.DISABLE, BatteryMode.DISABLE),
        )
        assertEquals(
            BatteryGuidanceKind.NORMAL,
            batteryGuidanceKind(true, BatteryMode.SMART, BatteryMode.DISABLE),
        )
        assertEquals(
            BatteryGuidanceKind.UNREADABLE,
            batteryGuidanceKind(false, BatteryMode.SMART, BatteryMode.DISABLE),
        )
    }

    // -- No-Shizuku state reflection ----------------------------------------

    @Test
    fun tier0ModeReflectsRealSystemState() {
        val domain = com.appcontrol.pro.v2.domain.BatteryMode::class
        assertEquals(
            com.appcontrol.pro.v2.domain.BatteryMode.DISABLE,
            Tier0BatteryModeResolver.resolve(restricted = true, ignoringOptimizations = false),
        )
        // Restriction wins over a stale exemption (same order as Shizuku classify).
        assertEquals(
            com.appcontrol.pro.v2.domain.BatteryMode.DISABLE,
            Tier0BatteryModeResolver.resolve(restricted = true, ignoringOptimizations = true),
        )
        assertEquals(
            com.appcontrol.pro.v2.domain.BatteryMode.ALWAYS_ALLOW,
            Tier0BatteryModeResolver.resolve(restricted = false, ignoringOptimizations = true),
        )
        // Exemption alone proves Always Allow even when app-ops are unreadable.
        assertEquals(
            com.appcontrol.pro.v2.domain.BatteryMode.ALWAYS_ALLOW,
            Tier0BatteryModeResolver.resolve(restricted = null, ignoringOptimizations = true),
        )
        assertEquals(
            com.appcontrol.pro.v2.domain.BatteryMode.SMART,
            Tier0BatteryModeResolver.resolve(restricted = false, ignoringOptimizations = false),
        )
        assertEquals(
            null,
            Tier0BatteryModeResolver.resolve(restricted = null, ignoringOptimizations = false),
        )
        assertTrue(domain.isInstance(Tier0BatteryModeResolver.resolve(false, false)))
    }

    // -- Availability ---------------------------------------------------------

    @Test
    fun availabilityMirrorsStaticExclusions() {
        assertEquals(
            BatteryUnchangeableReason.PACKAGE_MISSING,
            BatteryAvailabilityResolver.resolve(false, 10_123, false, false, false),
        )
        assertEquals(
            BatteryUnchangeableReason.SYSTEM_UID,
            BatteryAvailabilityResolver.resolve(true, 1_000, false, false, false),
        )
        assertEquals(
            BatteryUnchangeableReason.PERSISTENT,
            BatteryAvailabilityResolver.resolve(true, 10_123, true, false, false),
        )
        assertEquals(
            BatteryUnchangeableReason.DEVICE_OWNER,
            BatteryAvailabilityResolver.resolve(true, 10_123, false, true, false),
        )
        assertEquals(
            BatteryUnchangeableReason.ROLE_HOLDER,
            BatteryAvailabilityResolver.resolve(true, 10_123, false, false, true),
        )
        assertEquals(
            null,
            BatteryAvailabilityResolver.resolve(true, 10_123, false, false, false),
        )
        // System UID wins over later reasons (gateway order).
        assertEquals(
            BatteryUnchangeableReason.SYSTEM_UID,
            BatteryAvailabilityResolver.resolve(true, 1_000, true, true, true),
        )
    }

    // -- Shizuku readback outcome --------------------------------------------

    @Test
    fun readbackWinsAfterSuccess() {
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.SMART, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Success, readbackMode = BatteryMode.DISABLE,
        )
        assertEquals(BatteryMode.DISABLE, outcome.mode)
        assertEquals(true, outcome.modeKnown)
        assertEquals(true, outcome.success)
        assertEquals(BatteryApplyMessage.APPLIED, outcome.message)
    }

    @Test
    fun successWithoutReadbackShowsTarget() {
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.SMART, previousKnown = true,
            targetMode = BatteryMode.ALWAYS_ALLOW,
            result = OpResult.Success, readbackMode = null,
        )
        assertEquals(BatteryMode.ALWAYS_ALLOW, outcome.mode)
        assertEquals(true, outcome.modeKnown)
        assertEquals(true, outcome.success)
    }

    @Test
    fun failureReflectsReadbackNotRequest() {
        // Partial apply: requested Disable, Android reports Smart.
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.SMART, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Failed("did not stick"), readbackMode = BatteryMode.SMART,
        )
        assertEquals(BatteryMode.SMART, outcome.mode)
        assertEquals(true, outcome.modeKnown)
        assertEquals(false, outcome.success)
        assertEquals(BatteryApplyMessage.FAILED, outcome.message)
        assertEquals("did not stick", outcome.failureReason)
    }

    @Test
    fun failureWithoutReadbackKeepsPreviousState() {
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.ALWAYS_ALLOW, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Failed("transport"), readbackMode = null,
        )
        assertEquals(BatteryMode.ALWAYS_ALLOW, outcome.mode)
        assertEquals(true, outcome.modeKnown)
        assertEquals(false, outcome.success)
    }

    @Test
    fun unverifiedWithMatchingReadbackCountsApplied() {
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.SMART, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Unverified, readbackMode = BatteryMode.DISABLE,
        )
        assertEquals(BatteryMode.DISABLE, outcome.mode)
        assertEquals(true, outcome.success)
        assertEquals(BatteryApplyMessage.APPLIED_UNVERIFIED, outcome.message)
    }

    @Test
    fun unverifiedWithoutMatchingReadbackStaysHonest() {
        val outcome = batteryApplyOutcome(
            previousMode = BatteryMode.SMART, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Unverified, readbackMode = null,
        )
        assertEquals(BatteryMode.SMART, outcome.mode)
        assertEquals(false, outcome.success)
        assertEquals(BatteryApplyMessage.APPLIED_UNVERIFIED, outcome.message)
    }

    // -- Deep-link route order -------------------------------------------------

    @Test
    fun xiaomiRoutesLeadWithPowerKeeper() {
        val order = Tier0Actions.batterySettingsRouteOrder("Xiaomi")
        assertEquals(
            listOf(
                Tier0Actions.BatterySettingsRoute.XIAOMI_HOLD_DETAIL,
                Tier0Actions.BatterySettingsRoute.XIAOMI_HIDDEN_APPS_CONFIG,
                Tier0Actions.BatterySettingsRoute.AOSP_BATTERY_DETAIL,
                Tier0Actions.BatterySettingsRoute.APP_INFO,
            ),
            order,
        )
        assertEquals(order, Tier0Actions.batterySettingsRouteOrder("Redmi"))
        assertEquals(order, Tier0Actions.batterySettingsRouteOrder("POCO"))
    }

    @Test
    fun otherOemsUseAospDetailThenAppInfo() {
        val expected = listOf(
            Tier0Actions.BatterySettingsRoute.AOSP_BATTERY_DETAIL,
            Tier0Actions.BatterySettingsRoute.APP_INFO,
        )
        for (maker in listOf("vivo", "OPPO", "samsung", "Google", "OnePlus", "")) {
            assertEquals(expected, Tier0Actions.batterySettingsRouteOrder(maker))
        }
    }

    @Test
    fun appInfoIsAlwaysTheLastRoute() {
        for (maker in listOf("Xiaomi", "vivo", "samsung", "Google")) {
            assertEquals(
                Tier0Actions.BatterySettingsRoute.APP_INFO,
                Tier0Actions.batterySettingsRouteOrder(maker).last(),
            )
        }
    }

    // -- Mode change both directions, readback reflection ----------------------

    @Test
    fun modeChangesReflectReadbackInBothDirections() {
        // Disable -> Smart (re-enable background running).
        val toSmart = batteryApplyOutcome(
            previousMode = BatteryMode.DISABLE, previousKnown = true,
            targetMode = BatteryMode.SMART,
            result = OpResult.Success, readbackMode = BatteryMode.SMART,
        )
        assertEquals(BatteryMode.SMART, toSmart.mode)
        assertEquals(true, toSmart.success)
        // Allow -> Disable.
        val toDisable = batteryApplyOutcome(
            previousMode = BatteryMode.ALWAYS_ALLOW, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Success, readbackMode = BatteryMode.DISABLE,
        )
        assertEquals(BatteryMode.DISABLE, toDisable.mode)
        assertEquals(true, toDisable.success)
        // Disable -> Allow.
        val toAllow = batteryApplyOutcome(
            previousMode = BatteryMode.DISABLE, previousKnown = true,
            targetMode = BatteryMode.ALWAYS_ALLOW,
            result = OpResult.Success, readbackMode = BatteryMode.ALWAYS_ALLOW,
        )
        assertEquals(BatteryMode.ALWAYS_ALLOW, toAllow.mode)
        assertEquals(true, toAllow.success)
    }

    @Test
    fun readbackMismatchOverridesRequestedMode() {
        // Gateway reports success but Android reads back a
        // different mode: the circle follows Android, both ways.
        val landedSmart = batteryApplyOutcome(
            previousMode = BatteryMode.ALWAYS_ALLOW, previousKnown = true,
            targetMode = BatteryMode.DISABLE,
            result = OpResult.Success, readbackMode = BatteryMode.SMART,
        )
        assertEquals(BatteryMode.SMART, landedSmart.mode)
        val landedAllow = batteryApplyOutcome(
            previousMode = BatteryMode.DISABLE, previousKnown = true,
            targetMode = BatteryMode.SMART,
            result = OpResult.Success, readbackMode = BatteryMode.ALWAYS_ALLOW,
        )
        assertEquals(BatteryMode.ALWAYS_ALLOW, landedAllow.mode)
        // Failed re-enable: circle stays on Disable, failure visible.
        val failedEnable = batteryApplyOutcome(
            previousMode = BatteryMode.DISABLE, previousKnown = true,
            targetMode = BatteryMode.ALWAYS_ALLOW,
            result = OpResult.Failed("exemption refused"),
            readbackMode = BatteryMode.DISABLE,
        )
        assertEquals(BatteryMode.DISABLE, failedEnable.mode)
        assertEquals(false, failedEnable.success)
        assertEquals("exemption refused", failedEnable.failureReason)
    }

    // -- Usage ranking (most-used first) ---------------------------------------

    private fun rankedItem(
        pkg: String,
        name: String,
        rank: com.appcontrol.pro.ui.v2.state.BatteryUsageRank,
        system: Boolean = false,
    ) = com.appcontrol.pro.ui.v2.state.BatteryAppItem(
        packageName = pkg,
        appName = name,
        isSystemApp = system,
        usageRank = rank,
    )

    @Test
    fun foregroundUsageOrdersMostUsedFirst() {
        val items = listOf(
            rankedItem(
                "com.example.light", "Light",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 5.0),
            ),
            rankedItem(
                "com.example.heavy", "Heavy",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 180.0),
            ),
            rankedItem(
                "com.example.mid", "Mid",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 45.0),
            ),
        )
        assertEquals(
            listOf("com.example.heavy", "com.example.mid", "com.example.light"),
            com.appcontrol.pro.ui.v2.state.rankBatteryApps(items).map { it.packageName },
        )
    }

    @Test
    fun rankingFallsBackToEstimateThenBucketThenNone() {
        val items = listOf(
            rankedItem(
                "com.example.none", "None",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(),
            ),
            rankedItem(
                "com.example.bucket", "Bucket",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(standbyBucket = 10),
            ),
            rankedItem(
                "com.example.estimate", "Estimate",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(estimateScore = 30.0),
            ),
            rankedItem(
                "com.example.fgzero", "FgZero",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 0.0),
            ),
        )
        // Measured foreground (even 0) > estimate > bucket > no signal.
        assertEquals(
            listOf(
                "com.example.fgzero", "com.example.estimate",
                "com.example.bucket", "com.example.none",
            ),
            com.appcontrol.pro.ui.v2.state.rankBatteryApps(items).map { it.packageName },
        )
    }

    @Test
    fun rankingIsUnifiedAcrossSystemAndUserApps() {
        val items = listOf(
            rankedItem(
                "com.example.user", "User App",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 20.0),
            ),
            rankedItem(
                "com.vivo.gallery", "Albums",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 90.0),
                system = true,
            ),
        )
        val ranked = com.appcontrol.pro.ui.v2.state.rankBatteryApps(items)
        // System app with the most usage ranks first, never pushed down.
        assertEquals("com.vivo.gallery", ranked.first().packageName)
        // Toggle governs visibility only: hidden when off, ranked
        // position kept when on.
        val hidden = com.appcontrol.pro.ui.v2.state.BatteryUiState(
            apps = ranked, showSystemApps = false,
        )
        assertEquals(
            listOf("com.example.user"),
            hidden.visibleApps.map { it.packageName },
        )
        val shown = com.appcontrol.pro.ui.v2.state.BatteryUiState(
            apps = ranked, showSystemApps = true,
        )
        assertEquals(
            listOf("com.vivo.gallery", "com.example.user"),
            shown.visibleApps.map { it.packageName },
        )
    }

    @Test
    fun rankingTiebreaksAreDeterministic() {
        val rank = com.appcontrol.pro.ui.v2.state.BatteryUsageRank(
            foregroundMinutes = 10.0, lastUsedMs = 1_000L,
        )
        val items = listOf(
            rankedItem("com.example.b", "Beta", rank),
            rankedItem(
                "com.example.recent", "Recent",
                rank.copy(lastUsedMs = 5_000L),
            ),
            rankedItem("com.example.a", "Alpha", rank),
        )
        assertEquals(
            listOf("com.example.recent", "com.example.a", "com.example.b"),
            com.appcontrol.pro.ui.v2.state.rankBatteryApps(items).map { it.packageName },
        )
        // Same input, same output (stable across recomputes).
        assertEquals(
            com.appcontrol.pro.ui.v2.state.rankBatteryApps(items),
            com.appcontrol.pro.ui.v2.state.rankBatteryApps(items.reversed()),
        )
    }

    @Test
    fun searchPreservesRankOrder() {
        val items = listOf(
            rankedItem(
                "com.example.chat", "Chat Heavy",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 120.0),
            ),
            rankedItem(
                "com.example.chatter", "Chatter Light",
                com.appcontrol.pro.ui.v2.state.BatteryUsageRank(foregroundMinutes = 3.0),
            ),
        )
        val state = com.appcontrol.pro.ui.v2.state.BatteryUiState(
            apps = com.appcontrol.pro.ui.v2.state.rankBatteryApps(items),
            query = "chat",
        )
        assertEquals(
            listOf("com.example.chat", "com.example.chatter"),
            state.visibleApps.map { it.packageName },
        )
    }

    @Test
    fun cachedOrderRendersInstantlyWithNewAppsLast() {
        val items = listOf(
            rankedItem("com.example.new", "New App", com.appcontrol.pro.ui.v2.state.BatteryUsageRank()),
            rankedItem("com.example.second", "Second", com.appcontrol.pro.ui.v2.state.BatteryUsageRank()),
            rankedItem("com.example.first", "First", com.appcontrol.pro.ui.v2.state.BatteryUsageRank()),
        )
        assertEquals(
            listOf("com.example.first", "com.example.second", "com.example.new"),
            com.appcontrol.pro.ui.v2.state.orderByCachedRank(
                items,
                listOf("com.example.first", "com.example.second"),
            ).map { it.packageName },
        )
        // Empty cache leaves the list untouched.
        assertEquals(
            items,
            com.appcontrol.pro.ui.v2.state.orderByCachedRank(items, emptyList()),
        )
    }
}
