package com.appcontrol.pro.v2

import com.appcontrol.pro.ui.v2.ShowSystemPrefs
import com.appcontrol.pro.ui.v2.isHiddenByDefault
import com.appcontrol.pro.ui.v2.isListableApp
import com.appcontrol.pro.ui.v2.screens.BatteryEmptyKind
import com.appcontrol.pro.ui.v2.screens.BulkEmptyKind
import com.appcontrol.pro.ui.v2.screens.batteryEmptyKind
import com.appcontrol.pro.ui.v2.screens.bulkEmptyKind
import com.appcontrol.pro.ui.v2.screens.confirmBarVisible
import com.appcontrol.pro.ui.v2.state.BatteryAppItem
import com.appcontrol.pro.ui.v2.state.BatteryFilter
import com.appcontrol.pro.ui.v2.state.BatteryMode
import com.appcontrol.pro.ui.v2.state.BatteryUiState
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.v2.data.BackgroundEstimate
import com.appcontrol.pro.v2.data.BackgroundEstimateLogic
import com.appcontrol.pro.v2.data.BatteryRestrictionResolver
import com.appcontrol.pro.v2.data.NotifState
import com.appcontrol.pro.v2.data.NotifUnknownReason
import com.appcontrol.pro.v2.data.NotificationStateResolver
import com.appcontrol.pro.v2.data.TodayUsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.3 Worker D: list filtering defaults, honest estimate
 * derivation, notification-state resolution, selection-bar
 * visibility, and empty-state binding logic.
 */
class V213WorkerDTest {

    private fun app(
        pkg: String,
        isSystem: Boolean = false,
        hasLauncher: Boolean = true,
    ): AppRef = AppRef(
        packageName = pkg,
        label = pkg,
        uid = 10000,
        isSystem = isSystem,
        versionCode = 1L,
        installer = null,
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = hasLauncher,
    )

    private fun signals(
        fgServiceMinutes: Double = 0.0,
        bgBytes: Long = 0L,
        trafficMinutes: Double = 0.0,
        netKnown: Boolean = true,
    ): TodayUsageSignals = TodayUsageSignals(
        foregroundMinutes = 0.0,
        foregroundServiceMinutes = fgServiceMinutes,
        bgBytesToday = bgBytes,
        bgTrafficActiveMinutes = trafficMinutes,
        lastUsedMs = 0L,
        netKnown = netKnown,
    )

    // -- List visibility defaults -------------------------------------------

    @Test
    fun obscureSystemComponentsHiddenByDefault() {
        assertTrue(isHiddenByDefault(app("com.vendor.nav", isSystem = true, hasLauncher = false)))
        // Launcher system apps (Chrome-like) stay visible.
        assertFalse(isHiddenByDefault(app("com.android.chrome", isSystem = true, hasLauncher = true)))
        // User apps always visible.
        assertFalse(isHiddenByDefault(app("com.example.chat", isSystem = false, hasLauncher = false)))
    }

    @Test
    fun ownAndShizukuPackagesNeverListed() {
        assertFalse(isListableApp(app("com.appcontrol.pro")))
        assertFalse(isListableApp(app("moe.shizuku.privileged.api")))
        assertTrue(isListableApp(app("com.example.chat")))
    }

    @Test
    fun showSystemDefaultOffAndUpgradeResetsOnce() {
        assertFalse(ShowSystemPrefs.resolve(stored = null, storedVersion = 213))
        assertTrue(ShowSystemPrefs.resolve(stored = true, storedVersion = 213))
        assertFalse(ShowSystemPrefs.resolve(stored = false, storedVersion = 213))
        // Stale ON from an older build resets OFF on upgrade.
        assertFalse(ShowSystemPrefs.resolve(stored = true, storedVersion = 212))
        assertFalse(ShowSystemPrefs.resolve(stored = true, storedVersion = 0))
    }

    @Test
    fun bulkVisibleAppsHideSystemByDefault() {
        val state = BulkUiState(
            apps = listOf(
                BulkAppItem("com.example.chat", "Chat", BulkAppState.ENABLED),
                BulkAppItem("com.vendor.nav", "Nav Bar", BulkAppState.UNKNOWN, isSystemApp = true),
            ),
        )
        assertEquals(listOf("com.example.chat"), state.visibleApps.map { it.packageName })
        assertEquals(1, state.hiddenSystemCount)

        val shown = state.copy(showSystemApps = true)
        assertEquals(2, shown.visibleApps.size)
        assertEquals(0, shown.hiddenSystemCount)
    }

    @Test
    fun bulkSelectAllRespectsSystemFilter() {
        val state = BulkUiState(
            apps = listOf(
                BulkAppItem("com.example.chat", "Chat", BulkAppState.ENABLED, selected = true),
                BulkAppItem("com.vendor.nav", "Nav Bar", BulkAppState.UNKNOWN, isSystemApp = true),
            ),
        )
        // Hidden system app must not block "all visible selected".
        assertTrue(state.allVisibleSelected)
    }

    @Test
    fun batteryVisibleAppsHideSystemByDefault() {
        val state = BatteryUiState(
            apps = listOf(
                BatteryAppItem("com.example.chat", "Chat", mode = BatteryMode.SMART),
                BatteryAppItem("com.vendor.svc", "Service", mode = BatteryMode.SMART, isSystemApp = true),
            ),
        )
        assertEquals(listOf("com.example.chat"), state.visibleApps.map { it.packageName })
        assertEquals(2, state.copy(showSystemApps = true).visibleApps.size)
    }

    // -- Estimate derivation --------------------------------------------------

    @Test
    fun trafficWeightingIsDistinctAndMonotonic() {
        val span = 120.0 // one coarse 2-hour bucket
        val small = BackgroundEstimateLogic.trafficActiveMinutes(60_000L, span)
        val medium = BackgroundEstimateLogic.trafficActiveMinutes(630_900L, span)
        val large = BackgroundEstimateLogic.trafficActiveMinutes(6_000_000L, span)
        assertEquals(1.0, small, 0.001)
        assertTrue(medium > small)
        assertTrue(large > medium)
        // Never exceeds the bucket span, never negative.
        assertEquals(span, BackgroundEstimateLogic.trafficActiveMinutes(Long.MAX_VALUE / 2, span), 0.001)
        assertEquals(0.0, BackgroundEstimateLogic.trafficActiveMinutes(0L, span), 0.001)
    }

    @Test
    fun derivePrefersStrongestRealSignal() {
        val elapsed = 600.0
        val awake = BackgroundEstimateLogic.derive(
            signals(fgServiceMinutes = 30.0, bgBytes = 5_000_000L, trafficMinutes = 40.0),
            wakelockMinutes = 12.0,
            elapsedMinutesToday = elapsed,
        )
        assertTrue(awake is BackgroundEstimate.AwakeTime)
        assertEquals(12.0, awake.minutes, 0.001)

        val fgService = BackgroundEstimateLogic.derive(
            signals(fgServiceMinutes = 30.0, bgBytes = 5_000_000L, trafficMinutes = 40.0),
            wakelockMinutes = null,
            elapsedMinutesToday = elapsed,
        )
        assertTrue(fgService is BackgroundEstimate.ForegroundService)
        assertEquals(30.0, fgService.minutes, 0.001)

        val traffic = BackgroundEstimateLogic.derive(
            signals(bgBytes = 630_900L, trafficMinutes = 10.5),
            wakelockMinutes = null,
            elapsedMinutesToday = elapsed,
        )
        assertTrue(traffic is BackgroundEstimate.TrafficRough)
        assertEquals(10.5, traffic.minutes, 0.001)
    }

    @Test
    fun deriveNeverFabricatesWithoutSignal() {
        val noData = BackgroundEstimateLogic.derive(null, null, 600.0)
        assertEquals(BackgroundEstimate.NoData, noData)

        val netUnknown = BackgroundEstimateLogic.derive(
            signals(netKnown = false), wakelockMinutes = null, elapsedMinutesToday = 600.0,
        )
        assertEquals(BackgroundEstimate.NoData, netUnknown)

        val measuredNone = BackgroundEstimateLogic.derive(
            signals(), wakelockMinutes = null, elapsedMinutesToday = 600.0,
        )
        assertEquals(BackgroundEstimate.MeasuredNone, measuredNone)

        val wakelockZero = BackgroundEstimateLogic.derive(
            null, wakelockMinutes = 0.0, elapsedMinutesToday = 600.0,
        )
        assertEquals(BackgroundEstimate.MeasuredNone, wakelockZero)
    }

    @Test
    fun wakelockUsesRolling24HourWindow() {
        // Wakelock detail covers the last 24 h, so it is not capped
        // by minutes elapsed since midnight.
        val estimate = BackgroundEstimateLogic.derive(
            signals = null,
            wakelockMinutes = 300.0,
            elapsedMinutesToday = 90.0,
        )
        assertTrue(estimate is BackgroundEstimate.AwakeTime)
        assertEquals(300.0, estimate.minutes, 0.001)
    }

    @Test
    fun deriveCapsAtElapsedMinutes() {
        val estimate = BackgroundEstimateLogic.derive(
            signals(fgServiceMinutes = 10_000.0),
            wakelockMinutes = null,
            elapsedMinutesToday = 90.0,
        )
        assertEquals(90.0, estimate.minutes, 0.001)
    }

    @Test
    fun distinctSignalsYieldDistinctEstimates() {
        val a = BackgroundEstimateLogic.derive(
            signals(bgBytes = 100_000L, trafficMinutes = 1.7), null, 600.0,
        )
        val b = BackgroundEstimateLogic.derive(
            signals(bgBytes = 900_000L, trafficMinutes = 15.0), null, 600.0,
        )
        assertTrue(a.minutes != b.minutes)
        assertTrue(
            BackgroundEstimateLogic.rankScore(b) > BackgroundEstimateLogic.rankScore(a),
        )
        // Measured awake time outranks an equal rough traffic estimate.
        val awake = BackgroundEstimate.AwakeTime(10.0)
        val rough = BackgroundEstimate.TrafficRough(10.0, 600_000L)
        assertTrue(
            BackgroundEstimateLogic.rankScore(awake) > BackgroundEstimateLogic.rankScore(rough),
        )
        assertEquals(0.0, BackgroundEstimateLogic.rankScore(BackgroundEstimate.NoData), 0.001)
    }

    // -- Notification state resolution ----------------------------------------

    @Test
    fun notificationResolverBranches() {
        val ignored = NotificationStateResolver.resolve(
            appOpMode = 1, // MODE_IGNORED
            postNotificationsGranted = true,
            targetSdk = 34,
            sdkInt = 34,
        )
        assertEquals(NotifState.OFF, ignored.state)

        val permissionDenied = NotificationStateResolver.resolve(
            appOpMode = 3, // MODE_DEFAULT
            postNotificationsGranted = false,
            targetSdk = 34,
            sdkInt = 34,
        )
        assertEquals(NotifState.OFF, permissionDenied.state)

        val on = NotificationStateResolver.resolve(
            appOpMode = 0, // MODE_ALLOWED
            postNotificationsGranted = true,
            targetSdk = 34,
            sdkInt = 34,
        )
        assertEquals(NotifState.ON, on.state)

        val legacyOn = NotificationStateResolver.resolve(
            appOpMode = 3, // MODE_DEFAULT, pre-33 app: no runtime permission
            postNotificationsGranted = null,
            targetSdk = 30,
            sdkInt = 34,
        )
        assertEquals(NotifState.ON, legacyOn.state)

        val unreadablePermission = NotificationStateResolver.resolve(
            appOpMode = 0,
            postNotificationsGranted = null,
            targetSdk = 34,
            sdkInt = 34,
        )
        assertEquals(NotifState.UNKNOWN, unreadablePermission.state)
        assertEquals(NotifUnknownReason.PERMISSION_UNREADABLE, unreadablePermission.reason)

        val readFailed = NotificationStateResolver.resolve(
            appOpMode = 2, // MODE_ERRORED
            postNotificationsGranted = true,
            targetSdk = 34,
            sdkInt = 34,
        )
        assertEquals(NotifState.UNKNOWN, readFailed.state)
        assertEquals(NotifUnknownReason.READ_FAILED, readFailed.reason)
    }

    // -- Battery restriction resolution ----------------------------------------

    @Test
    fun batteryRestrictionResolverBranches() {
        val ignored = 1 // AppOpsManager.MODE_IGNORED
        val allowed = 0 // MODE_ALLOWED
        val defaultMode = 3 // MODE_DEFAULT
        val errored = 2 // MODE_ERRORED

        assertEquals(true, BatteryRestrictionResolver.resolve(ignored, allowed))
        assertEquals(true, BatteryRestrictionResolver.resolve(errored, ignored))
        assertEquals(false, BatteryRestrictionResolver.resolve(allowed, errored))
        assertEquals(false, BatteryRestrictionResolver.resolve(defaultMode, allowed))
        // RUN_ANY unreadable and nothing ignored: cannot prove either way.
        assertEquals(null, BatteryRestrictionResolver.resolve(errored, allowed))
        assertEquals(null, BatteryRestrictionResolver.resolve(errored, errored))
    }

    @Test
    fun batteryUnknownModeNeverCountsAsDisabled() {
        val state = BatteryUiState(
            directControl = true,
            filter = BatteryFilter.DISABLED,
            apps = listOf(
                BatteryAppItem(
                    "com.example.unknown", "Unknown", mode = BatteryMode.SMART,
                    modeKnown = false,
                ),
                BatteryAppItem(
                    "com.example.off", "Off", mode = BatteryMode.DISABLE,
                    modeKnown = true,
                ),
            ),
        )
        assertEquals(listOf("com.example.off"), state.visibleApps.map { it.packageName })
    }

    // -- Selection bar + empty states ------------------------------------------

    @Test
    fun confirmBarHiddenAtZeroSelection() {
        assertFalse(confirmBarVisible(0))
        assertTrue(confirmBarVisible(1))
        assertTrue(confirmBarVisible(12))
    }

    @Test
    fun bulkEmptyKindDistinguishesHiddenSystemMatches() {
        val apps = listOf(
            BulkAppItem("com.example.chat", "Chat", BulkAppState.ENABLED),
            BulkAppItem("com.vendor.nav", "Nav Bar", BulkAppState.UNKNOWN, isSystemApp = true),
        )
        assertEquals(BulkEmptyKind.NO_APPS, bulkEmptyKind("", emptyList(), false))
        assertEquals(BulkEmptyKind.HIDDEN_SYSTEM_MATCH, bulkEmptyKind("nav", apps, false))
        assertEquals(BulkEmptyKind.SEARCH_NO_MATCH, bulkEmptyKind("zzz", apps, false))
        // With system apps shown, the same query is a plain no-match case
        // only when nothing matches at all.
        assertEquals(BulkEmptyKind.SEARCH_NO_MATCH, bulkEmptyKind("zzz", apps, true))
    }

    @Test
    fun batteryEmptyKindExplainsTier0Filter() {
        // v2.1.4: Always-allow IS readable without Shizuku
        // (PowerManager.isIgnoringBatteryOptimizations), so a
        // readable Smart app under the Always-allow filter is a
        // plain no-match, not an unevaluable filter.
        val tier0Always = BatteryUiState(
            directControl = false,
            filter = BatteryFilter.ALWAYS_ALLOW,
            apps = listOf(BatteryAppItem("com.example.chat", "Chat", mode = BatteryMode.SMART)),
        )
        assertEquals(BatteryEmptyKind.SEARCH_NO_MATCH, batteryEmptyKind(tier0Always))

        // Always-allow with every mode unreadable cannot be evaluated.
        val tier0AlwaysUnreadable = BatteryUiState(
            directControl = false,
            filter = BatteryFilter.ALWAYS_ALLOW,
            apps = listOf(
                BatteryAppItem(
                    "com.example.chat", "Chat", mode = BatteryMode.SMART,
                    modeKnown = false,
                ),
            ),
        )
        assertEquals(
            BatteryEmptyKind.FILTER_MODE_UNREADABLE,
            batteryEmptyKind(tier0AlwaysUnreadable),
        )

        // Disable with every mode unreadable cannot be evaluated either.
        val tier0Unreadable = BatteryUiState(
            directControl = false,
            filter = BatteryFilter.DISABLED,
            apps = listOf(
                BatteryAppItem(
                    "com.example.chat", "Chat", mode = BatteryMode.SMART,
                    modeKnown = false,
                ),
            ),
        )
        assertEquals(BatteryEmptyKind.FILTER_MODE_UNREADABLE, batteryEmptyKind(tier0Unreadable))

        // Disable with readable modes and none disabled is a plain no-match.
        val tier0NoneDisabled = BatteryUiState(
            directControl = false,
            filter = BatteryFilter.DISABLED,
            apps = listOf(BatteryAppItem("com.example.chat", "Chat", mode = BatteryMode.SMART)),
        )
        assertEquals(BatteryEmptyKind.SEARCH_NO_MATCH, batteryEmptyKind(tier0NoneDisabled))

        val hiddenMatch = BatteryUiState(
            directControl = true,
            query = "svc",
            apps = listOf(
                BatteryAppItem("com.example.chat", "Chat", mode = BatteryMode.SMART),
                BatteryAppItem("com.vendor.svc", "Svc", mode = BatteryMode.SMART, isSystemApp = true),
            ),
        )
        assertEquals(BatteryEmptyKind.HIDDEN_SYSTEM_MATCH, batteryEmptyKind(hiddenMatch))

        val noApps = BatteryUiState(apps = emptyList())
        assertEquals(BatteryEmptyKind.NO_APPS, batteryEmptyKind(noApps))
    }
}
