package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.screens.BackgroundBatteryScreen
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.state.DangerModePhase
import com.appcontrol.pro.ui.v2.state.DangerModeUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/**
 * Shizuku stability rendered tests (v2.1.4 Worker C):
 *
 *  - Connecting progress renders in a fixed-height area;
 *    percentage is monotonic and reaches 100% only on a true
 *    Connected state
 *  - No layout jump across NotRunning -> Connecting ->
 *    Connected (first row position stable)
 *  - Row states stable across status changes (Allowed never
 *    flips to Unknown while connecting)
 *  - "State needs Shizuku" not truncated at 320dp/font 1.3
 *
 * Surfaces: Background Data, Background Apps, Notification
 * Control, dashboard Shizuku button, Danger Mode entry.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class ShizukuStabilityRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private fun setBattery(status: ShizukuStatus) {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            BackgroundBatteryScreen(
                state = RenderFixtures.batteryState(directControl = false)
                    .copy(shizukuStatus = status),
                onBack = {},
                onQueryChange = {},
                onFilterChange = {},
                onShowSystemChange = {},
                onModeChange = { _, _ -> },
                onOpenAppSettings = {},
                onRetry = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
            )
        }
    }

    private fun setBulk(status: ShizukuStatus, notifications: Boolean) {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            val state = RenderFixtures.bulkState(directControl = false)
                .copy(shizukuStatus = status)
            if (notifications) {
                NotificationControlScreen(
                    state = state,
                    onBack = {},
                    onQueryChange = {},
                    onShowSystemChange = {},
                    onToggleApp = {},
                    onSelectAllVisible = {},
                    onClearSelection = {},
                    onConfirmApply = {},
                    onRetry = {},
                    onDismissResults = {},
                    onShizukuDownload = {},
                    onShizukuStart = {},
                    onShizukuAuthorize = {},
                    onShizukuManage = {},
                )
            } else {
                BackgroundDataScreen(
                    state = state,
                    onBack = {},
                    onQueryChange = {},
                    onShowSystemChange = {},
                    onToggleApp = {},
                    onSelectAllVisible = {},
                    onClearSelection = {},
                    onConfirmApply = {},
                    onRetry = {},
                    onDismissResults = {},
                    onShizukuDownload = {},
                    onShizukuStart = {},
                    onShizukuAuthorize = {},
                    onShizukuManage = {},
                )
            }
        }
    }

    private fun setDashboard(status: ShizukuStatus) {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            DashboardScreen(
                state = RenderFixtures.dashboardState(
                    emptyList(), shizukuConnected = status is ShizukuStatus.Connected,
                ).copy(shizukuStatus = status),
                onSmartScan = {},
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = {},
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = {},
                onOpenGlobalVpn = {},
                onOpenSettings = {},
                onGrantUsageAccess = {},
                onGrantNotificationAccess = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
            )
        }
    }

    private fun firstRowTopDp(appLabel: String): Float {
        val node = rule.onAllNodesWithText(appLabel).onFirst()
            .fetchSemanticsNode()
        return node.boundsInRoot.top / RenderConfigs.PHONE.density
    }

    private fun progressPercents(): List<Int> {
        val regex = Regex("""(\d{1,3})\s*%""")
        return rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)
                ?.map { it.text } ?: emptyList()
        }.mapNotNull { regex.find(it)?.groupValues?.get(1)?.toIntOrNull() }
    }

    private fun progressHeightsDp(): List<Float> {
        val tagged = rule.onAllNodesWithTag("shizuku_progress", useUnmergedTree = true)
            .fetchSemanticsNodes()
        val nodes = if (tagged.isNotEmpty()) {
            tagged
        } else {
            rule.onAllNodes(
                SemanticsMatcher.keyIsDefined(SemanticsProperties.ProgressBarRangeInfo),
                useUnmergedTree = true,
            ).fetchSemanticsNodes()
        }
        return nodes.map {
            (it.boundsInRoot.bottom - it.boundsInRoot.top) /
                RenderConfigs.PHONE.density
        }
    }

    @Test(timeout = 300_000)
    fun noLayoutJumpAcrossShizukuStatesBattery() {
        setBattery(ShizukuStatus.NotRunning)
        val before = firstRowTopDp("AirVid")
        rule.captureRender("shizuku-battery-notrunning-halo-light-390")
        setBattery(ShizukuStatus.Connecting(apiVersion = 13))
        val during = firstRowTopDp("AirVid")
        rule.captureRender("shizuku-battery-connecting-halo-light-390")
        setBattery(ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true))
        val after = firstRowTopDp("AirVid")
        rule.captureRender("shizuku-battery-connected-halo-light-390")
        checkRendered(abs(during - before) <= 2f) {
            "first row jumped on Connecting: before=$before during=$during"
        }
        checkRendered(abs(after - before) <= 2f) {
            "first row jumped on Connected: before=$before after=$after"
        }
    }

    @Test(timeout = 300_000)
    fun noLayoutJumpAcrossShizukuStatesBulk() {
        for (notifications in listOf(false, true)) {
            setBulk(ShizukuStatus.NotRunning, notifications)
            val before = firstRowTopDp("AirVid")
            setBulk(ShizukuStatus.Connecting(apiVersion = 13), notifications)
            val during = firstRowTopDp("AirVid")
            setBulk(
                ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
                notifications,
            )
            val after = firstRowTopDp("AirVid")
            val surface = if (notifications) "notifications" else "background-data"
            checkRendered(abs(during - before) <= 2f) {
                "$surface first row jumped on Connecting: $before -> $during"
            }
            checkRendered(abs(after - before) <= 2f) {
                "$surface first row jumped on Connected: $before -> $after"
            }
            // F6: capture after assertions (best-effort PNG).
            rule.captureRender("shizuku-$surface-connected-halo-light-390")
        }
    }

    @Test(timeout = 300_000)
    fun connectingProgressFixedHeightMonotonicTo100OnlyOnConnect() {
        // Stage milestones (Worker L): binder 20 -> permission
        // 45 -> binding 70, creeping toward stage caps, never
        // 100 until truly Connected.
        val stages = listOf(
            com.appcontrol.pro.privileged.ConnectStage.BINDER to 20,
            com.appcontrol.pro.privileged.ConnectStage.PERMISSION to 45,
            com.appcontrol.pro.privileged.ConnectStage.BINDING to 70,
        )
        val heightsDp = mutableListOf<Float>()
        val seenPercents = mutableListOf<Int>()
        for ((stage, milestone) in stages) {
            setBattery(
                ShizukuStatus.Connecting(
                    apiVersion = 13, stage = stage, percent = milestone,
                ),
            )
            rule.mainClock.advanceTimeBy(300)
            rule.settle()
            val heights = progressHeightsDp()
            checkRendered(heights.isNotEmpty()) {
                "connecting progress bar must render ($stage)"
            }
            heightsDp += heights
            val percents = progressPercents()
            checkRendered(percents.isNotEmpty()) {
                "connecting percentage must render ($stage)"
            }
            checkRendered(percents.all { it in milestone..99 }) {
                "percent must stay within [$milestone, 99] at $stage: $percents"
            }
            seenPercents += percents
        }
        val spread = (heightsDp.maxOrNull() ?: 0f) - (heightsDp.minOrNull() ?: 0f)
        checkRendered(spread <= 2f) {
            "progress area must be fixed-height across stages: $heightsDp"
        }
        checkRendered(
            seenPercents.zipWithNext().all { (a, b) -> b >= a },
        ) { "percent must be monotonic: $seenPercents" }
        // F6: capture after assertions (best-effort PNG); the
        // Connecting state is still on screen here.
        rule.captureRender("shizuku-connecting-progress-halo-light-390")
        // 100% only on true connect.
        setBattery(ShizukuStatus.Connected(2000, 13, true))
        rule.settle()
        val connectedPercents = progressPercents()
        checkRendered(connectedPercents.all { it == 100 }) {
            "100% only when connected: $connectedPercents"
        }
    }

    @Test(timeout = 300_000)
    fun rowStatesStableAcrossConnecting() {
        setBulk(ShizukuStatus.NotRunning, notifications = false)
        val allowedBefore = rule.onAllNodesWithText("Allowed")
            .fetchSemanticsNodes().size
        setBulk(ShizukuStatus.Connecting(apiVersion = 13), notifications = false)
        val allowedDuring = rule.onAllNodesWithText("Allowed")
            .fetchSemanticsNodes().size
        val unknownDuring = rule.onAllNodesWithText("Unknown")
            .fetchSemanticsNodes().size
        checkRendered(allowedDuring == allowedBefore && allowedBefore > 0) {
            "Allowed rows must not flip while connecting: " +
                "before=$allowedBefore during=$allowedDuring"
        }
        checkRendered(unknownDuring <= 1) {
            "only the genuinely-unknown fixture row may read Unknown: " +
                "$unknownDuring"
        }
    }

    @Test(timeout = 300_000)
    fun stateNeedsShizukuTextFitsNarrowFont130() {
        rule.setThemedContent(
            DashboardDesign.HALO, false, RenderConfigs.NARROW_FONT130,
        ) {
            BackgroundDataScreen(
                state = RenderFixtures.bulkState(directControl = false)
                    .copy(shizukuStatus = ShizukuStatus.NotRunning),
                onBack = {},
                onQueryChange = {},
                onShowSystemChange = {},
                onToggleApp = {},
                onSelectAllVisible = {},
                onClearSelection = {},
                onConfirmApply = {},
                onRetry = {},
                onDismissResults = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
            )
        }
        // Production rows carry the combined label
        // "No background data today · State needs Shizuku"
        // (Worker B layout: state chip below the subtitle,
        // subtitle wraps to 3 lines), so search by substring.
        // F9: the fixture's 4th row sits below the fold at
        // 320dp/font-1.3 and LazyColumn never composes it —
        // scroll it into view before asserting.
        rule.scrollUntilNodeFullyVisible(
            hasText("State needs Shizuku", substring = true),
        )
        rule.settle()
        val nodes = rule.onAllNodesWithText(
            "State needs Shizuku", substring = true,
        ).fetchSemanticsNodes()
        checkRendered(nodes.isNotEmpty()) {
            "'State needs Shizuku' row state must render in No-Shizuku mode"
        }
        for (node in nodes) {
            val bounds = node.boundsInRoot
            val widthDp = (bounds.right - bounds.left) /
                RenderConfigs.NARROW_FONT130.density
            val heightDp = (bounds.bottom - bounds.top) /
                RenderConfigs.NARROW_FONT130.density
            val intrinsicDp = intrinsicTextWidthPx(
                "State needs Shizuku", 12f, false,
                RenderConfigs.NARROW_FONT130,
            ) / RenderConfigs.NARROW_FONT130.density
            // Not truncated iff the phrase fits on one line
            // (width >= intrinsic) OR the combined label
            // wrapped into a tall, wide-enough block (the
            // Worker B layout: >=150dp wide, >=36dp tall =
            // two+ lines at font-scale 1.3, chip below).
            val fitsOneLine = widthDp >= intrinsicDp * 0.92f
            val wrappedCleanly = widthDp >= 150f && heightDp >= 36f
            checkRendered(fitsOneLine || wrappedCleanly) {
                "'State needs Shizuku' truncated at 320dp/1.3: " +
                    "rendered=${widthDp}dp x ${heightDp}dp " +
                    "intrinsic=${intrinsicDp}dp"
            }
        }
        rule.captureRender("shizuku-needs-text-halo-light-320f130")
    }

    @Test(timeout = 300_000)
    fun dashboardButtonAndDangerModeEntryStableAcrossStates() {
        val tops = mutableListOf<Float>()
        for (status in listOf(
            ShizukuStatus.NotRunning,
            ShizukuStatus.Connecting(apiVersion = 13),
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
        )) {
            setDashboard(status)
            rule.scrollUntilNodeFullyVisible(hasText("Danger Mode"))
            rule.settle()
            val node = rule.onAllNodesWithTag("danger_mode_section")
                .onFirst().fetchSemanticsNode()
            tops += node.boundsInRoot.top / RenderConfigs.PHONE.density
            rule.captureRender(
                "shizuku-dashboard-${status.javaClass.simpleName.lowercase()}-halo-light-390",
            )
        }
        checkRendered(tops.max() - tops.min() <= 2f) {
            "Danger Mode entry must not jump across Shizuku states: $tops"
        }
        // Danger Mode entry with absent Shizuku: guidance, no fake run.
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            DashboardScreen(
                state = RenderFixtures.dashboardState(emptyList(), shizukuConnected = false)
                    .copy(
                        shizukuStatus = ShizukuStatus.NotRunning,
                        dangerMode = DangerModeUiState(
                            phase = DangerModePhase.IDLE,
                            showShizukuGuidance = true,
                        ),
                    ),
                onSmartScan = {},
                onDangerAction = { _, _ -> },
                onDangerTap = {},
                onIgnoreDangerApp = {},
                onDismissDangerDetail = {},
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = {},
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = {},
                onOpenGlobalVpn = {},
                onOpenSettings = {},
                onGrantUsageAccess = {},
                onGrantNotificationAccess = {},
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
                onShizukuManage = {},
            )
        }
        checkRendered(
            rule.onAllNodesWithTag("danger_mode_guidance_sheet")
                .fetchSemanticsNodes().isNotEmpty(),
        ) { "absent-Shizuku Danger Mode entry must show guidance" }
        checkRendered(
            rule.onAllNodesWithTag("danger_mode_confirm_button")
                .fetchSemanticsNodes().isEmpty(),
        ) { "absent-Shizuku Danger Mode must not offer a fake run" }
    }
}
