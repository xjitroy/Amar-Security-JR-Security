package com.appcontrol.pro.ui.v2.render

import android.content.Context
import android.os.Trace
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import com.appcontrol.pro.ui.v2.components.applyingPulse
import com.appcontrol.pro.ui.v2.theme.LocalMotionScale
import androidx.compose.ui.test.filterToOne
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import com.appcontrol.pro.ui.v2.DashboardViewModel
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.ScanPhase
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.ScoreEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Loop 9 diagnostic: is the ShadowTrace OOM (a) a production
 * surface that never reaches compose idle, or (b) harness
 * trace accumulation?
 *
 * Control experiment in one method:
 *  1. Tracing ON (Robolectric default): pump 60 frames and
 *     measure ShadowTrace.previousSections growth.
 *  2. Tracing OFF (harness fix): diagnoseIdle must report
 *     idle reached within budget and a bounded trace queue.
 *  3. After the mark-non-threat tap (the A3 method's flow),
 *     idle must again be reached.
 *
 * If (a) were true, step 2/3 would exhaust the frame budget
 * with a constantly changing semantics fingerprint. If (b),
 * step 1 shows unbounded queue growth while steps 2/3 idle
 * quickly. Production animations are state-gated
 * (scanning/connecting/applying) and read in draw/layer
 * lambdas, so (b) is expected; this test is the evidence.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class IdleDiagnosticTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()
    private lateinit var testDispatcher: TestDispatcher

    @Before
    fun setUp() {
        testDispatcher = StandardTestDispatcher()
        Dispatchers.setMain(testDispatcher)
        val ctxField = AppGraph::class.java.getDeclaredField("appContext")
        ctxField.isAccessible = true
        if (ctxField.get(AppGraph) == null) {
            AppGraph.init(context)
        } else {
            ctxField.set(AppGraph, context.applicationContext)
        }
        context.applicationContext
            .getSharedPreferences("non_threat_marks_v211", Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    @After
    fun tearDown() {
        ScanCoordinator.cancelCurrent()
        Dispatchers.resetMain()
    }

    @Suppress("UNCHECKED_CAST")
    private fun seededVm(): DashboardViewModel {
        val dangers = listOf(
            RenderFixtures.oemRevocableDanger(),
            RenderFixtures.malwareDanger(),
        )
        val marginals = ScoreEngine.marginalDeductions(dangers)
        val findings = dangers.map { danger ->
            RenderFixtures.finding(
                context, danger,
                scorePoints = marginals[danger.id] ?: 0,
                fixable = true,
            )
        }
        val report = ScanReport(
            score = ScoreEngine.score(dangers),
            dangers = dangers,
            appsScanned = 2,
            scannedAtMs = 1_800_000_000_000L,
            trackingUsed = false,
            notes = emptyList(),
        )
        val vm = DashboardViewModel()
        val stateField = DashboardViewModel::class.java.getDeclaredField("_state")
        stateField.isAccessible = true
        (stateField.get(vm) as MutableStateFlow<DashboardUiState>).value =
            DashboardUiState(
                score = report.score,
                scanPhase = ScanPhase.DONE,
                dangers = findings,
                scoreBreakdown = ScoreEngine.breakdown(dangers),
                offlineDbReady = true,
            )
        val reportField = DashboardViewModel::class.java.getDeclaredField("lastReport")
        reportField.isAccessible = true
        reportField.set(vm, report)
        return vm
    }

    @Test(timeout = 240_000)
    fun dashboardIdleAndTraceQueueDiagnostic() {
        val vm = seededVm()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            val state by vm.state.collectAsState()
            DashboardScreen(
                state = state,
                onSmartScan = vm::onSmartScan,
                onDangerAction = vm::onDangerAction,
                onDangerTap = vm::onDangerTap,
                onIgnoreDangerApp = vm::onIgnoreDangerApp,
                onDismissDangerDetail = vm::onDismissDangerDetail,
                onOpenNotifications = {},
                onOpenBattery = {},
                onOpenData = {},
                onOpenTracking = {},
                onOpenDns = {},
                onOpenSmartRun = {},
                onOpenPermanentDelete = {},
                onOpenThreatHistory = {},
                onMarkNonThreat = vm::onMarkNonThreat,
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

        // Control: Robolectric default tracing ON. Bare frames
        // on an idle dashboard emit no sections (measured
        // 0 -> 0), so pump real work: scroll swipes with frame
        // advances, the A3 pattern that grew the queue.
        enableRobolectricTracingForControl()
        val queueBefore = traceQueueSize()
        val scrollable = rule.onAllNodes(
            androidx.compose.ui.test.hasScrollAction(),
        ).fetchSemanticsNodes().maxByOrNull { it.boundsInRoot.height }!!
        val scrollNode = rule.onAllNodes(
            androidx.compose.ui.test.hasScrollAction(),
        ).filterToOne(
            androidx.compose.ui.test.SemanticsMatcher("fullHeight") {
                it.id == scrollable.id
            },
        )
        repeat(6) {
            scrollNode.performTouchInput {
                swipeUp(
                    startY = center.y + height * 0.22f,
                    endY = center.y - height * 0.22f,
                    durationMillis = 120,
                )
            }
            rule.mainClock.advanceTimeBy(300)
        }
        val queueAfterOn = traceQueueSize()
        println(
            "V214-TRACE-CONTROL tracingOn queue $queueBefore -> $queueAfterOn " +
                "after 6 scroll swipes",
        )

        // Fix: tracing OFF; idle must be reached, queue bounded.
        disableRobolectricTracing()
        val initial = rule.diagnoseIdle("dashboard-initial")
        checkRendered(initial.idleReached) {
            "dashboard never reached idle: ${initial.describe()}"
        }
        checkRendered(initial.traceQueueEnd < 100) {
            "trace queue not bounded with tracing off: ${initial.describe()}"
        }

        // The A3 flow: scroll to Flashlight, tap mark, confirm.
        // The tracing control already scrolled down; return to
        // the top first so the downward search can find it.
        rule.scrollToTopBounded()
        rule.scrollUntilTextBounded("Flashlight")
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("threat_card_mark_non_threat"),
        )
        val afterScroll = rule.diagnoseIdle("dashboard-after-scroll")
        checkRendered(afterScroll.idleReached) {
            "dashboard not idle after bounded scroll: ${afterScroll.describe()}"
        }
        // diagnoseIdle advanced frames; re-anchor on Flashlight
        // before reading its bounds (lazy items recycle).
        rule.scrollUntilTextBounded("Flashlight")
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("threat_card_mark_non_threat"),
        )
        val flashTop = rule.onAllNodesWithText("Flashlight").fetchSemanticsNodes()
            .first().boundsInRoot.top
        val root = rule.renderRoot().fetchSemanticsNode().boundsInRoot
        val markButtons = rule.onAllNodes(hasTestTag("threat_card_mark_non_threat"))
            .fetchSemanticsNodes()
        checkRendered(markButtons.isNotEmpty()) { "mark button not rendered" }
        val visibleIndices = markButtons.indices.filter { index ->
            val b = markButtons[index].boundsInRoot
            b.top >= root.top - 1f && b.bottom <= root.bottom + 1f && b.height > 0f
        }
        checkRendered(visibleIndices.isNotEmpty()) {
            "no fully visible mark button; bounds=" +
                markButtons.map { it.boundsInRoot }.toString()
        }
        val targetIndex = visibleIndices.minByOrNull { index ->
            kotlin.math.abs(markButtons[index].boundsInRoot.top - flashTop)
        }!!
        rule.onAllNodes(hasTestTag("threat_card_mark_non_threat"))[targetIndex]
            .performClick()
        rule.settle()
        if (rule.onAllNodesWithText("Mark non-threat").fetchSemanticsNodes().isNotEmpty()) {
            rule.onAllNodesWithText("Mark non-threat")[0].performClick()
        }
        val afterTap = rule.diagnoseIdle("dashboard-after-mark-tap")
        checkRendered(afterTap.idleReached) {
            "dashboard not idle after mark tap: ${afterTap.describe()}"
        }
        checkRendered(afterTap.traceQueueEnd < 100) {
            "trace queue grew after tap: ${afterTap.describe()}"
        }
        println(
            "V214-TRACE-CONTROL summary on=$queueAfterOn " +
                "initial=${initial.describe()} afterTap=${afterTap.describe()}",
        )
    }

    /**
     * Loop-9 production surface (Checker 1 r3 jstack):
     * MotionComponents.applyingPulse created its infinite
     * transition ungated at motionScale=0, where
     * motionDuration() returns 0 — an infiniteRepeatable
     * tween(0ms) frame storm that never lets compose idle
     * (BulkSelectScreen + BackgroundBatteryScreen applying
     * rows; D1 matrix ComposeTimeouts). Role 3 gated it:
     * scale 0 now returns a static drawBehind.
     *
     * Evidence in one method:
     *  - scale 0 (harness/reduced-motion): applying surface
     *    reaches idle, trace queue stays 0.
     *  - scale 1 control (intentional pulse while applying):
     *    tracing ON shows per-frame section production
     *    (queue grows) — the infinite animation is real and
     *    by design at full motion; at scale 0 it must not run.
     */
    @Test(timeout = 240_000)
    fun applyingPulseSurfaceIdlesAtZeroMotionScale() {
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .applyingPulse(active = true),
            ) {
                Text("Applying row")
            }
        }
        val zeroScale = rule.diagnoseIdle("applying-pulse-scale0")
        checkRendered(zeroScale.idleReached) {
            "applyingPulse surface never idles at motionScale=0: " +
                zeroScale.describe()
        }
        checkRendered(zeroScale.traceQueueEnd < 100) {
            "applyingPulse produced trace sections at scale 0: " +
                zeroScale.describe()
        }

        // Control at full motion: the pulse is intentional
        // while applying; prove frames are produced (trace
        // sections accumulate) so the scale-0 idle above is
        // the gate working, not a dead surface.
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            CompositionLocalProvider(LocalMotionScale provides 1f) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .applyingPulse(active = true),
                ) {
                    Text("Applying row")
                }
            }
        }
        enableRobolectricTracingForControl()
        val before = traceQueueSize()
        repeat(60) { rule.mainClock.advanceTimeByFrame() }
        val after = traceQueueSize()
        println(
            "V214-TRACE-CONTROL applyingPulse scale1 queue $before -> $after " +
                "after 60 frames",
        )
        checkRendered(after > before) {
            "control surface produced no frames at scale 1 " +
                "(queue $before -> $after); scale-0 idle would be meaningless"
        }
        disableRobolectricTracing()
    }
}
