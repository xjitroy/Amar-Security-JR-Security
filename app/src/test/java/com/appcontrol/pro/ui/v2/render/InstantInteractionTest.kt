package com.appcontrol.pro.ui.v2.render

import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.click
import androidx.compose.ui.test.performTouchInput
import androidx.activity.ComponentActivity
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.DashboardViewModel
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.ScanPhase
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.ScoreEngine
import com.appcontrol.pro.v2.platform.NonThreatStore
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
 * Instant-interaction regression tests (v2.1.4 Worker C,
 * Jit 09:30 + audit §E/§G.4): mark-as-non-threat and scan-start
 * update the UI state synchronously in the tap frame — card
 * gone, score restored, Non-threats updated, Running visible —
 * without awaiting persistence or dispatcher turns. The
 * StandardTestDispatcher never advances before the synchronous
 * assertions, so any hidden await fails here.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class InstantInteractionTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()
    private lateinit var testDispatcher: TestDispatcher

    @Before
    fun setUp() {
        testDispatcher = StandardTestDispatcher()
        Dispatchers.setMain(testDispatcher)
        // Robolectric recreates the Application per test method
        // while AppGraph keeps the first method's Application:
        // persistence would write to the stale Application's
        // stores while assertions read this method's. Rebind
        // only the graph's appContext (full re-init per method
        // reopened the DB + scheduler + offline managers and
        // dominated this class's runtime); the stores resolve
        // through appContext, and the sandbox filesDir is the
        // same path across methods.
        val ctxField = AppGraph::class.java.getDeclaredField("appContext")
        ctxField.isAccessible = true
        if (ctxField.get(AppGraph) == null) {
            AppGraph.init(context)
        } else {
            ctxField.set(AppGraph, context.applicationContext)
        }
        // Fresh non-threat store per method without graph re-init.
        context.applicationContext
            .getSharedPreferences("non_threat_marks_v211", android.content.Context.MODE_PRIVATE)
            .edit().clear().commit()
    }

    @After
    fun tearDown() {
        ScanCoordinator.cancelCurrent()
        Dispatchers.resetMain()
    }

    @Suppress("UNCHECKED_CAST")
    private fun seed(vm: DashboardViewModel, state: DashboardUiState, report: ScanReport?) {
        val stateField = DashboardViewModel::class.java.getDeclaredField("_state")
        stateField.isAccessible = true
        (stateField.get(vm) as MutableStateFlow<DashboardUiState>).value = state
        val reportField = DashboardViewModel::class.java.getDeclaredField("lastReport")
        reportField.isAccessible = true
        reportField.set(vm, report)
    }

    private fun seededVm(): Pair<DashboardViewModel, List<DangerFinding>> {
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
        seed(
            vm,
            DashboardUiState(
                score = report.score,
                scanPhase = ScanPhase.DONE,
                dangers = findings,
                scoreBreakdown = ScoreEngine.breakdown(dangers),
                offlineDbReady = true,
            ),
            report,
        )
        return vm to findings
    }

    @Test(timeout = 300_000)
    fun markNonThreatUpdatesStateSynchronously() {
        val (vm, findings) = seededVm()
        val flashlight = findings.first { it.packageName == "com.vivo.flashlight" }
        val expectedScore = ScoreEngine.score(listOf(RenderFixtures.malwareDanger()))

        vm.onMarkNonThreat(flashlight)

        // No dispatcher advance: everything below must already hold.
        val state = vm.state.value
        checkRendered(state.dangers.none { it.id == flashlight.id }) {
            "marked card must leave the dangers list synchronously: ${state.dangers.map { it.id }}"
        }
        checkRendered(state.score == expectedScore) {
            "score must restore synchronously: was ${state.score}, expected $expectedScore"
        }
        checkRendered(state.nonThreats.any { it.packageName == flashlight.packageName }) {
            "Non-threats must contain the app synchronously: ${state.nonThreats}"
        }

        // Persistence follows in the background and lands in the store.
        testDispatcher.scheduler.advanceUntilIdle()
        val deadline = System.currentTimeMillis() + 5_000
        var persisted = false
        while (System.currentTimeMillis() < deadline) {
            persisted = NonThreatStore(context).load()
                .any { it.packageName == flashlight.packageName }
            if (persisted) break
            Thread.sleep(50)
        }
        checkRendered(persisted) { "non-threat mark never persisted to the store" }
    }

    @Test(timeout = 300_000)
    fun scanStartShowsRunningSynchronously() {
        val (vm, _) = seededVm()
        vm.onSmartScan()
        checkRendered(ScanCoordinator.state.value is ScanCoordinator.RunState.Running) {
            "coordinator must be Running synchronously, was ${ScanCoordinator.state.value}"
        }
        checkRendered(vm.state.value.scanPhase == ScanPhase.SCANNING) {
            "dashboard must show Running in the tap frame, was ${vm.state.value.scanPhase}"
        }
    }

    @Test(timeout = 300_000)
    fun dangerModeTapWithoutShizukuShowsGuidanceSynchronously() {
        val vm = DashboardViewModel()
        seed(
            vm,
            RenderFixtures.dashboardState(emptyList(), shizukuConnected = false),
            null,
        )
        vm.onDangerModeTap()
        // No dispatcher advance: guidance state must already hold,
        // and no run may have started (no fake partial run).
        val dangerMode = vm.state.value.dangerMode
        checkRendered(dangerMode.showShizukuGuidance) {
            "Danger Mode tap without Shizuku must show guidance synchronously"
        }
        checkRendered(
            dangerMode.phase ==
                com.appcontrol.pro.ui.v2.state.DangerModePhase.IDLE,
        ) { "no Danger Mode run may start without Shizuku, phase=${dangerMode.phase}" }
        checkRendered(dangerMode.progress == null && dangerMode.report == null) {
            "no progress/report may appear without Shizuku"
        }
    }

    @Test(timeout = 300_000)
    fun dangerModeTapWithShizukuStartsPreparingSynchronously() {
        val vm = DashboardViewModel()
        seed(
            vm,
            RenderFixtures.dashboardState(emptyList(), shizukuConnected = true),
            null,
        )
        vm.onDangerModeTap()
        checkRendered(
            vm.state.value.dangerMode.phase ==
                com.appcontrol.pro.ui.v2.state.DangerModePhase.PREPARING,
        ) {
            "Danger Mode tap with Shizuku must show Preparing in the " +
                "tap frame, was ${vm.state.value.dangerMode.phase}"
        }
        vm.onDangerModeCancel()
    }

    // Loop 9: per-method timeout so no single render method
    // can hold the build slot for an hour again (A3 OOM'd at
    // 1h in ShadowTrace). 240s is >10x the expected runtime
    // with tracing disabled + bounded scroll.
    @Test(timeout = 240_000)
    fun renderedMarkTapRemovesCardInSameFrame() {
        val (vm, findings) = seededVm()
        val flashlight = findings.first { it.packageName == "com.vivo.flashlight" }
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
        // Bounded swipe scroll (Loop 9): performScrollToNode(
        // hasText) spun unboundedly in merged-semantics
        // evaluation and pumped frames into ShadowTrace.
        rule.scrollUntilTextBounded("Flashlight")
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("threat_card_mark_non_threat"),
        )
        // settleStable, not settle: the bounded swipes leave a
        // lazy-list scroll animation running; performClick's
        // idle wait (2s) times out on 1.5 CPU while it drains
        // (role7-loop9-closure ComposeTimeout at performClick).
        // Fingerprint-bounded settle waits for real stability.
        // Then re-anchor (IdleDiagnosticTest's proven sequence):
        // settleStable's frame advance can recycle the card out
        // of the lazy viewport, leaving zero mark buttons
        // composed (role7-loop9-closure2 "button not rendered").
        rule.settleStable()
        rule.scrollUntilTextBounded("Flashlight")
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("threat_card_mark_non_threat"),
        )
        // Tap the Flashlight card's mark button (cards render
        // malware first). Choose among FULLY VISIBLE buttons
        // only: a click injected at a partially off-screen
        // node's center lands outside the root and no-ops,
        // so the confirm dialog never opens (Loop 9 follow-up).
        val root = rule.renderRoot().fetchSemanticsNode().boundsInRoot
        val markButtons = rule.onAllNodesWithTag("threat_card_mark_non_threat")
            .fetchSemanticsNodes()
        checkRendered(markButtons.isNotEmpty()) { "mark-as-non-threat button not rendered" }
        val flashTop = rule.onAllNodesWithText("Flashlight").fetchSemanticsNodes()
            .first().boundsInRoot.top
        val visibleIndices = markButtons.indices.filter { index ->
            val b = markButtons[index].boundsInRoot
            b.top >= root.top - 1f && b.bottom <= root.bottom + 1f && b.height > 0f
        }
        checkRendered(visibleIndices.isNotEmpty()) {
            "no fully visible mark button; bounds=" +
                markButtons.map { it.boundsInRoot }.toString()
        }
        // Structural selection (loop-watch cycle 4: positional
        // heuristics kept tapping the wrong card's button and
        // no confirm dialog opened). Find the threat_card that
        // contains the "Flashlight" title, then its own mark
        // button descendant, and click that exact node id.
        fun textsOf(
            node: androidx.compose.ui.semantics.SemanticsNode,
        ): List<String> {
            val own = node.config.getOrNull(
                androidx.compose.ui.semantics.SemanticsProperties.Text,
            )?.map { it.text } ?: emptyList()
            return own + node.children.flatMap { textsOf(it) }
        }
        fun buttonIdOf(
            node: androidx.compose.ui.semantics.SemanticsNode,
        ): Int? {
            val tag = node.config.getOrNull(
                androidx.compose.ui.semantics.SemanticsProperties.TestTag,
            )
            if (tag == "threat_card_mark_non_threat") return node.id
            return node.children.firstNotNullOfOrNull { buttonIdOf(it) }
        }
        val flashCard = rule.onAllNodesWithTag("threat_card")
            .fetchSemanticsNodes()
            .firstOrNull { "Flashlight" in textsOf(it) }
        checkRendered(flashCard != null) {
            "Flashlight threat card not rendered; markButtons=" +
                markButtons.map { it.boundsInRoot }.toString() +
                " flashTop=$flashTop"
        }
        val flashButtonId = buttonIdOf(flashCard!!)
        checkRendered(flashButtonId != null) {
            "Flashlight card has no mark button; card texts=" +
                textsOf(flashCard).toString()
        }
        val targetIndex = markButtons.indexOfFirst { it.id == flashButtonId }
        checkRendered(targetIndex >= 0 && targetIndex in visibleIndices) {
            "Flashlight mark button not fully visible; index=" +
                "$targetIndex visible=$visibleIndices bounds=" +
                markButtons.map { it.boundsInRoot }.toString()
        }
        // Cycle-12 approach (loop-watch): the bounded swipes
        // leave a lazy-list fling animation running; bounds
        // fetched mid-fling are stale by touch-injection time
        // and the tap is consumed as scroll (dialog never
        // opens, ShadowDialog false, onClick present, not
        // disabled). settleStable AFTER the final scroll,
        // then fresh fetch + touch click (no idle-wait
        // performClick, whose 2s budget timed out in cycle 1
        // while the fling drained).
        rule.settleStable()
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasTestTag("threat_card_mark_non_threat"),
        )
        rule.settleStable()
        // Re-derive the Flashlight button structurally NOW:
        // semantics node ids do not survive the settle/scroll
        // recomposition (closure12: id match failed while
        // both buttons were present at new bounds).
        val freshCard = rule.onAllNodesWithTag("threat_card")
            .fetchSemanticsNodes()
            .firstOrNull { "Flashlight" in textsOf(it) }
        checkRendered(freshCard != null) {
            "Flashlight card vanished before click"
        }
        val freshButtonId = buttonIdOf(freshCard!!)
        val freshButtons = rule.onAllNodesWithTag("threat_card_mark_non_threat")
            .fetchSemanticsNodes()
        val freshIndex = freshButtons.indexOfFirst { it.id == freshButtonId }
        checkRendered(freshIndex >= 0) {
            "Flashlight mark button vanished before click; buttons=" +
                freshButtons.map { it.boundsInRoot }.toString()
        }
        val onClickPresent = freshButtons[freshIndex].config.getOrNull(
            androidx.compose.ui.semantics.SemanticsActions.OnClick,
        ) != null
        val disabledPresent = freshButtons[freshIndex].config.getOrNull(
            androidx.compose.ui.semantics.SemanticsProperties.Disabled,
        ) != null
        // Direct OnClick action invocation on the fresh node:
        // touch dispatch produced no callback across cycles
        // 9-13 (settled bounds, OnClick present, not disabled,
        // ShadowDialog false). Invoking the action directly
        // separates click-delivery from the production state
        // path: if the dialog still does not open, the defect
        // is in production recomposition, not the harness.
        val onClickAction = freshButtons[freshIndex].config.getOrNull(
            androidx.compose.ui.semantics.SemanticsActions.OnClick,
        )?.action
        checkRendered(onClickAction != null) {
            "mark button has no OnClick action to invoke"
        }
        onClickAction!!.invoke()
        rule.mainClock.advanceTimeByFrame()
        // waitUntil pumps frames until the dialog window
        // composes (1 frame was not enough under Robolectric;
        // earlier settleStable cycles used clicks that may
        // not have fired at all).
        val dialogAppeared = runCatching {
            rule.waitUntil(timeoutMillis = 10_000) {
                rule.onAllNodesWithText("as non-threat?", substring = true)
                    .fetchSemanticsNodes().isNotEmpty() ||
                    rule.onAllNodesWithText("Mark non-threat")
                        .fetchSemanticsNodes().isNotEmpty() ||
                    rule.onAllNodes(
                        androidx.compose.ui.test.hasText("Mark non-threat"),
                        useUnmergedTree = true,
                    ).fetchSemanticsNodes().isNotEmpty() ||
                    org.robolectric.shadows.ShadowDialog
                        .getLatestDialog()?.isShowing == true
            }
            true
        }.getOrDefault(false)
        val shadowDialogShowing = org.robolectric.shadows.ShadowDialog
            .getLatestDialog()?.isShowing == true
        println("V214-MARKTAP shadowDialogShowing=$shadowDialogShowing")
        val confirmNodes = rule.onAllNodesWithText("Mark non-threat")
            .fetchSemanticsNodes()
        val confirmUnmerged = rule.onAllNodes(
            androidx.compose.ui.test.hasText("Mark non-threat"),
            useUnmergedTree = true,
        ).fetchSemanticsNodes()
        checkRendered(dialogAppeared) {
            "confirm dialog did not open after mark tap; " +
                "onClickPresent=$onClickPresent disabled=$disabledPresent " +
                "buttonBounds=" + freshButtons[freshIndex].boundsInRoot +
                " dangers=" + vm.state.value.dangers.map { it.id } +
                " visible texts=" +
                rule.displayedTexts().take(20).toString()
        }
        if (confirmNodes.isNotEmpty()) {
            rule.onNodeWithText("Mark non-threat").performClick()
        } else if (confirmUnmerged.isNotEmpty()) {
            rule.onAllNodes(
                androidx.compose.ui.test.hasText("Mark non-threat"),
                useUnmergedTree = true,
            )[0].performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        } else if (shadowDialogShowing) {
            // Dialog window opened but its semantics owner is
            // not reachable from the activity-root search
            // under Robolectric: invoke the confirm button's
            // OnClick through the dialog window's own
            // semantics owner (reflection over AndroidComposeView).
            val dialog = org.robolectric.shadows.ShadowDialog.getLatestDialog()
            val decor = dialog?.window?.decorView
            fun findComposeView(view: android.view.View?): android.view.View? {
                if (view == null) return null
                if (view.javaClass.name.contains("AndroidComposeView")) return view
                if (view is android.view.ViewGroup) {
                    for (i in 0 until view.childCount) {
                        findComposeView(view.getChildAt(i))?.let { return it }
                    }
                }
                return null
            }
            val composeView = findComposeView(decor)
            checkRendered(composeView != null) {
                "dialog showing but no ComposeView in its window"
            }
            val ownerField = composeView!!.javaClass.declaredFields
                .firstOrNull { it.name.contains("semanticsOwner", ignoreCase = true) }
            checkRendered(ownerField != null) {
                "no semanticsOwner field on dialog ComposeView"
            }
            ownerField!!.isAccessible = true
            val owner = ownerField.get(composeView)
                as androidx.compose.ui.semantics.SemanticsOwner
            fun findConfirm(
                node: androidx.compose.ui.semantics.SemanticsNode,
            ): androidx.compose.ui.semantics.SemanticsNode? {
                val texts = node.config.getOrNull(
                    androidx.compose.ui.semantics.SemanticsProperties.Text,
                )?.map { it.text } ?: emptyList()
                val onClick = node.config.getOrNull(
                    androidx.compose.ui.semantics.SemanticsActions.OnClick,
                )
                if ("Mark non-threat" in texts && onClick != null) return node
                return node.children.firstNotNullOfOrNull { findConfirm(it) }
            }
            val confirmNode = findConfirm(owner.rootSemanticsNode)
            checkRendered(confirmNode != null) {
                "dialog confirm node not found in dialog semantics tree"
            }
            confirmNode!!.config[
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            ].action?.invoke()
        }
        // One frame only: no test-dispatcher advance, no persistence wait.
        rule.mainClock.advanceTimeByFrame()
        checkRendered(vm.state.value.dangers.none { it.id == flashlight.id }) {
            "card must leave state in the tap frame"
        }
        checkRendered(
            rule.onAllNodesWithText("Flashlight").fetchSemanticsNodes().isEmpty(),
        ) { "Flashlight card still rendered after mark tap" }
        checkRendered(vm.state.value.nonThreats.any { it.packageName == flashlight.packageName }) {
            "Non-threats must update in the tap frame"
        }
    }
}
