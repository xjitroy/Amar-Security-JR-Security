package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.click
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.ui.v2.BulkDirection
import com.appcontrol.pro.ui.v2.components.V2TopBar
import com.appcontrol.pro.ui.v2.screens.BackgroundDataScreen
import com.appcontrol.pro.ui.v2.screens.DnsScreen
import com.appcontrol.pro.ui.v2.screens.GlobalVpnScreen
import com.appcontrol.pro.ui.v2.screens.NetworkTrackingScreen
import com.appcontrol.pro.ui.v2.screens.TrustedAppsScreen
import com.appcontrol.pro.ui.v2.state.TrustedAppEntry
import com.appcontrol.pro.ui.v2.state.TrustedSource
import com.appcontrol.pro.ui.v2.screens.NotificationControlScreen
import com.appcontrol.pro.ui.v2.screens.PermanentDeleteScreen
import com.appcontrol.pro.ui.v2.screens.SettingsScreen
import com.appcontrol.pro.ui.v2.screens.SmartRunScreen
import com.appcontrol.pro.ui.v2.screens.ThreatHistoryScreen
import com.appcontrol.pro.ui.v2.state.BulkAppItem
import com.appcontrol.pro.ui.v2.state.BulkAppState
import com.appcontrol.pro.ui.v2.state.BulkUiState
import com.appcontrol.pro.ui.v2.state.DashboardUiState
import com.appcontrol.pro.ui.v2.state.DnsUiState
import com.appcontrol.pro.ui.v2.state.NetworkTrackingUiState
import com.appcontrol.pro.ui.v2.state.PermanentDeleteUiState
import com.appcontrol.pro.ui.v2.state.SettingsUiState
import com.appcontrol.pro.ui.v2.state.SmartRunUiState
import com.appcontrol.pro.ui.v2.state.V2DnsOptions
import com.appcontrol.pro.ui.v2.state.V2Language
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerOutcome
import com.appcontrol.pro.v2.engine.NonThreatMark
import com.appcontrol.pro.v2.permanentdelete.WipeMode
import com.appcontrol.pro.v2.vpnmode.CountryServers
import com.appcontrol.pro.v2.vpnmode.DashboardAppRow
import com.appcontrol.pro.v2.vpnmode.DashboardDestination
import com.appcontrol.pro.v2.vpnmode.DashboardStats
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.DestinationStatus
import com.appcontrol.pro.v2.vpnmode.EgressSelection
import com.appcontrol.pro.v2.vpnmode.EgressUiState
import com.appcontrol.pro.v2.vpnmode.ServerSource
import com.appcontrol.pro.v2.vpnmode.TrustLabel
import com.appcontrol.pro.v2.vpnmode.TunnelProtocol
import com.appcontrol.pro.v2.vpnmode.VpnServerUi
import com.appcontrol.pro.v2.vpnmode.VpnSessionState
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import kotlin.math.abs

/**
 * v2.1.4 Worker B rendered verification: every selector-row
 * screen outside Background Apps, checked against its intended
 * behavior at phone width, 320 dp, and font-scale 1.3 across
 * Halo / Orbit / Classic × light / dark.
 *
 * Intended behavior per screen:
 * - Background Data / Notification Control: a row offers only
 *   actions that can take effect. Eligible rows toggle exactly
 *   once; already-applied rows cannot be selected for a no-op
 *   apply and instead show their state plus a full-width
 *   Restore (Shizuku) / Open (guided) action; ineligible rows
 *   are inert with a plain reason. The confirm bar stacks at
 *   320 dp so the count and button labels stay whole.
 * - DNS: satellites are equal circles whose labels fit whole,
 *   the center disc never overlaps a satellite (no stolen
 *   taps), tapping a satellite selects it, pills keep their
 *   labels whole while applying, long custom hostnames wrap.
 * - Settings: chips wrap whole at >= 48 dp and fire their
 *   callbacks; design rows behave as a radio group.
 * - Smart Run / Network Tracking / Global VPN: expandable
 *   headers are >= 48 dp targets that actually expand; filter
 *   chips are >= 48 dp and toggle; status chips never squeeze
 *   names/hosts into stubs; country rows expand to servers.
 * - Permanent Delete: mode cards are a radio group; the
 *   confirm dialog has exactly one checkbox node whose state
 *   gates Accept; button labels stay whole.
 * - Tabs / Non-threats / History / top bar: equal >= 48 dp
 *   tabs with two-line labels, action buttons keep labels
 *   whole, status chips never squeeze app names, long titles
 *   wrap instead of truncating.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class V214WorkerBRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    private fun assertTextFits(
        text: String,
        fontSizeSp: Float,
        bold: Boolean,
        config: RenderConfig,
        letterSpacingSp: Float = 0f,
        tolerance: Float = 0.92f,
    ) {
        val nodes = rule.onAllNodesWithText(text).fetchSemanticsNodes()
        checkRendered(nodes.isNotEmpty()) {
            "${config.name}: text '$text' not rendered"
        }
        val needed = intrinsicTextWidthPx(text, fontSizeSp, bold, config, letterSpacingSp)
        for (node in nodes) {
            val b = node.boundsInRoot
            checkRendered(b.width >= needed * tolerance) {
                "${config.name}: text '$text' truncated: allocated ${b.width}px, needs ~${needed}px"
            }
        }
    }

    /**
     * Bounds of the clickable ancestor of the node showing [text]
     * (expandable header rows do not merge their label into the
     * clickable node, so the text node's own bounds understate
     * the touch target).
     */
    private fun clickableAncestorBounds(text: String): Rect {
        var node = rule.onAllNodesWithText(text).fetchSemanticsNodes().first()
        while (true) {
            if (node.config.contains(SemanticsActions.OnClick)) {
                return node.boundsInRoot
            }
            node = node.parent ?: return node.boundsInRoot
        }
    }

    /** Touch-click at the center of the node showing [text]. */
    private fun clickText(text: String) {
        rule.onNodeWithText(text).performTouchInput { click() }
        rule.settle()
    }

    private fun scrollToText(text: String) {
        rule.scrollUntilNodeFullyVisible(hasText(text))
        rule.settle()
    }

    private fun bulkStateB(directControl: Boolean): BulkUiState = BulkUiState(
        shizukuStatus = if (directControl) {
            ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true)
        } else {
            ShizukuStatus.NotRunning
        },
        directControl = directControl,
        showSystemApps = true,
        apps = listOf(
            BulkAppItem(
                packageName = "com.airvid.app",
                appName = "AirVid",
                state = BulkAppState.ALLOWED,
                detailLabel = "Background data: 34 MB today",
                selected = true,
            ),
            BulkAppItem(
                packageName = "com.vivo.gallery",
                appName = "Albums",
                state = BulkAppState.RESTRICTED,
                detailLabel = "Background data: 2 MB today",
                eligible = false,
                ineligibleReason = "Already restricted — nothing to change",
                alreadyApplied = true,
                canRestore = true,
            ),
            BulkAppItem(
                packageName = "com.example.merchant",
                appName = "Paytm for Business Merchant",
                state = BulkAppState.ALLOWED,
                detailLabel = "Background data: 5 MB today",
                selected = true,
            ),
            BulkAppItem(
                packageName = "com.android.phone",
                appName = "Phone Services",
                state = BulkAppState.ENABLED,
                detailLabel = "System service",
                eligible = false,
                ineligibleReason = "System component — cannot be changed individually",
                isSystemApp = true,
            ),
        ),
    )

    private fun setDataScreenB(
        state: BulkUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        onToggle: (String) -> Unit = {},
        onRestore: (String) -> Unit = {},
        onOpenSettings: (String) -> Unit = {},
        onConfirm: () -> Unit = {},
        onDirection: (BulkDirection) -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, config) {
            BackgroundDataScreen(
                state = state,
                onBack = {},
                onQueryChange = {},
                onShowSystemChange = {},
                onToggleApp = onToggle,
                onSelectAllVisible = {},
                onClearSelection = {},
                onConfirmApply = onConfirm,
                onRetry = {},
                onDismissResults = {},
                onRestoreOne = onRestore,
                onOpenAppSettings = onOpenSettings,
                onToggleWalkthroughDone = {},
                onDirectionChange = onDirection,
                onShizukuDownload = {},
                onShizukuStart = {},
                onShizukuAuthorize = {},
            )
        }
    }

    // -----------------------------------------------------------------
    // Bulk controls: availability rendering + restore dual path
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun bulkRestoreRowOffersRestoreNotNoOpApply() {
        val restores = mutableListOf<String>()
        val toggles = mutableListOf<String>()
        setDataScreenB(
            bulkStateB(directControl = true),
            onToggle = { toggles += it },
            onRestore = { restores += it },
        )

        // Already-restricted Albums: checkbox cannot select it for
        // a no-op apply; state chip + Restore are offered instead.
        rule.onNodeWithContentDescription("Select Albums").assertIsNotEnabled()
        rule.onNodeWithText("Restricted").assertExists()
        val restore = rule.onNodeWithText("Restore")
        val restoreBounds = restore.bounds()
        checkRendered(restoreBounds.height >= RenderConfigs.PHONE.dpToPx(47f)) {
            "Restore button below 48dp: ${restoreBounds.height}px"
        }
        checkRendered(restoreBounds.width >= RenderConfigs.PHONE.dpToPx(200f)) {
            "Restore must be a full-width bottom action, width=${restoreBounds.width}px"
        }
        // The app name keeps its full width (not squeezed by the action).
        assertTextFits("Albums", fontSizeSp = 14f, bold = true, config = RenderConfigs.PHONE)

        restore.performClick()
        rule.settle()
        checkRendered(restores == listOf("com.vivo.gallery")) {
            "Restore tap must restore Albums once; restores=$restores"
        }
        checkRendered(toggles.isEmpty()) {
            "Restore tap must not toggle selection; toggles=$toggles"
        }

        // Row-body tap on a restore row runs the same restore action.
        rule.onNodeWithText("Albums").performTouchInput { click() }
        rule.settle()
        checkRendered(restores.size == 2) {
            "restore row body tap must restore; restores=$restores"
        }

        // Ineligible system row: inert checkbox, inert row, plain reason.
        scrollToText("Phone Services")
        rule.onNodeWithContentDescription("Select Phone Services").assertIsNotEnabled()
        checkRendered(
            rule.displayedTexts().any {
                it.contains("System component — cannot be changed individually")
            },
        ) { "ineligible row must state its reason; texts=${rule.displayedTexts()}" }
        val togglesBefore = toggles.size
        val restoresBefore = restores.size
        rule.onNodeWithText("Phone Services").performTouchInput { click() }
        rule.settle()
        checkRendered(toggles.size == togglesBefore && restores.size == restoresBefore) {
            "ineligible row tap must do nothing; toggles=$toggles restores=$restores"
        }

        // Eligible row still toggles exactly once per checkbox tap.
        rule.onNodeWithContentDescription("Select AirVid").assertIsOn()
        rule.onNodeWithContentDescription("Select AirVid").performClick()
        rule.settle()
        checkRendered(toggles == listOf("com.airvid.app")) {
            "eligible checkbox must toggle once; toggles=$toggles"
        }
        rule.captureRender("bulk-restore-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun bulkGuidedRestoreOpensSettingsAndMatrixRenders() {
        val opens = mutableListOf<String>()
        setDataScreenB(
            bulkStateB(directControl = false),
            config = RenderConfigs.NARROW_FONT130,
            onOpenSettings = { opens += it },
        )
        // Guided path: the bottom action is Open (exact settings page).
        val open = rule.onNodeWithText("Open")
        checkRendered(open.bounds().height >= RenderConfigs.NARROW_FONT130.dpToPx(47f)) {
            "Open button below 48dp at 320dp/font130"
        }
        open.performClick()
        rule.settle()
        checkRendered(opens == listOf("com.vivo.gallery")) {
            "guided Open must open Albums settings; opens=$opens"
        }
        // Long app name wraps whole instead of truncating.
        val nameBounds = rule.onNodeWithText("Paytm for Business Merchant").bounds()
        checkRendered(nameBounds.height >= RenderConfigs.NARROW_FONT130.dpToPx(30f)) {
            "long app name must wrap to two lines at 320dp/font130, " +
                "height=${nameBounds.height}px"
        }
        rule.captureRender("bulk-restore-halo-light-320-font130")

        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                setDataScreenB(
                    bulkStateB(directControl = false),
                    design, dark, RenderConfigs.NARROW_FONT130,
                )
                rule.captureRender(
                    "bulk-data-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-320-font130",
                )
                rule.setThemedContent(design, dark, RenderConfigs.NARROW_FONT130) {
                    NotificationControlScreen(
                        state = bulkStateB(directControl = false),
                        onBack = {},
                        onQueryChange = {},
                        onShowSystemChange = {},
                        onToggleApp = {},
                        onSelectAllVisible = {},
                        onClearSelection = {},
                        onConfirmApply = {},
                        onRetry = {},
                        onDismissResults = {},
                        onRestoreOne = {},
                        onOpenAppSettings = {},
                        onToggleWalkthroughDone = {},
                        onShizukuDownload = {},
                        onShizukuStart = {},
                        onShizukuAuthorize = {},
                    )
                }
                rule.captureRender(
                    "bulk-notifications-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-320-font130",
                )
            }
        }
    }

    @Test(timeout = 300_000)
    fun bulkConfirmBarStacksAt320AndConfirms() {
        var confirms = 0
        setDataScreenB(
            bulkStateB(directControl = true),
            config = RenderConfigs.NARROW_FONT130,
            onConfirm = { confirms++ },
        )
        val count = rule.onNodeWithText("2 apps selected")
        val button = rule.onNodeWithText("Restrict 2 apps")
        val countBounds = count.bounds()
        val buttonBounds = button.bounds()
        // Stacked: the button sits below the count, full width.
        checkRendered(buttonBounds.top >= countBounds.bottom - 1f) {
            "confirm bar must stack at 320dp: count=$countBounds button=$buttonBounds"
        }
        checkRendered(buttonBounds.width >= RenderConfigs.NARROW_FONT130.dpToPx(200f)) {
            "stacked confirm button must be full width: ${buttonBounds.width}px"
        }
        assertTextFits(
            "2 apps selected", fontSizeSp = 14f, bold = true,
            config = RenderConfigs.NARROW_FONT130,
        )
        button.performClick()
        rule.settle()
        rule.onNodeWithText("Restrict background data for 2 apps?").assertExists()
        rule.onNodeWithText("Restrict 2 apps").performClick()
        rule.settle()
        checkRendered(confirms == 1) { "dialog confirm must apply once; confirms=$confirms" }
        rule.captureRender("bulk-confirm-halo-light-320-font130")

        // Wide layout: button beside the count on one row.
        setDataScreenB(bulkStateB(directControl = true), config = RenderConfigs.PHONE)
        val wideCount = rule.onNodeWithText("2 apps selected").bounds()
        val wideButton = rule.onNodeWithText("Restrict 2 apps").bounds()
        checkRendered(wideButton.top < wideCount.bottom && wideButton.left > wideCount.left) {
            "wide confirm bar must be one row: count=$wideCount button=$wideButton"
        }
    }

    @Test(timeout = 300_000)
    fun bulkTier0UnknownDetailNotTruncated() {
        // Regression: "Background data: 34 MB today · State needs
        // Shizuku" ellipsized to "State needs Shizu…" beside the
        // trailing state chip at 320 dp / font-scale 1.3.
        val config = RenderConfigs.NARROW_FONT130
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.NotRunning,
            directControl = false,
            showSystemApps = true,
            apps = listOf(
                BulkAppItem(
                    packageName = "com.example.chat",
                    appName = "Chat App",
                    state = BulkAppState.UNKNOWN,
                    detailLabel = "Background data: 34 MB today · State needs Shizuku",
                ),
            ),
        )
        setDataScreenB(state, config = config)

        val detail = rule.onNodeWithText(
            "Background data: 34 MB today · State needs Shizuku",
        ).bounds()
        checkRendered(detail.width >= config.dpToPx(150f)) {
            "detail column still squeezed by the chip: ${detail.width}px"
        }
        checkRendered(detail.height >= config.dpToPx(36f)) {
            "detail must wrap instead of truncating: height=${detail.height}px"
        }
        val chip = rule.onNodeWithText("Unknown").bounds()
        checkRendered(chip.top >= detail.bottom - 1f) {
            "state chip must sit under the detail, chip=$chip detail=$detail"
        }
        checkRendered(chip.width <= config.dpToPx(161f)) {
            "state chip must stay width-capped: ${chip.width}px"
        }
        rule.captureRender("bulk-tier0-unknown-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun bulkConnectingKeepsDirectRowsStable() {
        // Worker L contract: during Connecting the shared manager
        // is rebinding; direct rows (Restore, confirm bar) must
        // stay put instead of flapping to the guided layout.
        val config = RenderConfigs.NARROW_FONT130
        val state = bulkStateB(directControl = true)
            .copy(shizukuStatus = ShizukuStatus.Connecting(13))
        setDataScreenB(state, config = config)

        // Worker L's shared connection bar occupies its fixed
        // slot with stage + percentage progress.
        rule.onNodeWithTag("shizuku_progress").assertExists()
        rule.onNodeWithText("Connecting to Shizuku…").assertExists()
        rule.onNodeWithText("Restore").assertExists()
        checkRendered(rule.onAllNodesWithText("Open").fetchSemanticsNodes().isEmpty()) {
            "guided Open actions must not appear while Connecting"
        }
        rule.onNodeWithContentDescription("Select Albums").assertIsNotEnabled()
        rule.captureRender("bulk-connecting-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun bulkRestoreModeSelectsRestrictedAndLabelsDirection() {
        // Reversible selection (Jit 10:53 IST): in Allow mode the
        // already-restricted app is selectable, the already-allowed
        // app is inert with its reason, and the confirm action
        // names the restore direction.
        val directions = mutableListOf<BulkDirection>()
        var confirms = 0
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
            directControl = true,
            direction = BulkDirection.RESTORE,
            showSystemApps = true,
            apps = listOf(
                BulkAppItem(
                    packageName = "com.vivo.gallery",
                    appName = "Albums",
                    state = BulkAppState.RESTRICTED,
                    detailLabel = "Background data: 2 MB today · 7-day avg",
                    selected = true,
                    eligible = true,
                    alreadyApplied = true,
                    canApply = false,
                    canRestore = true,
                    metricBadgeLabel = "2.0 MB/day",
                    metricBadgeDesc = "2.0 MB background data per day, 7-day average",
                ),
                BulkAppItem(
                    packageName = "com.airvid.app",
                    appName = "AirVid",
                    state = BulkAppState.ALLOWED,
                    detailLabel = "Background data: 34 MB today · 7-day avg",
                    eligible = false,
                    ineligibleReason = "Already allowed — nothing to change",
                    canApply = true,
                    canRestore = false,
                    metricBadgeLabel = "18.0 MB/day",
                    metricBadgeDesc = "18.0 MB background data per day, 7-day average",
                ),
            ),
        )
        setDataScreenB(
            state,
            config = RenderConfigs.NARROW_FONT130,
            onConfirm = { confirms++ },
            onDirection = { directions += it },
        )

        // Restricted row is selectable in Allow mode; allowed row
        // is inert and states why.
        rule.onNodeWithContentDescription("Select Albums").assertIsOn()
        rule.onNodeWithContentDescription("Select AirVid").assertIsNotEnabled()
        checkRendered(
            rule.displayedTexts().any { it.contains("Already allowed — nothing to change") },
        ) { "restore-mode inert row must state its reason; texts=${rule.displayedTexts()}" }
        // No one-tap Restore button in RESTORE mode: the bulk
        // confirm performs the restore.
        checkRendered(rule.onAllNodesWithText("Restore").fetchSemanticsNodes().isEmpty()) {
            "one-tap Restore must not duplicate the bulk restore action"
        }
        // State chips reflect the real (readback) states.
        rule.onNodeWithText("Restricted").assertExists()
        rule.onNodeWithText("Allowed").assertExists()

        // Confirm bar + dialog name the restore direction.
        rule.onNodeWithText("Allow 1 app").performClick()
        rule.settle()
        rule.onNodeWithText("Allow background data for 1 app?").assertExists()
        rule.onNodeWithText("Allow 1 app").performClick()
        rule.settle()
        checkRendered(confirms == 1) { "restore confirm must apply once; confirms=$confirms" }

        // Mode toggle: equal segments, tap fires the direction.
        // (Clickable-ancestor bounds: the segment Box owns the
        // 48 dp height, the label node alone understates it.)
        val restrictSeg = clickableAncestorBounds("Restrict")
        val allowSeg = clickableAncestorBounds("Allow")
        checkRendered(abs(restrictSeg.width - allowSeg.width) <= 2f) {
            "mode segments must be equal width: $restrictSeg vs $allowSeg"
        }
        checkRendered(restrictSeg.height >= RenderConfigs.NARROW_FONT130.dpToPx(47f)) {
            "mode segment below 48dp: ${restrictSeg.height}px"
        }
        rule.onNodeWithText("Restrict").performClick()
        rule.settle()
        checkRendered(directions == listOf(BulkDirection.APPLY)) {
            "Restrict segment must fire APPLY; directions=$directions"
        }
        rule.captureRender("bulk-restore-mode-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun bulkBadgesCompactAndRankingOrderVisible() {
        // Daily-metric badges (Jit 10:56 IST): tiny chips with
        // the per-day figure; list order is most-used first with
        // system apps in the same unified order; the averaging
        // window is stated in the detail.
        val config = RenderConfigs.NARROW_FONT130
        val state = BulkUiState(
            shizukuStatus = ShizukuStatus.Connected(uid = 2000, apiVersion = 13, isAdbMode = true),
            directControl = true,
            showSystemApps = true,
            apps = listOf(
                BulkAppItem(
                    packageName = "com.example.systemchat",
                    appName = "System Chat",
                    state = BulkAppState.ALLOWED,
                    detailLabel = "Background data: 90 MB today · 7-day avg",
                    isSystemApp = true,
                    rankPrimary = 42.0 * 1024 * 1024,
                    metricBadgeLabel = "42.0 MB/day",
                    metricBadgeDesc = "42.0 MB background data per day, 7-day average",
                ),
                BulkAppItem(
                    packageName = "com.example.chat",
                    appName = "Chat App",
                    state = BulkAppState.ALLOWED,
                    detailLabel = "Background data: 34 MB today · 2-day avg",
                    rankPrimary = 18.0 * 1024 * 1024,
                    metricBadgeLabel = "≈ 18.0 MB/day",
                    metricBadgeDesc = "18.0 MB background data per day, 2-day average",
                ),
                BulkAppItem(
                    packageName = "com.example.quiet",
                    appName = "Quiet App",
                    state = BulkAppState.ALLOWED,
                    detailLabel = "Background data: 0 B today",
                    rankPrimary = 0.0,
                ),
            ),
        )
        setDataScreenB(state, config = config)

        // Ranking caption + order: system app first (highest use).
        rule.onNodeWithText("Highest daily use first").assertExists()
        val systemTop = rule.onNodeWithText("System Chat").bounds().top
        val chatTop = rule.onNodeWithText("Chat App").bounds().top
        checkRendered(systemTop < chatTop) {
            "most-used (system) app must rank first: system=$systemTop chat=$chatTop"
        }

        // Badges render compact and whole; estimates carry "≈".
        // (Content-description node = the whole pill.)
        for ((badge, desc) in listOf(
            "42.0 MB/day" to "42.0 MB background data per day, 7-day average",
            "≈ 18.0 MB/day" to "18.0 MB background data per day, 2-day average",
        )) {
            val b = rule.onNodeWithContentDescription(desc).bounds()
            checkRendered(b.height <= config.dpToPx(34f)) {
                "badge '$badge' must stay compact, height=${b.height}px"
            }
            assertTextFits(badge, fontSizeSp = 11f, bold = true, config = config)
        }
        // Spoken form carries the window.
        rule.onNodeWithContentDescription(
            "18.0 MB background data per day, 2-day average",
        ).assertExists()
        // Unmeasured app shows no fabricated badge.
        checkRendered(
            rule.onAllNodesWithText("0 B/day").fetchSemanticsNodes().isEmpty(),
        ) { "unmeasured app must not show a fabricated badge" }
        rule.captureRender("bulk-badges-halo-light-320-font130")

        // Badge matrix: all designs × light/dark at 320/font130.
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                setDataScreenB(state, design, dark, config)
                rule.captureRender(
                    "bulk-badges-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-320-font130",
                )
            }
        }
    }

    // -----------------------------------------------------------------
    // DNS: radial geometry, label fit, tap behavior
    // -----------------------------------------------------------------

    private fun satellite(purposeDesc: String, name: String) =
        rule.onNodeWithContentDescription("$purposeDesc DNS by $name. Tap to use it.")

    @Test(timeout = 300_000)
    fun dnsRadialLabelsWholeNoOverlapAndTapsSelect() {
        val selections = mutableListOf<String>()
        val config = RenderConfigs.NARROW_FONT130
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            DnsScreen(
                state = DashboardUiState(
                    dns = DnsUiState(active = V2DnsOptions.PRIVACY),
                ),
                onSelectDns = { selections += it },
                onCopyHostname = {},
                onOpenDnsSettings = {},
                onBack = {},
            )
        }

        val satellites = listOf(
            "Ad blocking" to "AdGuard",
            "Family filter" to "Family",
            "Malware protection" to "Quad9",
            "Fast & private" to "Cloudflare",
        )
        val bounds = satellites.map { (desc, name) -> name to satellite(desc, name).bounds() }
        for ((name, b) in bounds) {
            checkRendered(abs(b.width - b.height) <= 2f) {
                "$name satellite not square: ${b.width}x${b.height}px"
            }
            checkRendered(b.width >= config.dpToPx(55f)) {
                "$name satellite below usable size: ${b.width}px"
            }
        }
        // Unselected satellites are equal; the selected one is the
        // same circle scaled by the 1.08 selection emphasis.
        val unselected = bounds.filter { it.first != "Cloudflare" }.map { it.second.width }
        checkRendered(unselected.max() - unselected.min() <= 2f) {
            "unselected satellite widths differ: $unselected"
        }

        // Center disc never overlaps a satellite (no stolen taps).
        val disc = rule.onNodeWithContentDescription(
            "Private DNS. Currently Cloudflare.",
        ).bounds()
        for ((name, b) in bounds) {
            val shrunk = Rect(
                b.left + 1f, b.top + 1f, b.right - 1f, b.bottom - 1f,
            )
            checkRendered(!disc.overlaps(shrunk)) {
                "center disc overlaps $name satellite: disc=$disc satellite=$b"
            }
        }

        // Satellite labels fit whole: each label's rendered width
        // reaches at least its 8sp-floor intrinsic width (an
        // ellipsized label would be narrower than its text).
        for (name in listOf("AdGuard", "Family", "Quad9", "Cloudflare")) {
            val label = rule.onAllNodesWithText(name).fetchSemanticsNodes()
                .map { it.boundsInRoot }
                .minByOrNull { it.top }
            checkRendered(label != null) { "satellite label '$name' not rendered" }
            val floor = intrinsicTextWidthPx(name, fontSizeSp = 8f, bold = true, config = config)
            checkRendered(label!!.width >= floor * 0.95f) {
                "satellite label '$name' truncated: ${label.width}px < floor ${floor}px"
            }
        }

        // Tapping an unselected satellite selects it; the active
        // one is a disabled radio (no re-apply).
        satellite("Malware protection", "Quad9").performClick()
        rule.settle()
        checkRendered(selections == listOf("quad9_secure")) {
            "Quad9 tap must select quad9_secure; selections=$selections"
        }
        satellite("Fast & private", "Cloudflare").assertIsSelected()
        satellite("Fast & private", "Cloudflare").performTouchInput { click() }
        rule.settle()
        checkRendered(selections.size == 1) {
            "active satellite tap must not re-select; selections=$selections"
        }
        rule.captureRender("dns-halo-light-320-font130")

        // Applying state: pill label stays whole beside the spinner.
        rule.setThemedContent(DashboardDesign.HALO, true, config) {
            DnsScreen(
                state = DashboardUiState(
                    dns = DnsUiState(
                        active = V2DnsOptions.AUTOMATIC,
                        applyingId = V2DnsOptions.PRIVACY.id,
                    ),
                ),
                onSelectDns = {},
                onCopyHostname = {},
                onOpenDnsSettings = {},
                onBack = {},
            )
        }
        val pillLabel = rule.onAllNodesWithText("Cloudflare").fetchSemanticsNodes()
            .map { it.boundsInRoot }
            .maxByOrNull { it.top }
        checkRendered(pillLabel != null) { "Cloudflare pill not rendered while applying" }
        val pillFloor = intrinsicTextWidthPx(
            "Cloudflare", fontSizeSp = 10f, bold = true, config = config,
        )
        checkRendered(pillLabel!!.width >= pillFloor * 0.95f) {
            "applying pill label truncated: ${pillLabel.width}px < floor ${pillFloor}px"
        }
        rule.captureRender("dns-orbit-dark-320-font130-applying")

        // Long custom hostname wraps to two lines instead of truncating.
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            DnsScreen(
                state = DashboardUiState(
                    dns = DnsUiState(
                        customHostname = "very-long-custom-dns-hostname.example-provider.com",
                    ),
                ),
                onSelectDns = {},
                onCopyHostname = {},
                onOpenDnsSettings = {},
                onBack = {},
            )
        }
        scrollToText("very-long-custom-dns-hostname.example-provider.com")
        val hostBounds = rule.onNodeWithText(
            "very-long-custom-dns-hostname.example-provider.com",
        ).bounds()
        checkRendered(hostBounds.height >= config.dpToPx(30f)) {
            "custom hostname must wrap to two lines, height=${hostBounds.height}px"
        }
        rule.captureRender("dns-classic-light-320-font130-custom")
    }

    // -----------------------------------------------------------------
    // Settings: chips + design radio group
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun settingsChipsAndDesignRowsBehave() {
        var language: V2Language? = null
        var design: DashboardDesign? = null
        val config = RenderConfigs.NARROW_FONT130
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            SettingsScreen(
                state = SettingsUiState(),
                onBack = {},
                onLanguageChange = { language = it },
                onThemeModeChange = {},
                onIslandAlertsChange = {},
                onMalwareSoundChange = {},
                onMalwareVibrationChange = {},
                onScanIntervalChange = {},
                onSensitivityChange = {},
                onRefreshFeeds = {},
                onUnignoreApp = {},
            )
        }
        val bengaliChip = rule.onNodeWithText("বাংলা")
        checkRendered(bengaliChip.bounds().height >= config.dpToPx(47f)) {
            "language chip below 48dp: ${bengaliChip.bounds().height}px"
        }
        bengaliChip.performClick()
        rule.settle()
        checkRendered(language == V2Language.BENGALI) {
            "বাংলা chip must select Bengali; language=$language"
        }
        rule.captureRender("settings-halo-light-320-font130")

        scrollToText("Dashboard design")
        scrollToText("Orbit")
        val orbit = rule.onNodeWithText("Orbit")
        checkRendered(orbit.bounds().height >= config.dpToPx(20f)) {
            "design row label missing"
        }
        orbit.performClick()
        rule.settle()
        checkRendered(design == DashboardDesign.HALO) {
            "Orbit design row must select Orbit; design=$design"
        }
        rule.captureRender("settings-design-halo-light-320-font130")

        for (d in designsInSlice()) {
            rule.setThemedContent(d, dark = true, RenderConfigs.PHONE) {
                SettingsScreen(
                    state = SettingsUiState(),
                    onBack = {},
                    onLanguageChange = {},
                    onThemeModeChange = {},
                    onIslandAlertsChange = {},
                    onMalwareSoundChange = {},
                    onMalwareVibrationChange = {},
                    onScanIntervalChange = {},
                    onSensitivityChange = {},
                    onRefreshFeeds = {},
                    onUnignoreApp = {},
                )
            }
            rule.captureRender("settings-${designName(d)}-dark-390")
        }
    }

    // -----------------------------------------------------------------
    // Smart Run: expandable header target
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun smartRunHowHeaderIs48dpAndExpands() {
        val config = RenderConfigs.NARROW_FONT130
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            SmartRunScreen(
                state = SmartRunUiState(),
                onBack = {},
                onIntervalChange = {},
                onCustomTimeChange = { _, _ -> },
                onNotifyOnDangerChange = {},
                onAutoRemovalChange = {},
                onScanOnNewAppChange = {},
                onRestorePackage = {},
                onRunNow = {},
            )
        }
        scrollToText("How automatic protection works")
        val headerBounds = clickableAncestorBounds("How automatic protection works")
        checkRendered(headerBounds.height >= config.dpToPx(47f)) {
            "How-it-works header below 48dp: ${headerBounds.height}px"
        }
        clickText("How automatic protection works")
        rule.onNodeWithText("Full scans run on your schedule", substring = true)
            .assertExists()
        rule.captureRender("smartrun-orbit-light-320-font130")
    }

    // -----------------------------------------------------------------
    // Network Tracking: chips, headers, name/chip geometry
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun networkTrackingSelectorsAndGeometry() {
        val toggled = mutableListOf<String>()
        val config = RenderConfigs.NARROW_FONT130
        val row = DashboardAppRow(
            packageName = "com.example.merchant",
            appName = "Paytm for Business Merchant",
            destinations = listOf(
                DashboardDestination(
                    host = "very.long.hostname.example-cdn.com",
                    ip = "203.0.113.7",
                    countryCode = "CN",
                    status = DestinationStatus.THREAT_MATCH,
                    bytesLabel = "1.2 MB",
                    lastSeenLabel = "2 min ago",
                    viaTunnel = false,
                    decision = DestinationDecision.NONE,
                ),
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            NetworkTrackingScreen(
                state = NetworkTrackingUiState(
                    trackingEnabled = true,
                    protectionsActive = true,
                    flaggedCountries = setOf("CN", "RU"),
                ),
                egressState = EgressUiState(),
                dashboardRows = listOf(row),
                dashboardStats = DashboardStats(activeApps = 3, connections = 12, threatAlerts = 1),
                onBack = {},
                onToggleTracking = {},
                onOpenGlobalVpn = {},
                onAllowDestination = { _, _ -> },
                onBlockDestination = { _, _ -> },
                onClearDestinationDecision = { _, _ -> },
                onToggleFlaggedCountry = { toggled += it },
                onClearData = {},
                onThreatIslandToggle = {},
                onIslandModeChange = {},
                onShowFlagsChange = {},
                onAddressVisibilityChange = {},
                onUpdateSpeedChange = {},
                onHideAppNamesChange = {},
                onHideOnLockScreenChange = {},
                onShowStatusWordChange = {},
                onShowBlockedCountChange = {},
                onOpenOverlayPermission = {},
                onOpenLiveUpdateSettings = {},
                        onOpenIslandPanel = {},
            )
        }

        // App name wraps whole; status chip label fits whole.
        scrollToText("Paytm for Business Merchant")
        val nameBounds = rule.onNodeWithText("Paytm for Business Merchant").bounds()
        checkRendered(nameBounds.height >= config.dpToPx(30f)) {
            "app name must wrap to two lines beside the chip, height=${nameBounds.height}px"
        }
        assertTextFits(
            "Threat list match", fontSizeSp = 11f, bold = false,
            config = config, letterSpacingSp = 0.5f,
        )

        // Alert rows auto-expand: destination host visible and whole.
        rule.onNodeWithText("very.long.hostname.example-cdn.com").assertExists()
        val hostBounds = rule.onNodeWithText("very.long.hostname.example-cdn.com").bounds()
        checkRendered(hostBounds.height >= config.dpToPx(24f)) {
            "destination host must wrap, height=${hostBounds.height}px"
        }

        // Flagged-country chips: >= 48dp and toggle.
        scrollToText("Flagged countries")
        val cnChip = rule.onNodeWithText("🇨🇳 CN")
        checkRendered(cnChip.bounds().height >= config.dpToPx(47f)) {
            "flagged-country chip below 48dp: ${cnChip.bounds().height}px"
        }
        cnChip.performClick()
        rule.settle()
        checkRendered(toggled == listOf("CN")) {
            "CN chip must toggle CN; toggled=$toggled"
        }

        // Limits header: >= 48dp and expands to the honest bullets.
        scrollToText("Honest limits")
        val limitsBounds = clickableAncestorBounds("Honest limits")
        checkRendered(limitsBounds.height >= config.dpToPx(47f)) {
            "limits header below 48dp: ${limitsBounds.height}px"
        }
        clickText("Honest limits")
        rule.onNodeWithText("Country = server location", substring = true).assertExists()
        rule.captureRender("tracking-halo-light-320-font130")
    }

    // -----------------------------------------------------------------
    // Global VPN: country rows + Details expanders
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun globalVpnCountryRowAndDetailsBehave() {
        val selected = mutableListOf<String>()
        val config = RenderConfigs.NARROW_FONT130
        val server = VpnServerUi(
            id = "us-1",
            hostName = "vpn123456789.opengw.net",
            ip = "198.51.100.23",
            pingMs = 120,
            speedLabel = "12 Mbps",
            score = 1000,
            sessions = 5,
            operator = "Volunteer",
            logType = "2weeks",
            source = ServerSource.VPNGATE,
            trust = TrustLabel.VOLUNTEER,
            protocol = TunnelProtocol.OPENVPN,
        )
        val egress = EgressUiState(
            selection = EgressSelection.Country("US"),
            session = VpnSessionState.Idle,
            countries = listOf(
                CountryServers("US", "United States", listOf(server)),
                CountryServers("GB", "United Kingdom", listOf(server.copy(id = "gb-1"))),
            ),
            vpnGateCount = 42,
            riseupCount = 7,
        )
        rule.setThemedContent(DashboardDesign.HALO, true, config) {
            GlobalVpnScreen(
                state = NetworkTrackingUiState(
                    trackingEnabled = true,
                    protectionsActive = true,
                ),
                egressState = egress,
                importedConfigs = emptyList(),
                onBack = {},
                onSelectDirect = {},
                onSelectCountry = { selected += it },
                onAcceptSuggestion = {},
                onConnect = {},
                onStopVpn = {},
                onRefreshPool = {},
                onSearchQuery = {},
                onImportConfig = { _, _ -> },
                onRemoveImport = {},
                onToggleBypass = { _, _ -> },
                onOpenMonitoring = {},
            )
        }

        scrollToText("United States")
        val usRow = rule.onNodeWithContentDescription("United States")
        usRow.assertIsSelected()
        val nameBounds = rule.onNodeWithText("United States").bounds()
        checkRendered(nameBounds.width >= config.dpToPx(60f)) {
            "country name squeezed: ${nameBounds.width}px"
        }
        // The Servers button expands to the server list.
        rule.onAllNodesWithText("Servers").onFirst().performScrollTo()
        rule.onAllNodesWithText("Servers").onFirst().performClick()
        rule.settle()
        rule.onNodeWithText("vpn123456789.opengw.net").assertExists()
        // Row tap selects the country.
        rule.onNodeWithContentDescription("United Kingdom").performScrollTo()
        rule.onNodeWithContentDescription("United Kingdom").performClick()
        rule.settle()
        checkRendered(selected == listOf("GB")) {
            "country row tap must select GB; selected=$selected"
        }

        // Privacy Details: >= 48dp and expands.
        scrollToText("Privacy — read this")
        val detailsBounds = clickableAncestorBounds("Details")
        checkRendered(detailsBounds.height >= config.dpToPx(47f)) {
            "Privacy Details row below 48dp: ${detailsBounds.height}px"
        }
        rule.onAllNodesWithText("Details").onFirst().performTouchInput { click() }
        rule.settle()
        rule.onNodeWithText("Riseup: nonprofit", substring = true).assertExists()
        rule.captureRender("globalvpn-classic-dark-320-font130")
    }

    // -----------------------------------------------------------------
    // Permanent Delete: radio group + agree gate
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun permanentDeleteModesAndAgreeGateBehave() {
        val modes = mutableListOf<WipeMode>()
        var starts = 0
        var confirms = 0
        val config = RenderConfigs.NARROW_FONT130
        var state by mutableStateOf(
            PermanentDeleteUiState(
                totalBytes = 128_000_000_000L,
                freeBytes = 40_000_000_000L,
            ),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            PermanentDeleteScreen(
                state = state,
                onBack = {},
                onModeSelect = { mode ->
                    modes += mode
                    state = state.copy(selectedMode = mode)
                },
                onStartTap = {
                    starts++
                    state = state.copy(showConfirm = true)
                },
                onDismissConfirm = { state = state.copy(showConfirm = false) },
                onConfirmStart = { confirms++ },
                onCancelWipe = {},
                onDismissReport = {},
            )
        }

        // Mode cards form a radio group with visible selection.
        rule.onNodeWithContentDescription("Deep,", substring = true).assertIsSelected()
        rule.onNodeWithContentDescription("Advanced,", substring = true).performClick()
        rule.settle()
        checkRendered(modes == listOf(WipeMode.ADVANCED)) {
            "Advanced card must select ADVANCED; modes=$modes"
        }
        rule.onNodeWithContentDescription("Advanced,", substring = true).assertIsSelected()

        // Start button label stays whole at 320dp / font-scale 1.3.
        scrollToText("Start Secure Wipe")
        val startText = rule.onNodeWithText("Start Secure Wipe")
        val startBounds = startText.bounds()
        val startNeeded = intrinsicTextWidthPx(
            "Start Secure Wipe", fontSizeSp = 16f, bold = true, config = config,
        )
        checkRendered(
            startBounds.width >= startNeeded * 0.92f ||
                startBounds.height >= config.dpToPx(40f),
        ) {
            "Start label truncated: ${startBounds.width}px vs ~${startNeeded}px"
        }
        startText.performClick()
        rule.settle()
        checkRendered(starts == 1) { "Start tap must open the confirm dialog" }

        // Exactly one checkbox node gates Accept.
        val checkboxes = rule.onAllNodes(
            SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Checkbox),
        ).fetchSemanticsNodes()
        checkRendered(checkboxes.size == 1) {
            "confirm dialog must have exactly one checkbox node, found ${checkboxes.size}"
        }
        val agree = rule.onNodeWithText("I have read the notice and agree to continue")
        agree.assertIsOff()
        rule.onNodeWithText("Accept & Start").assertIsNotEnabled()
        agree.performClick()
        rule.settle()
        agree.assertIsOn()
        rule.onNodeWithText("Accept & Start").assertIsEnabled()
        rule.onNodeWithText("Accept & Start").performClick()
        rule.settle()
        checkRendered(confirms == 1) { "Accept must confirm once; confirms=$confirms" }
        rule.captureRender("permanentdelete-confirm-halo-light-320-font130")
    }

    // -----------------------------------------------------------------
    // Tabs, Non-threats, History, top bar
    // -----------------------------------------------------------------

    @Test(timeout = 300_000)
    fun trustedGroupsRenderAtNarrowFont130() {
        // v2.1.7: the dashboard tab row is gone (simplified
        // dashboard). The narrow/font130 surface that must
        // keep long labels whole is now the Trusted apps list
        // with its source groups.
        val config = RenderConfigs.NARROW_FONT130
        val entries = listOf(
            TrustedAppEntry("com.example.user", "Paytm for Business Merchant", TrustedSource.USER),
            TrustedAppEntry("com.example.safe", "Safe App", TrustedSource.SAFE_LIST),
            TrustedAppEntry("com.example.verified", "Verified App", TrustedSource.VERIFIED),
        )
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            TrustedAppsScreen(entries = entries, onBack = {})
        }
        for (tag in listOf(
            "trusted_group_USER", "trusted_group_SAFE_LIST", "trusted_group_VERIFIED",
        )) {
            checkRendered(
                rule.onAllNodesWithTag(tag, useUnmergedTree = true)
                    .fetchSemanticsNodes().isNotEmpty(),
            ) { "group $tag must render at narrow/font130" }
        }
        val nameBounds = rule.onNodeWithText("Paytm for Business Merchant").bounds()
        checkRendered(nameBounds.height >= config.dpToPx(20f)) {
            "long app name must stay whole (wrap), height=${nameBounds.height}px"
        }
        rule.captureRender("trusted-groups-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun trustedActionsKeepLabelsWholeAndFire() {
        // v2.1.7 Problem 4: the old Non-threat list is the
        // unified Trusted apps list; actions keep their labels
        // whole at narrow/font130 and fire in order.
        val actions = mutableListOf<String>()
        val config = RenderConfigs.NARROW_FONT130
        val entry = TrustedAppEntry(
            packageName = "com.example.merchant",
            appLabel = "Paytm for Business Merchant",
            source = TrustedSource.USER,
        )
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            TrustedAppsScreen(
                entries = listOf(entry),
                onBack = {},
                onRemoveTrusted = { actions += "remove" },
                onViewDetails = { actions += "details" },
                onDisableApp = { actions += "disable" },
                onUninstallApp = { actions += "uninstall" },
                disableablePackages = setOf(entry.packageName),
            )
        }
        for (label in listOf("Disable app", "Uninstall")) {
            val b = rule.onNodeWithText(label).bounds()
            val needed = intrinsicTextWidthPx(
                label, fontSizeSp = 14f, bold = label == "Uninstall", config = config,
            )
            checkRendered(
                b.width >= needed * 0.92f || b.height >= config.dpToPx(30f),
            ) {
                "'$label' truncated in its button: ${b.width}px vs ~${needed}px"
            }
        }
        rule.onNodeWithText("Disable app").performClick()
        rule.settle()
        rule.onNodeWithText("Uninstall").performClick()
        rule.settle()
        rule.onNodeWithText("Remove from trusted").performClick()
        rule.settle()
        checkRendered(actions == listOf("disable", "uninstall", "remove")) {
            "trusted actions must fire in order; actions=$actions"
        }
        rule.captureRender("trusted-actions-halo-light-320-font130")
    }

    @Test(timeout = 300_000)
    fun trustedHidesDisableWhenAppCannotBeDisabled() {
        // D-2 (hide, never show-but-disable): a trusted app
        // that cannot be disabled composes no Disable button.
        // Uninstall stays for a user app; Remove stays.
        val entry = TrustedAppEntry(
            packageName = "com.example.fixed",
            appLabel = "Fixed App",
            source = TrustedSource.USER,
        )
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            TrustedAppsScreen(
                entries = listOf(entry),
                onBack = {},
                disableablePackages = emptySet(),
            )
        }
        rule.settle()
        checkRendered(
            rule.onAllNodesWithText("Disable app").fetchSemanticsNodes().isEmpty(),
        ) { "non-disableable app must render no Disable button (D-2 hide)" }
        checkRendered(
            rule.onAllNodesWithText("Uninstall").fetchSemanticsNodes().isNotEmpty(),
        ) { "user app must still offer Uninstall" }
        rule.captureRender("trusted-nodisable-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun historyRowNameNotSqueezedByStatusChip() {
        val taps = mutableListOf<String>()
        val config = RenderConfigs.NARROW_FONT130
        val now = System.currentTimeMillis()
        val entry = DangerHistoryEntry(
            id = "combo-com.example.merchant",
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            packageName = "com.example.merchant",
            appName = "Paytm for Business Merchant",
            isSystemApp = false,
            title = "Sensitive permission combination",
            reason = "reason",
            evidence = "evidence",
            destinationHost = null,
            destinationIp = null,
            firstSeenMs = now - 3_600_000L,
            lastSeenMs = now,
            outcome = DangerOutcome.NON_THREAT,
        )
        rule.setThemedContent(DashboardDesign.HALO, true, config) {
            ThreatHistoryScreen(
                entries = listOf(entry),
                onEntryTap = { taps += it.id },
                onBack = {},
            )
        }
        val nameBounds = rule.onNodeWithText("Paytm for Business Merchant").bounds()
        checkRendered(nameBounds.height >= config.dpToPx(30f)) {
            "history app name must wrap to two lines, height=${nameBounds.height}px"
        }
        val chip = rule.onNodeWithTag("history_row_status").bounds()
        checkRendered(chip.width <= config.dpToPx(151f)) {
            "status chip must stay width-capped: ${chip.width}px"
        }
        checkRendered(chip.top >= nameBounds.bottom - 1f) {
            "status chip must sit under the name, chip=$chip name=$nameBounds"
        }
        rule.onNodeWithTag("history_row").performClick()
        rule.settle()
        checkRendered(taps == listOf("combo-com.example.merchant")) {
            "history row tap must open the entry; taps=$taps"
        }
        rule.captureRender("history-halo-dark-320-font130")
    }

    @Test(timeout = 300_000)
    fun topBarLongTitleWraps() {
        val config = RenderConfigs.NARROW_FONT130
        rule.setThemedContent(DashboardDesign.HALO, false, config) {
            V2TopBar(
                title = "ব্যাকগ্রাউন্ড ডেটা নিয়ন্ত্রণ সেটিংস",
                onBack = {},
            )
        }
        val title = rule.onNodeWithText("ব্যাকগ্রাউন্ড ডেটা নিয়ন্ত্রণ সেটিংস").bounds()
        checkRendered(title.height >= config.dpToPx(40f)) {
            "long top-bar title must wrap to two lines, height=${title.height}px"
        }
        rule.captureRender("topbar-classic-light-320-font130")
    }
}
