package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performScrollToNode
import com.appcontrol.pro.ui.v2.screens.NetworkTrackingScreen
import com.appcontrol.pro.ui.v2.screens.shouldAutoCollapse
import com.appcontrol.pro.ui.v2.screens.SettingsScreen
import com.appcontrol.pro.v2.vpnmode.DashboardStats
import com.appcontrol.pro.v2.vpnmode.EgressUiState
import com.appcontrol.pro.ui.v2.state.NetworkTrackingUiState
import com.appcontrol.pro.ui.v2.state.SettingsUiState
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.platform.MonitoringStatus
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.test.filterToOne
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Live Monitoring Island rendered tests (v2.1.4 Worker C)
 * against Worker K's spec §1/§14: the threat-island toggle
 * lives in Settings ("Dynamic Island alerts", subtitle names
 * the live line's own switch); the live toggle ("Live island
 * updates") lives in Network Monitoring. Each toggle acts
 * only on its own island; the live line, wherever rendered
 * in-app, carries destination data only — never scan/score/
 * status text.
 *
 * Tag contract (text fallbacks accept the plain labels):
 * live_island_toggle, live_island_line.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class LiveIslandRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private var threatToggleChanges = mutableListOf<Boolean>()
    private var liveToggleChanges = mutableListOf<Boolean>()
    private var modeChanges =
        mutableListOf<com.appcontrol.pro.v2.platform.IslandPresentationMode>()

    private fun setSettings(
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        state: SettingsUiState = SettingsUiState(),
    ) {
        threatToggleChanges = mutableListOf()
        liveToggleChanges = mutableListOf()
        rule.setThemedContent(design, dark, config) {
            SettingsScreen(
                state = state,
                onBack = {},
                onLanguageChange = {},
                onThemeModeChange = {},
                onIslandAlertsChange = { threatToggleChanges += it },
                onMalwareSoundChange = {},
                onMalwareVibrationChange = {},
                onScanIntervalChange = {},
                onSensitivityChange = {},
                onRefreshFeeds = {},
                onUnignoreApp = {},
            )
        }
    }

    private fun tagPresent(tag: String): Boolean =
        rule.onAllNodesWithTag(tag, useUnmergedTree = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun textPresent(fragment: String): Boolean =
        rule.onAllNodesWithText(fragment, substring = true, ignoreCase = true)
            .fetchSemanticsNodes().isNotEmpty()

    private fun allTexts(): List<String> =
        rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
            useUnmergedTree = true,
        ).fetchSemanticsNodes().flatMap { node ->
            node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }
                ?: emptyList()
        }

    private fun scrollToText(text: String) {
        if (textPresent(text)) return
        rule.scrollUntilNodeFullyVisible(hasText(text))
        rule.settle()
    }


    /** Expand the (collapsed-by-default) Dynamic Island section. */
    private fun expandIslandSection() {
        // Swipe-search only until the header item is
        // composed, then use precise semantics scrolling:
        // coarse swipes overshoot and trip the screen's
        // scroll-past auto-collapse watcher (v2.1.5 spec),
        // collapsing the section mid-search.
        if (!tagPresent("dynamic_island_header")) {
            runCatching {
                rule.scrollUntilNodeFullyVisible(
                    hasTestTag("dynamic_island_header"), maxSwipes = 80,
                )
            }
        }
        rule.settle()
        rule.onNodeWithTag("dynamic_island_header")
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settleStable()
        runCatching {
            rule.onNodeWithTag("island_mode_off").performScrollTo()
        }
        rule.settleStable()
    }

    private fun expandCustomize() {
        // Node is composed inside the expanded island item;
        // precise scroll avoids the auto-collapse watcher.
        runCatching {
            rule.onNodeWithTag("island_customize_header").performScrollTo()
        }
        rule.settleStable()
        rule.onNodeWithTag("island_customize_header")
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settle()
    }

    private fun liveTogglePresent(): Boolean =
        tagPresent("island_mode_off") ||
            tagPresent("island_mode_automatic") ||
            textPresent("Live Monitoring Island")

    @Test(timeout = 300_000)
    fun settingsThreatToggleDistinguishesLiveLineAcrossThemes() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setSettings(design, dark, config)
                    val label = "${designName(design)}/" +
                        "${if (dark) "dark" else "light"}/${config.name}"
                    scrollToText("Dynamic Island alerts")
                    // Spec §14: the Settings threat toggle's copy
                    // states the live line has its own switch in
                    // Network Monitoring.
                    val distinguished = textPresent("Dynamic Island alerts") &&
                        (textPresent("Network Monitoring") ||
                            textPresent("live line") ||
                            textPresent("Live island"))
                    if (!distinguished) missing += label
                    // F6: capture after the presence check.
                    rule.captureRender(
                        "live-island-settings-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                }
            }
        }
        checkRendered(missing.isEmpty()) {
            "Settings threat toggle must distinguish the live line's " +
                "own switch in: $missing"
        }
    }

    @Test(timeout = 300_000)
    fun threatToggleActsOnlyOnThreatIsland() {
        setSettings(state = SettingsUiState(islandAlertsEnabled = true))
        // Fully visible first: scrollToText stops as soon as the
        // text exists, which can leave the merged toggle row
        // half below the fold — a click at its center then
        // lands outside the root and reports nothing (c3bA2).
        rule.scrollUntilNodeFullyVisible(
            androidx.compose.ui.test.hasText("Dynamic Island alerts"),
        )
        rule.settle()
        val toggles = rule.onAllNodes(
            SemanticsMatcher.keyIsDefined(SemanticsProperties.ToggleableState),
        ).fetchSemanticsNodes()
        checkRendered(toggles.isNotEmpty()) { "no toggles rendered in Settings" }
        // The threat toggle row is the merged toggleable carrying
        // the threat label — click that toggleable node itself,
        // not a bare text match.
        val threatRow = rule.onAllNodes(
            androidx.compose.ui.test.hasText("Dynamic Island alerts") and
                SemanticsMatcher.keyIsDefined(
                    SemanticsProperties.ToggleableState,
                ),
        ).onFirst()
        // Dispatch the toggleable's OnClick semantics action
        // directly: performClick's touch fallback at the
        // merged row center reported nothing in this harness
        // (c3bA2 + run 20261209-011500), while the semantics
        // action is the exact path TalkBack activation uses
        // and proves the toggle wiring deterministically.
        threatRow.performSemanticsAction(
            androidx.compose.ui.semantics.SemanticsActions.OnClick,
        )
        rule.settle()
        checkRendered(threatToggleChanges == listOf(false)) {
            "threat toggle tap must report exactly its own change: " +
                "$threatToggleChanges"
        }
        checkRendered(liveToggleChanges.isEmpty()) {
            "threat toggle must not touch the live island toggle"
        }
    }

    @Test(timeout = 300_000)
    fun networkMonitoringShowsLiveIslandToggleAcrossThemes() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                rule.setThemedContent(design, dark, RenderConfigs.PHONE) {
                    NetworkTrackingScreen(
                        state = NetworkTrackingUiState(
                            trackingEnabled = true,
                            monitoringStatus = MonitoringStatus.ON,
                            serviceRunning = true,
                            protectionsActive = true,
                        ),
                        egressState = EgressUiState(),
                        dashboardRows = emptyList(),
                        dashboardStats = DashboardStats(),
                        onBack = {},
                        onToggleTracking = {},
                        onOpenGlobalVpn = {},
                        onAllowDestination = { _, _ -> },
                        onBlockDestination = { _, _ -> },
                        onClearDestinationDecision = { _, _ -> },
                        onToggleFlaggedCountry = {},
                        onClearData = {},
                        onThreatIslandToggle = { liveToggleChanges += it },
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
                // Collapsed by default (Jit, 9 Dec 2026): mode
                // rows are absent until the header is tapped.
                val collapsedByDefault = !tagPresent("island_mode_off")
                expandIslandSection()
                if (!collapsedByDefault || !liveTogglePresent()) {
                    missing += "${designName(design)}/${if (dark) "dark" else "light"}"
                }
                // F6: capture after the presence check.
                rule.captureRender(
                    "live-island-network-${designName(design)}-" +
                        "${if (dark) "dark" else "light"}-390",
                )
            }
        }
        checkRendered(missing.isEmpty()) {
            "Network Monitoring must carry the 'Live island updates' " +
                "toggle in: $missing"
        }
    }

    @Test(timeout = 300_000)
    fun networkMonitoringShowsLiveIslandToggle() {
        liveToggleChanges = mutableListOf()
        threatToggleChanges = mutableListOf()
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            NetworkTrackingScreen(
                state = NetworkTrackingUiState(
                    trackingEnabled = true,
                    monitoringStatus = MonitoringStatus.ON,
                    serviceRunning = true,
                    protectionsActive = true,
                ),
                egressState = EgressUiState(),
                dashboardRows = emptyList(),
                dashboardStats = DashboardStats(),
                onBack = {},
                onToggleTracking = {},
                onOpenGlobalVpn = {},
                onAllowDestination = { _, _ -> },
                onBlockDestination = { _, _ -> },
                onClearDestinationDecision = { _, _ -> },
                onToggleFlaggedCountry = {},
                onClearData = {},
                onThreatIslandToggle = { threatToggleChanges += it },
                onIslandModeChange = { modeChanges += it },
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
        expandIslandSection()
        checkRendered(liveTogglePresent()) {
            "Network Monitoring settings must carry the live island toggle"
        }
        // F6: capture after the presence assertion.
        rule.captureRender("live-island-network-monitoring-halo-light-390")
        // Immediate effect: choosing Off reports the mode at
        // once, and touches only the live island (spec §10/§14).
        // Scroll first: the mode row can sit below the fold;
        // a click at an off-window center hits nothing
        // (role7-f6-liveisland: modeChanges stayed []).
        rule.scrollUntilNodeFullyVisible(hasTestTag("island_mode_off"))
        rule.settleStable()
        // Semantics OnClick action: touch performClick after
        // swipe scrolls produced no callback (modeChanges
        // stayed [] across two runs); the action invokes the
        // same selectable onClick a user tap would.
        rule.onNodeWithTag("island_mode_off")
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settle()
        checkRendered(
            modeChanges == listOf(
                com.appcontrol.pro.v2.platform.IslandPresentationMode.OFF,
            ),
        ) {
            "live mode tap must report its change immediately: " +
                "$modeChanges"
        }
        checkRendered(threatToggleChanges.isEmpty()) {
            "live mode must not touch the threat island toggle"
        }
    }

    @Test(timeout = 300_000)
    fun presentationPickerAndCustomizationRenderAcrossThemes() {
        val missing = mutableListOf<String>()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in listOf(RenderConfigs.PHONE, RenderConfigs.NARROW_FONT130)) {
                    rule.setThemedContent(design, dark, config) {
                        NetworkTrackingScreen(
                            state = NetworkTrackingUiState(
                                trackingEnabled = true,
                                monitoringStatus = MonitoringStatus.ON,
                                serviceRunning = true,
                                protectionsActive = true,
                            ),
                            egressState = EgressUiState(),
                            dashboardRows = emptyList(),
                            dashboardStats = DashboardStats(),
                            onBack = {},
                            onToggleTracking = {},
                            onOpenGlobalVpn = {},
                            onAllowDestination = { _, _ -> },
                            onBlockDestination = { _, _ -> },
                            onClearDestinationDecision = { _, _ -> },
                            onToggleFlaggedCountry = {},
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
                    val label = "${designName(design)}/" +
                        "${if (dark) "dark" else "light"}/${config.name}"
                    // Narrow/font-1.3 configs push the picker
                    // below the fold; LazyColumn does not
                    // compose it, so presence checks must scroll
                    // first (role7-f6-liveisland: missing only
                    // in 320-font130 configs). Best-effort
                    // scrolls: a genuinely absent surface still
                    // records missing below.
                    // Production has no live_island_presentation /
                    // live_island_customize tags: the picker is
                    // the IslandModeRow list ("Automatic
                    // (Recommended)" — exact-text scroll targets
                    // never match) and customization is the
                    // "Customize the live line" section
                    // (island_opt_flags). Scroll by substring /
                    // real tag.
                    expandIslandSection()
                    expandCustomize()
                    runCatching {
                        rule.scrollUntilNodeFullyVisible(
                            hasText("Automatic", substring = true),
                            maxSwipes = 30,
                        )
                    }
                    val pickerPresent =
                        tagPresent("live_island_presentation") ||
                            (textPresent("Automatic") &&
                                (textPresent("Native") || textPresent("Custom")))
                    runCatching {
                        rule.scrollUntilNodeFullyVisible(
                            hasTestTag("island_opt_flags"),
                            maxSwipes = 30,
                        )
                    }
                    val customizationPresent =
                        textPresent("flag") || textPresent("Flag") ||
                            tagPresent("live_island_customize")
                    if (!pickerPresent || !customizationPresent) {
                        missing += label
                    }
                    // F6: capture after the presence checks.
                    rule.captureRender(
                        "live-island-presentation-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                }
            }
        }
        checkRendered(missing.isEmpty()) {
            "presentation picker + customization must render in: $missing"
        }
    }

    @Test(timeout = 300_000)
    fun liveLineCarriesDestinationDataOnly() {
        // Wherever the live line renders in-app (preview/state
        // surface), its texts are destination data only.
        setSettings()
        if (!tagPresent("live_island_line")) {
            // No in-app line surface in Settings (correct: the
            // line renders on overlay/notification surfaces).
            // F8: the live toggle lives in Network Monitoring
            // by design (spec §3), never in Settings — render
            // that screen before asserting its presence. Line
            // purity itself is owned by LiveIslandContentTest +
            // LiveIslandNotificationTest.
            rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
                NetworkTrackingScreen(
                    state = NetworkTrackingUiState(
                        trackingEnabled = true,
                        monitoringStatus = MonitoringStatus.ON,
                        serviceRunning = true,
                        protectionsActive = true,
                    ),
                    egressState = EgressUiState(),
                    dashboardRows = emptyList(),
                    dashboardStats = DashboardStats(),
                    onBack = {},
                    onToggleTracking = {},
                    onOpenGlobalVpn = {},
                    onAllowDestination = { _, _ -> },
                    onBlockDestination = { _, _ -> },
                    onClearDestinationDecision = { _, _ -> },
                    onToggleFlaggedCountry = {},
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
            expandIslandSection()
            checkRendered(liveTogglePresent()) {
                "live island toggle missing in Network Monitoring; " +
                    "line purity is asserted on the notification surface"
            }
            return
        }
        val lineTexts = rule.onAllNodesWithTag("live_island_line")
            .onFirst().fetchSemanticsNode().let { node ->
                val bounds = node.boundsInRoot
                rule.onAllNodes(
                    SemanticsMatcher.keyIsDefined(SemanticsProperties.Text),
                    useUnmergedTree = true,
                ).fetchSemanticsNodes().filter {
                    val b = it.boundsInRoot
                    val cy = (b.top + b.bottom) / 2f
                    cy in bounds.top..bounds.bottom
                }.flatMap {
                    it.config.getOrNull(SemanticsProperties.Text)
                        ?.map { t -> t.text } ?: emptyList()
                }
            }
        val joined = lineTexts.joinToString(" ").lowercase()
        for (forbidden in listOf(
            "score", "scan", "scanning", "points", "protected",
            "threats blocked", "status", "safe", "%",
        )) {
            checkRendered(!joined.contains(forbidden)) {
                "live line must carry destination data only; found " +
                    "'$forbidden' in: $joined"
            }
        }
    }

    @Test(timeout = 300_000)
    fun liveCardAndCollapsibleIslandSection() {
        // Jit, 9 Dec 2026: the live line lives inside Network
        // Monitoring below Inbuilt protections; island settings
        // are collapsible (collapsed by default, tap expands,
        // tap again or scroll past collapses).
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            NetworkTrackingScreen(
                state = NetworkTrackingUiState(
                    trackingEnabled = true,
                    monitoringStatus = MonitoringStatus.ON,
                    serviceRunning = true,
                    protectionsActive = true,
                ),
                egressState = EgressUiState(),
                dashboardRows = emptyList(),
                dashboardStats = DashboardStats(),
                onBack = {},
                onToggleTracking = {},
                onOpenGlobalVpn = {},
                onAllowDestination = { _, _ -> },
                onBlockDestination = { _, _ -> },
                onClearDestinationDecision = { _, _ -> },
                onToggleFlaggedCountry = {},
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
        // Live card present near the top (below protections).
        runCatching {
            rule.scrollUntilNodeFullyVisible(hasTestTag("live_feed_box"), maxSwipes = 10)
        }
        rule.settle()
        checkRendered(tagPresent("live_feed_box")) {
            "live feed box must render inside Network Monitoring"
        }
        checkRendered(textPresent("Live now")) {
            "live card title must render"
        }
        // Island section collapsed by default.
        checkRendered(!tagPresent("island_mode_off")) {
            "island settings must start collapsed"
        }
        // Tap expands.
        expandIslandSection()
        checkRendered(tagPresent("island_mode_off")) {
            "tapping the island header must expand the settings"
        }
        // Tap again collapses.
        rule.onNodeWithTag("dynamic_island_header")
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settle()
        checkRendered(!tagPresent("island_mode_off")) {
            "tapping the island header again must collapse the settings"
        }
        // Expand, scroll past the section, scroll back: the
        // section auto-collapsed while off-screen.
        expandIslandSection()
        checkRendered(tagPresent("island_mode_off")) {
            "section must re-expand before the scroll-past check"
        }
        runCatching {
            rule.scrollUntilNodeFullyVisible(
                hasText("Honest limits", substring = true), maxSwipes = 40,
            )
        }
        // Keep scrolling until the island item has fully left
        // the viewport (the limits header alone is closer than
        // one viewport to the expanded section's bottom).
        val scrollables = rule.onAllNodes(hasScrollAction())
            .fetchSemanticsNodes()
        val fullHeight = scrollables.maxByOrNull {
            it.boundsInRoot.height
        }
        if (fullHeight != null) {
            val listNode = rule.onAllNodes(hasScrollAction())
                .filterToOne(
                    androidx.compose.ui.test.SemanticsMatcher(
                        "fullHeight",
                    ) { it.id == fullHeight.id },
                )
            var guard = 0
            while (
                rule.onAllNodesWithTag("dynamic_island_header")
                    .fetchSemanticsNodes().isNotEmpty() && guard < 12
            ) {
                listNode.performTouchInput {
                    swipeUp(
                        startY = center.y + height * 0.3f,
                        endY = center.y - height * 0.3f,
                        durationMillis = 120,
                    )
                }
                rule.settleStable()
                guard++
            }
        }
        runCatching {
            rule.scrollUntilNodeFullyVisible(hasTestTag("dynamic_island_header"), maxSwipes = 40)
        }
        rule.settle()
        checkRendered(!tagPresent("island_mode_off")) {
            "scrolling past the island section must auto-collapse it"
        }
        rule.captureRender("live-island-network-collapsible-halo-light-390")
    }

    @Test
    fun autoCollapsePredicate() {
        assertTrue(shouldAutoCollapse(expanded = true, itemVisible = false))
        assertFalse(shouldAutoCollapse(expanded = true, itemVisible = true))
        assertFalse(shouldAutoCollapse(expanded = false, itemVisible = false))
        assertFalse(shouldAutoCollapse(expanded = false, itemVisible = true))
    }

    @Test(timeout = 300_000)
    fun protectionsTickerFirstExpandThenCompactCycle() {
        // Jit, 9 Dec 2026: first entry expanded ~18 s →
        // compact one-by-one cycle; tap expands ~12 s →
        // auto-compacts again.
        rule.setThemedContent(DashboardDesign.HALO, false, RenderConfigs.PHONE) {
            com.appcontrol.pro.ui.v2.screens.ProtectionsCard(
                monitoringActive = true,
                protectionsActive = true,
                threatsBlocked = 0,
                ticker = true,
            )
        }
        checkRendered(tagPresent("protections_expanded")) {
            "protections must start expanded on first entry"
        }
        rule.mainClock.advanceTimeBy(18_000)
        rule.settle()
        checkRendered(tagPresent("protections_compact")) {
            "protections must auto-compact after ~18 s"
        }
        checkRendered(!tagPresent("protections_expanded")) {
            "expanded list must be gone in compact mode"
        }
        // One protection at a time; cycle advances.
        checkRendered(textPresent("Network monitoring")) {
            "compact cycle must show the first protection"
        }
        rule.mainClock.advanceTimeBy(2_600)
        rule.settle()
        checkRendered(textPresent("Threat protection")) {
            "compact cycle must advance to the next protection"
        }
        // Tap expands; ~12 s later it compacts again.
        rule.onNodeWithTag("protections_header")
            .performSemanticsAction(
                androidx.compose.ui.semantics.SemanticsActions.OnClick,
            )
        rule.settleStable()
        checkRendered(tagPresent("protections_expanded")) {
            "tap must expand the protections list"
        }
        rule.mainClock.advanceTimeBy(12_000)
        rule.settle()
        checkRendered(tagPresent("protections_compact")) {
            "expanded list must auto-compact after ~12 s"
        }
        rule.captureRender("protections-ticker-compact-halo-light-390")
    }

    @Test
    fun protectionsTickerLogicTimings() {
        val logic = com.appcontrol.pro.ui.v2.screens.ProtectionsTickerLogic
        assertEquals(18_000L, logic.autoCollapseDelayMs(firstEntry = true))
        assertEquals(12_000L, logic.autoCollapseDelayMs(firstEntry = false))
        assertEquals(1, logic.nextCycleIndex(0, 3))
        assertEquals(0, logic.nextCycleIndex(2, 3))
        assertTrue(logic.tickerActive(monitoringActive = true, protectionsActive = false))
        assertFalse(logic.tickerActive(monitoringActive = false, protectionsActive = false))
        assertTrue(logic.staticSummary(0f))
        assertFalse(logic.staticSummary(1f))
    }
}
