package com.appcontrol.pro.ui.v2.render

import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import com.appcontrol.pro.ui.v2.ActionPath
import com.appcontrol.pro.ui.v2.screens.DangerRow
import com.appcontrol.pro.ui.v2.screens.DashboardScreen
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.theme.DashboardDesign
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import androidx.compose.ui.test.hasTestTag
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Threat-card rendered regression tests (v2.1.4 Worker C).
 *
 * Encodes Jit's 8 Dec 2026 threat-list findings and the
 * screenshot audit §B/§G: compact plain-language cards (no raw
 * permission constants, score arithmetic or `=false` flags on
 * the face), several cards per screen, only verified actions
 * rendered, Albums background-data mitigation with honest
 * wording, and card sentences that never contradict the
 * evidence flags (no "draw over other apps" when overlay is
 * not effective).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w420dp-h900dp-xhdpi")
class ThreatCardRenderTest {

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val context get() = RuntimeEnvironment.getApplication()

    private fun findings(shizukuConnected: Boolean = false): List<DangerFinding> = listOf(
        RenderFixtures.finding(context, RenderFixtures.albumsDanger(), shizukuConnected, scorePoints = 8),
        RenderFixtures.finding(context, RenderFixtures.oemRevocableDanger(), shizukuConnected, scorePoints = 12, fixable = true),
        RenderFixtures.finding(context, RenderFixtures.malwareDanger(), shizukuConnected, scorePoints = 60, fixable = true),
    )

    private fun setDashboard(
        state: com.appcontrol.pro.ui.v2.state.DashboardUiState,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        onDangerAction: (DangerFinding, DangerAction) -> Unit = { _, _ -> },
        onMarkNonThreat: (DangerFinding) -> Unit = {},
    ) {
        rule.setThemedContent(design, dark, config) {
            DashboardScreen(
                state = state,
                onSmartScan = {},
                onDangerAction = onDangerAction,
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
                onMarkNonThreat = onMarkNonThreat,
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

    private fun setCards(
        cards: List<DangerFinding>,
        design: DashboardDesign = DashboardDesign.HALO,
        dark: Boolean = false,
        config: RenderConfig = RenderConfigs.PHONE,
        shizukuConnected: Boolean = false,
        onDestinationDecision: (DangerFinding, DangerAction) -> Unit =
            { _, _ -> },
        showEscalation: Boolean = false,
    ) {
        rule.setThemedContent(design, dark, config) {
            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp),
                modifier = androidx.compose.ui.Modifier.verticalScroll(
                    androidx.compose.foundation.rememberScrollState(),
                ),
            ) {
                cards.forEach { finding ->
                    DangerRow(
                        finding = finding,
                        acting = false,
                        onAction = {},
                        onTap = {},
                        onMarkNonThreat = {},
                        shizukuConnected = shizukuConnected,
                        onDestinationDecision = { action ->
                            onDestinationDecision(finding, action)
                        },
                        showEscalation = showEscalation,
                    )
                }
            }
        }
    }

    private fun nodeTexts(node: SemanticsNode): List<String> {
        val texts = mutableListOf<String>()
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.Text)?.forEach { texts += it.text }
            n.children.forEach(::walk)
        }
        walk(node)
        return texts
    }

    private fun cardTexts(index: Int): List<String> =
        nodeTexts(
            rule.onAllNodesWithTag("threat_card", useUnmergedTree = true)
                .fetchSemanticsNodes()[index],
        )

    private fun tagText(tag: String, index: Int): String =
        nodeTexts(
            rule.onAllNodesWithTag(tag, useUnmergedTree = true)
                .fetchSemanticsNodes()[index],
        ).joinToString(" ")

    private fun assertNoJargon(texts: List<String>, label: String) {
        val joined = texts.joinToString("\n")
        val forbidden = listOf(
            "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "RECORD_AUDIO",
            "READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "Risk score",
            "purpose:", "accessibility=", "admin=", "listener=", "overlay=",
            "oem_preinstalled", "anomalous for", "breakdown:", "confidence",
            "EVIDENCE", "info >=", "warning >=",
        )
        for (token in forbidden) {
            checkRendered(!joined.contains(token, ignoreCase = true)) {
                "$label: card face contains forbidden jargon '$token': $joined"
            }
        }
        val rawConstant = Regex("""\b[A-Z]{3,}(_[A-Z]+)+\b""")
        checkRendered(!rawConstant.containsMatchIn(joined)) {
            "$label: card face contains a raw constant: $joined"
        }
    }

    @Test(timeout = 300_000)
    fun rendersThreatCardsMatrix() {
        val cards = findings()
        for (design in designsInSlice()) {
            for (dark in modesInSlice()) {
                for (config in RenderConfigs.ALL) {
                    setDashboard(
                        RenderFixtures.dashboardState(cards),
                        design, dark, config,
                    )
                    rule.scrollUntilNodeFullyVisible(hasText("Albums"))
                    rule.captureRender(
                        "threat-cards-${designName(design)}-" +
                            "${if (dark) "dark" else "light"}-${config.name}",
                    )
                }
            }
        }
    }

    @Test(timeout = 300_000)
    fun cardFaceIsPlainCompactAndComplete() {
        val cards = findings()
        for (design in designsInSlice()) {
            for (config in RenderConfigs.ASSERTION_SET) {
                setCards(cards, design, dark = false, config = config)
                val label = "${designName(design)}/${config.name}"
                val cardNodes = rule.onAllNodesWithTag("threat_card").fetchSemanticsNodes()
                checkRendered(cardNodes.size == cards.size) {
                    "$label: expected ${cards.size} threat cards, rendered ${cardNodes.size}"
                }
                cards.forEachIndexed { index, finding ->
                    val texts = cardTexts(index)
                    assertNoJargon(texts, "$label/${finding.appName}")
                    checkRendered(finding.appName in texts) {
                        "$label: card $index missing app name ${finding.appName}: $texts"
                    }
                    checkRendered(finding.plainLabel.isNotBlank()) {
                        "$label/${finding.appName}: plain label missing from finding"
                    }
                    val why = tagText("threat_card_why", index)
                    checkRendered(why.length >= 30) {
                        "$label/${finding.appName}: plain WHY sentence too short: '$why'"
                    }
                    assertNoJargon(listOf(why), "$label/${finding.appName} WHY")
                    val severity = tagText("threat_card_severity", index)
                    checkRendered(
                        severity.contains("Critical") || severity.contains("High") ||
                            severity.contains("Medium") || severity.contains("Low"),
                    ) { "$label/${finding.appName}: severity chip missing: '$severity'" }
                    val points = tagText("threat_card_points", index)
                    checkRendered(points.contains("points")) {
                        "$label/${finding.appName}: points line missing: '$points'"
                    }
                    val primary = tagText("threat_card_primary_action", index)
                    checkRendered(primary.isNotBlank()) {
                        "$label/${finding.appName}: primary action button missing"
                    }
                    rule.onAllNodesWithTag("threat_card_mark_non_threat")
                        .fetchSemanticsNodes()
                        .also {
                            checkRendered(it.size == cards.size) {
                                "$label: mark-as-non-threat target missing on a card"
                            }
                        }
                }
                // Compactness (§G.2): several cards fit one screen height.
                val heights = cardNodes.map { it.boundsInRoot.height }
                val gapsPx = config.dpToPx(12f) * (cards.size - 1)
                checkRendered(heights.sum() + gapsPx <= config.dpToPx(844f)) {
                    "$label: ${cards.size} cards do not fit one screen: heights=$heights"
                }
                checkRendered(heights.all { it <= config.dpToPx(230f) }) {
                    "$label: a threat card is taller than 230dp: heights=$heights"
                }
            }
            setCards(cards, design, dark = true, config = RenderConfigs.PHONE)
            cards.forEachIndexed { index, finding ->
                assertNoJargon(cardTexts(index), "${designName(design)}/dark/${finding.appName}")
            }
        }
    }

    @Test(timeout = 300_000)
    fun cardCopyDerivesFromEvidenceFlags() {
        // overlay=false in evidence: the card must not claim overlay access.
        val noOverlay = RenderFixtures.alphaCameraDanger().copy(
            permissionRisk = PermissionRiskInfo(
                purposeKey = "PHOTOGRAPHY_MEDIA",
                drivingPermissions = listOf(
                    "android.permission.RECORD_AUDIO",
                    "android.permission.CAMERA",
                ),
                comboKeys = emptyList(),
                actionablePermissions = listOf(
                    "android.permission.RECORD_AUDIO",
                    "android.permission.CAMERA",
                ),
                bestActionKey = "REVOKE_RUNTIME_PERMISSION",
                availableActionKeys = listOf("REVOKE_RUNTIME_PERMISSION"),
                inactivePermissions = listOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                ),
            ),
        )
        val noOverlayFinding = RenderFixtures.finding(context, noOverlay, scorePoints = 10, fixable = true)
        setCards(listOf(noOverlayFinding))
        val whyNoOverlay = tagText("threat_card_why", 0)
        checkRendered(!whyNoOverlay.contains("draw over other apps", ignoreCase = true)) {
            "card claims overlay access while overlay evidence is false: '$whyNoOverlay'"
        }
        checkRendered(
            noOverlayFinding.capabilityPhrases.none {
                it.contains("draw over", ignoreCase = true)
            },
        ) { "capability phrases claim overlay access: ${noOverlayFinding.capabilityPhrases}" }

        // Positive control: overlay effective and driving -> the claim is honest.
        val withOverlay = RenderFixtures.alphaCameraDanger()
        val withOverlayFinding = RenderFixtures.finding(context, withOverlay, scorePoints = 10)
        setCards(listOf(withOverlayFinding))
        val whyOverlay = tagText("threat_card_why", 0)
        checkRendered(whyOverlay.contains("draw over other apps", ignoreCase = true)) {
            "card should name effective overlay access in plain words: '$whyOverlay'"
        }
    }

    @Test(timeout = 300_000)
    fun renderedActionsMatchAvailability() {
        // Albums-like: locked special access -> background-data mitigation only.
        val albumsAbsent = RenderFixtures.finding(context, RenderFixtures.albumsDanger(), shizukuConnected = false)
        checkRendered(albumsAbsent.action == DangerAction.RESTRICT_DATA) {
            "Albums suggested action must be background-data mitigation, was ${albumsAbsent.action}"
        }
        checkRendered(albumsAbsent.actionOptions.none { it.action == DangerAction.REMOVE_PERMISSION }) {
            "Albums must not offer Remove permission: ${albumsAbsent.actionOptions}"
        }
        checkRendered(albumsAbsent.actionOptions.none { it.action == DangerAction.UNINSTALL }) {
            "Albums (system app) must not offer Uninstall: ${albumsAbsent.actionOptions}"
        }
        val albumsSuggested = albumsAbsent.actionOptions.first { it.suggested }
        checkRendered(albumsSuggested.path == ActionPath.GUIDED_SETTINGS) {
            "Shizuku absent must select the guided path, was ${albumsSuggested.path}"
        }
        val albumsConnected = RenderFixtures.finding(context, RenderFixtures.albumsDanger(), shizukuConnected = true)
        checkRendered(
            albumsConnected.actionOptions.first { it.suggested }.path == ActionPath.DIRECT,
        ) { "Shizuku connected must select the one-click path" }

        // Mitigated-state wording (audit §C): mitigation, never "threat removed".
        checkRendered(albumsAbsent.mitigationOnly) {
            "Albums finding must be marked mitigationOnly when containment is suggested " +
                "because the flagged access cannot be changed"
        }
        val albumsCopy = listOf(
            albumsAbsent.cardWhy,
            albumsAbsent.detailExplanation,
            albumsAbsent.actionOptions.joinToString("\n") { it.label },
            context.getString(com.appcontrol.pro.R.string.v214_points_mitigation_fmt, 8),
            context.getString(com.appcontrol.pro.R.string.v214_detail_mitigation_note),
        ).joinToString("\n").lowercase()
        checkRendered(albumsCopy.contains("background data")) {
            "Albums copy must name the background-data mitigation: $albumsCopy"
        }
        checkRendered(
            !albumsCopy.contains("threat removed") &&
                !albumsCopy.contains("removes the permission") &&
                !albumsCopy.contains("remove the permission"),
        ) { "Albums copy must not claim the permission/threat is removed: $albumsCopy" }
        checkRendered(
            albumsCopy.contains("reduce") || albumsCopy.contains("limit") ||
                albumsCopy.contains("exposure") || albumsCopy.contains("does not remove") ||
                albumsCopy.contains("won't remove") || albumsCopy.contains("will not remove"),
        ) { "Albums copy must present background-data-off as mitigation: $albumsCopy" }
        checkRendered(
            !albumsAbsent.cardWhy.contains("draw over other apps", ignoreCase = true) &&
                albumsAbsent.capabilityPhrases.none {
                    it.contains("draw over", ignoreCase = true)
                },
        ) {
            "Albums card must not claim overlay access while overlay is inactive: " +
                "${albumsAbsent.cardWhy} / ${albumsAbsent.capabilityPhrases}"
        }

        // OEM app with revocable risky permissions: Remove permission, path-honest.
        val flashAbsent = RenderFixtures.finding(context, RenderFixtures.oemRevocableDanger(), shizukuConnected = false, fixable = true)
        checkRendered(flashAbsent.action == DangerAction.REMOVE_PERMISSION) {
            "Flashlight suggested action must be Remove permission, was ${flashAbsent.action}"
        }
        checkRendered(
            flashAbsent.actionOptions.first { it.suggested }.path == ActionPath.GUIDED_SETTINGS,
        ) { "Flashlight without Shizuku must use the guided permissions page" }
        val flashConnected = RenderFixtures.finding(context, RenderFixtures.oemRevocableDanger(), shizukuConnected = true, fixable = true)
        checkRendered(
            flashConnected.actionOptions.first { it.suggested }.path == ActionPath.DIRECT,
        ) { "Flashlight with Shizuku must execute in one click" }

        // Non-disableable system app: no Disable/Uninstall anywhere.
        val nonDisableable = RenderFixtures.finding(context, RenderFixtures.nonDisableableOemDanger())
        checkRendered(
            nonDisableable.actionOptions.none {
                it.action == DangerAction.DISABLE_APP || it.action == DangerAction.UNINSTALL
            },
        ) {
            "non-disableable system app must render no Disable/Uninstall options: " +
                "${nonDisableable.actionOptions}"
        }

        // System-app malware: never a fake Uninstall; containment by tier.
        val sysMalwareAbsent = RenderFixtures.finding(context, RenderFixtures.systemMalwareDanger(), shizukuConnected = false, scorePoints = 60)
        checkRendered(sysMalwareAbsent.actionOptions.none { it.action == DangerAction.UNINSTALL }) {
            "system malware must never offer Uninstall: ${sysMalwareAbsent.actionOptions}"
        }
        checkRendered(sysMalwareAbsent.action == DangerAction.RESTRICT_DATA) {
            "system malware without Shizuku must suggest background-data containment, was ${sysMalwareAbsent.action}"
        }
        val sysMalwareConnected = RenderFixtures.finding(context, RenderFixtures.systemMalwareDanger(), shizukuConnected = true, scorePoints = 60)
        checkRendered(sysMalwareConnected.action == DangerAction.DISABLE_APP) {
            "system malware with Shizuku must suggest Disable, was ${sysMalwareConnected.action}"
        }

        // User-app malware: Uninstall available; Disable only with Shizuku.
        val malwareAbsent = RenderFixtures.finding(context, RenderFixtures.malwareDanger(), shizukuConnected = false, scorePoints = 60, fixable = true)
        checkRendered(malwareAbsent.action == DangerAction.UNINSTALL) {
            "user malware without Shizuku must suggest Uninstall, was ${malwareAbsent.action}"
        }
        val malwareConnected = RenderFixtures.finding(context, RenderFixtures.malwareDanger(), shizukuConnected = true, scorePoints = 60, fixable = true)
        checkRendered(malwareConnected.actionOptions.any { it.action == DangerAction.UNINSTALL }) {
            "user malware with Shizuku must still list Uninstall in details"
        }
    }

    @Test(timeout = 300_000)
    fun detailSheetRendersOnlyAvailableActionsAndCollapsedEvidence() {
        val albums = RenderFixtures.finding(context, RenderFixtures.albumsDanger())
        setDashboard(
            RenderFixtures.dashboardState(listOf(albums), selected = albums),
        )
        rule.onAllNodesWithText("Threat details").fetchSemanticsNodes()
            .also { checkRendered(it.isNotEmpty()) { "Threat details sheet did not open" } }
        // Suggested mitigation is rendered; dead actions are not.
        checkRendered(
            rule.onAllNodesWithText("Open settings to turn off background data")
                .fetchSemanticsNodes().isNotEmpty(),
        ) { "detail sheet must render the guided background-data action" }
        for (dead in listOf("Remove permission", "Open settings to remove permission", "Uninstall")) {
            checkRendered(rule.onAllNodesWithText(dead).fetchSemanticsNodes().isEmpty()) {
                "detail sheet renders unavailable action '$dead' for Albums"
            }
        }
        // Technical evidence is collapsed by default (§B.1).
        checkRendered(
            rule.onAllNodesWithText("SYSTEM_ALERT_WINDOW", substring = true)
                .fetchSemanticsNodes().isEmpty(),
        ) { "technical evidence must stay collapsed until expanded" }
        rule.onNodeWithTag("threat_details_technical_toggle").performClick()
        rule.settle()
        rule.onNodeWithTag("threat_details_technical_evidence").assertExists()
        rule.captureRender("threat-details-albums-halo-light-390")

        // Non-disableable system app: no Disable/Uninstall in details either.
        val nonDisableable = RenderFixtures.finding(context, RenderFixtures.nonDisableableOemDanger())
        setDashboard(
            RenderFixtures.dashboardState(listOf(nonDisableable), selected = nonDisableable),
        )
        for (dead in listOf("Disable app", "Open settings to disable app", "Uninstall")) {
            checkRendered(rule.onAllNodesWithText(dead).fetchSemanticsNodes().isEmpty()) {
                "detail sheet renders unavailable action '$dead' for a non-disableable system app"
            }
        }
    }

    @Test(timeout = 300_000)
    fun flaggedCardCarriesReviewShortcuts() {
        // Jit, 9 Dec 2026: pending reviews surface in
        // Threats as actionable cards — Allow once / Always
        // allow / Keep blocked on the card itself.
        val decisions = mutableListOf<DangerAction>()
        val flagged = RenderFixtures.finding(
            context, RenderFixtures.flaggedDanger(), scorePoints = 6,
        )
        setCards(
            listOf(flagged),
            onDestinationDecision = { _, action -> decisions += action },
        )
        rule.onNodeWithTag("threat_card_review_shortcuts", useUnmergedTree = true)
            .performScrollTo()
        rule.settleStable()
        rule.onNodeWithTag("threat_card_review_shortcuts", useUnmergedTree = true)
            .assertIsDisplayed()
        rule.onNodeWithTag("threat_card_allow_once", useUnmergedTree = true).assertIsDisplayed()
        rule.onNodeWithTag("threat_card_allow_always", useUnmergedTree = true).assertIsDisplayed()
        rule.onNodeWithTag("threat_card_keep_blocked", useUnmergedTree = true).assertIsDisplayed()
        rule.onNodeWithTag("threat_card_allow_once", useUnmergedTree = true).performClick()
        rule.settle()
        assertEquals(
            listOf(DangerAction.ALLOW_ONCE_DESTINATION), decisions,
        )
        // Always allow asks first (persisted exception).
        rule.onNodeWithTag("threat_card_allow_always", useUnmergedTree = true).performClick()
        rule.settle()
        assertEquals(1, decisions.size)
        rule.onNodeWithText("Yes, allow").performClick()
        rule.settle()
        assertEquals(
            listOf(
                DangerAction.ALLOW_ONCE_DESTINATION,
                DangerAction.ALLOW_DESTINATION,
            ),
            decisions,
        )
        rule.onNodeWithTag("threat_card_keep_blocked", useUnmergedTree = true).performClick()
        rule.settle()
        assertEquals(DangerAction.BLOCK_DESTINATION, decisions.last())
        rule.captureRender("threat-card-flagged-shortcuts-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun failedRemovalOffersWorkingEscalation() {
        // #14 (Libra class): after a protected app-op removal
        // fails, the card offers Disable app / background
        // data off — system-level actions that work. No raw
        // op text anywhere on the card.
        val decisions = mutableListOf<DangerAction>()
        val finding = findings().first()
        setCards(
            listOf(finding),
            onDestinationDecision = { _, action -> decisions += action },
            showEscalation = true,
        )
        rule.onNodeWithTag("threat_card_escalation", useUnmergedTree = true).performScrollTo()
        rule.settleStable()
        rule.onNodeWithTag("threat_card_escalation", useUnmergedTree = true).assertIsDisplayed()
        rule.onNodeWithTag("threat_card_escalation_disable", useUnmergedTree = true)
            .assertIsDisplayed()
        rule.onNodeWithTag("threat_card_escalation_bgdata", useUnmergedTree = true)
            .assertIsDisplayed()
        val texts = cardTexts(0).joinToString(" ")
        assertFalse(
            "raw op text must never show on the card",
            texts.contains("android:system_alert_window") ||
                texts.contains("after writing"),
        )
        rule.onNodeWithTag("threat_card_escalation_disable", useUnmergedTree = true).performClick()
        rule.settle()
        assertEquals(listOf(DangerAction.DISABLE_APP), decisions)
        rule.onNodeWithTag("threat_card_escalation_bgdata", useUnmergedTree = true).performClick()
        rule.settle()
        assertEquals(DangerAction.RESTRICT_DATA, decisions.last())
        rule.captureRender("threat-card-escalation-halo-light-390")
    }

    @Test(timeout = 300_000)
    fun warningHeaderNeverClipsUnderTabs() {
        // Jit, 9 Dec 2026: "Risky permissions & behavior"
        // clipped under the sticky tab bar. After scrolling
        // the threats into view, the header's top edge must
        // sit at or below the tab bar's bottom edge.
        val state = RenderFixtures.dashboardState(findings())
        setDashboard(state)
        rule.scrollUntilNodeFullyVisible(
            hasText("Risky permissions & behavior"),
        )
        rule.settle()
        val header = rule.onAllNodesWithText(
            "Risky permissions & behavior",
        ).onFirst().fetchSemanticsNode().boundsInRoot
        val tabs = rule.onAllNodes(
            androidx.compose.ui.test.SemanticsMatcher.expectValue(
                androidx.compose.ui.semantics.SemanticsProperties.Role,
                androidx.compose.ui.semantics.Role.Tab,
            ),
        ).fetchSemanticsNodes()
        assertTrue("tab bar present", tabs.isNotEmpty())
        val tabsBottom = tabs.maxOf { it.boundsInRoot.bottom }
        assertTrue(
            "header top ${header.top} must be >= tabs bottom $tabsBottom",
            header.top >= tabsBottom - 1f,
        )
        rule.captureRender("threat-header-inset-halo-light-390")
    }
}
