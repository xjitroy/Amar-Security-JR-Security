package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.platform.IslandStateMachine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Threat-category redesign (Jit, 8 Dec 2026 01:24 + 01:31):
 * MALWARE (database/rule match) vs WARNING (risky permissions/
 * behavior) as the single classification source of truth for
 * grouping, notification routing, island priority and score
 * weighting — plus the honest path-to-100 and non-threat score
 * exclusion. Pure JVM (no Android).
 */
class ThreatCategoryTest {

    private fun app(pkg: String = "com.example.app", system: Boolean = false): AppRef =
        AppRef(pkg, "Example", 10123, system, 1, "com.android.vending", 0, 0, true)

    private fun danger(
        kind: DangerKind,
        id: String,
        severity: DangerSeverity = DangerSeverity.HIGH,
        app: AppRef? = app(),
    ): Danger = Danger(id, app, kind, severity, "t", "r", "e", null)

    private fun malware(id: String = "offline:OFFLINE_MALWARE:com.example.app") =
        danger(DangerKind.OFFLINE_MALWARE, id, DangerSeverity.CRITICAL)

    private fun combo(id: String = "combo-com.example.app", severity: DangerSeverity = DangerSeverity.HIGH) =
        danger(DangerKind.SENSITIVE_COMBO, id, severity)

    // -------------------------------------------------------------------
    // (i) Database/rule matches → MALWARE + extreme alert path
    // -------------------------------------------------------------------

    @Test
    fun hashYaraIndicatorMatchesAreMalware() {
        for ((kind, id) in listOf(
            DangerKind.OFFLINE_MALWARE to "offline:OFFLINE_MALWARE:p", // hash + YARA
            DangerKind.OFFLINE_MALWARE to "offline-p",
            DangerKind.KNOWN_SPYWARE to "offline:KNOWN_SPYWARE:p", // indicator DB
            DangerKind.KNOWN_STALKERWARE to "offline:KNOWN_STALKERWARE:p",
            DangerKind.SIDELOADED_RISK to "threat-p", // local threat-list hash match
        )) {
            assertEquals(
                "$kind/$id",
                ThreatCategory.MALWARE,
                ThreatCategoryClassifier.categoryFor(kind, id, DangerSeverity.HIGH),
            )
        }
        // A MEDIUM YARA rule match is weaker evidence, still MALWARE.
        assertEquals(
            ThreatCategory.MALWARE,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.OFFLINE_MALWARE, "offline-p", DangerSeverity.MEDIUM,
            ),
        )
    }

    @Test
    fun strongFeedMatchIsMalwareWeakFeedHitWarns() {
        assertEquals(
            ThreatCategory.MALWARE,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.NETWORK_THREAT_FEED, "feedmatch-p", DangerSeverity.HIGH,
            ),
        )
        assertEquals(
            ThreatCategory.MALWARE,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.NETWORK_THREAT_FEED, "feedmatch-spy-p", DangerSeverity.CRITICAL,
            ),
        )
        // Weak single-feed hit: not confirmed malware → calm WARNING.
        assertEquals(
            ThreatCategory.WARNING,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.NETWORK_THREAT_FEED, "feedmatch-p", DangerSeverity.MEDIUM,
            ),
        )
    }

    @Test
    fun malwareUsesExtremeAlertPath() {
        val m = malware()
        assertTrue(MalwareAlertPolicy.usesMalwareChannel(m))
        assertTrue(DangerTierMapping.highImportanceFor(m))
        // Heads-up regardless of the standard tier importance.
        assertTrue(
            MalwareAlertPolicy.headsUp(ThreatCategory.MALWARE, standardHighImportance = false),
        )
        // Island-eligible at the highest priority.
        assertTrue(IslandStateMachine.isEligible(m))
        assertEquals(IslandStateMachine.PRIORITY_MALWARE, IslandStateMachine.priorityOf(m))
        assertTrue(
            IslandStateMachine.shouldShow(m, settingEnabled = true, promotedSupported = true),
        )
    }

    @Test
    fun malwareAlwaysHighImportanceEvenAtMediumSeverity() {
        val mediumYara = danger(
            DangerKind.OFFLINE_MALWARE, "offline-p", DangerSeverity.MEDIUM,
        )
        assertEquals(ThreatCategory.MALWARE, ThreatCategoryClassifier.categoryFor(mediumYara))
        assertTrue(DangerTierMapping.highImportanceFor(mediumYara))
    }

    // -------------------------------------------------------------------
    // (ii) Permission/behavior risks → WARNING path (calm)
    // -------------------------------------------------------------------

    @Test
    fun permissionAndBehaviorRisksAreWarnings() {
        for ((kind, id) in listOf(
            DangerKind.SENSITIVE_COMBO to "combo-p",
            DangerKind.DEVICE_ADMIN_ACTIVE to "device-admin-p",
            DangerKind.ACCESSIBILITY_ACTIVE to "accessibility-p",
            DangerKind.EXCESS_NOTIFICATIONS to "notif-p",
            DangerKind.EXCESS_BG_DATA to "bgdata-p",
            DangerKind.EXCESS_BG_BATTERY to "bgbattery-p",
            DangerKind.BEHAVIOR_ANOMALY to "behavior-bg-upload-heavy-p",
            DangerKind.HIDDEN_APP to "hidden-p",
            DangerKind.FLAGGED_COUNTRY to "flagged-p",
            DangerKind.SIDELOADED_RISK to "certdrift-p",
            DangerKind.SIDELOADED_RISK to "sideload-p",
            DangerKind.NETWORK_THREAT_FEED to "doh-p",
            DangerKind.NETWORK_THREAT_FEED to "banking-p",
            DangerKind.NETWORK_THREAT_FEED to "raredest-p",
            DangerKind.DEVICE_POSTURE to "posture-adb",
            DangerKind.DEVICE_POSTURE to "vpn-wrong-country",
        )) {
            assertEquals(
                "$kind/$id",
                ThreatCategory.WARNING,
                ThreatCategoryClassifier.categoryFor(kind, id, DangerSeverity.HIGH),
            )
        }
        // Severity alone never promotes a risk to malware.
        assertEquals(
            ThreatCategory.WARNING,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.FLAGGED_COUNTRY, "flagged-p", DangerSeverity.CRITICAL,
            ),
        )
        assertEquals(
            ThreatCategory.WARNING,
            ThreatCategoryClassifier.categoryFor(
                DangerKind.SENSITIVE_COMBO, "combo-p", DangerSeverity.CRITICAL,
            ),
        )
    }

    @Test
    fun warningUsesStandardPathNotMalwareChannel() {
        val c = combo()
        assertFalse(MalwareAlertPolicy.usesMalwareChannel(c))
        // HIGH sensitive combo keeps its calm WARNING tier at default importance.
        assertEquals(AlertTier.WARNING, DangerTierMapping.tierFor(c))
        assertFalse(DangerTierMapping.highImportanceFor(c))
        assertFalse(
            MalwareAlertPolicy.headsUp(ThreatCategory.WARNING, standardHighImportance = false),
        )
        // Routine warnings never reach the island.
        assertFalse(IslandStateMachine.isEligible(c))
    }

    @Test
    fun deviceAdminUserAppIsWarningNotMalware() {
        val admin = danger(DangerKind.DEVICE_ADMIN_ACTIVE, "device-admin-p")
        assertEquals(ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(admin))
        assertFalse(MalwareAlertPolicy.usesMalwareChannel(admin))
        // Still a Security-tier standard alert (existing tiers stand).
        assertEquals(AlertTier.SECURITY, DangerTierMapping.tierFor(admin))
        assertTrue(DangerTierMapping.highImportanceFor(admin))
    }

    // -------------------------------------------------------------------
    // (iii) Toggles off → no sound/vibration, heads-up + island still fire
    // -------------------------------------------------------------------

    @Test
    fun toggleVariantsRouteSoundAndVibration() {
        assertEquals(
            MalwareChannelVariant.SOUND_AND_VIBRATION,
            MalwareAlertPolicy.variantFor(MalwareAlertPrefs(true, true)),
        )
        assertEquals(
            MalwareChannelVariant.SOUND_ONLY,
            MalwareAlertPolicy.variantFor(MalwareAlertPrefs(true, false)),
        )
        assertEquals(
            MalwareChannelVariant.VIBRATION_ONLY,
            MalwareAlertPolicy.variantFor(MalwareAlertPrefs(false, true)),
        )
        assertEquals(
            MalwareChannelVariant.SILENT,
            MalwareAlertPolicy.variantFor(MalwareAlertPrefs(false, false)),
        )
        // Defaults are both ON.
        assertEquals(
            MalwareChannelVariant.SOUND_AND_VIBRATION,
            MalwareAlertPolicy.variantFor(MalwareAlertPrefs.DEFAULT),
        )
    }

    @Test
    fun togglesOffKeepHeadsUpAndIsland() {
        val m = malware()
        // Channel variant changes; routing + heads-up + island do not.
        for (prefs in listOf(
            MalwareAlertPrefs(true, true),
            MalwareAlertPrefs(true, false),
            MalwareAlertPrefs(false, true),
            MalwareAlertPrefs(false, false),
        )) {
            assertTrue(MalwareAlertPolicy.usesMalwareChannel(m))
            assertTrue(
                MalwareAlertPolicy.headsUp(
                    ThreatCategory.MALWARE, standardHighImportance = false,
                ),
            )
            assertTrue(
                IslandStateMachine.shouldShow(
                    m, settingEnabled = true, promotedSupported = true,
                ),
            )
            // Every variant is a distinct channel (all high-importance).
            MalwareAlertPolicy.variantFor(prefs)
        }
        assertEquals(
            4,
            listOf(
                MalwareAlertPrefs(true, true),
                MalwareAlertPrefs(true, false),
                MalwareAlertPrefs(false, true),
                MalwareAlertPrefs(false, false),
            ).map { MalwareAlertPolicy.variantFor(it) }.distinct().size,
        )
    }

    @Test
    fun malwareIslandPreemptsWarningIsland() {
        val warningCritical = danger(
            DangerKind.FLAGGED_COUNTRY, "flagged-p", DangerSeverity.CRITICAL,
        )
        val showingWarning = IslandStateMachine.onShow(
            IslandStateMachine.State.Idle, warningCritical, nowMs = 1_000L,
        )
        assertTrue(showingWarning is IslandStateMachine.State.Showing)
        // Malware preempts the showing warning island.
        val showingMalware = IslandStateMachine.onShow(showingWarning, malware(), nowMs = 2_000L)
        assertEquals(
            IslandStateMachine.State.Showing(
                "offline:OFFLINE_MALWARE:com.example.app", 12_000L,
                IslandStateMachine.PRIORITY_MALWARE,
            ),
            showingMalware,
        )
        // A warning never preempts a showing malware island.
        assertEquals(
            showingMalware,
            IslandStateMachine.onShow(showingMalware, warningCritical, nowMs = 3_000L),
        )
    }

    // -------------------------------------------------------------------
    // Grouping: malware top group, warnings below
    // -------------------------------------------------------------------

    @Test
    fun groupingPutsMalwareFirstSortedBySeverity() {
        val groups = ThreatCategoryClassifier.group(
            listOf(
                combo("combo-a", DangerSeverity.MEDIUM),
                malware("offline:OFFLINE_MALWARE:com.example.app"),
                danger(DangerKind.KNOWN_SPYWARE, "offline:KNOWN_SPYWARE:p", DangerSeverity.HIGH),
                combo("combo-b", DangerSeverity.CRITICAL),
            ),
        )
        assertEquals(2, groups.malware.size)
        assertEquals(2, groups.warnings.size)
        // CRITICAL malware sorts before HIGH spyware; CRITICAL combo first warning.
        assertEquals("offline:OFFLINE_MALWARE:com.example.app", groups.malware[0].id)
        assertEquals("combo-b", groups.warnings[0].id)
        assertFalse(groups.isEmpty)
        assertTrue(ThreatCategoryClassifier.group(emptyList()).isEmpty)
    }

    @Test
    fun summaryUsesMalwareChannelOnlyWithMalware() {
        assertTrue(MalwareAlertPolicy.summaryUsesMalwareChannel(listOf(combo(), malware())))
        assertFalse(MalwareAlertPolicy.summaryUsesMalwareChannel(listOf(combo())))
        assertFalse(MalwareAlertPolicy.summaryUsesMalwareChannel(emptyList()))
    }

    // -------------------------------------------------------------------
    // (v) Score weights per category + path to 100
    // -------------------------------------------------------------------

    @Test
    fun singleMalwarePullsScoreDownHard() {
        assertEquals(40, ScoreEngine.score(listOf(malware())))
        assertTrue(ScoreEngine.score(listOf(malware())) <= 40)
        assertEquals(60, ScoreEngine.breakdown(listOf(malware())).malwareDeduction)
    }

    @Test
    fun additionalMalwareDeductsFurther() {
        val two = listOf(
            malware("offline:OFFLINE_MALWARE:a"),
            danger(DangerKind.KNOWN_SPYWARE, "offline:KNOWN_SPYWARE:b", DangerSeverity.CRITICAL),
        )
        assertEquals(75, ScoreEngine.deduction(two))
        assertEquals(25, ScoreEngine.score(two))
    }

    @Test
    fun permissionRisksAloneStayModerate() {
        // One HIGH combo: −8.
        assertEquals(92, ScoreEngine.score(listOf(combo())))
        // Many warnings: subtotal capped at 40 → score never below 60.
        val many = List(10) { combo("combo-$it", DangerSeverity.CRITICAL) }
        assertEquals(40, ScoreEngine.breakdown(many).warningDeduction)
        assertEquals(60, ScoreEngine.score(many))
        assertTrue(ScoreEngine.score(many) >= 60)
    }

    @Test
    fun malwarePlusWarningsCombine() {
        val dangers = listOf(malware(), combo())
        val breakdown = ScoreEngine.breakdown(dangers)
        assertEquals(60, breakdown.malwareDeduction)
        assertEquals(8, breakdown.warningDeduction)
        assertEquals(68, breakdown.totalDeduction)
        assertEquals(32, breakdown.score)
        assertEquals(1, breakdown.malwareCount)
        assertEquals(1, breakdown.warningCount)
    }

    @Test
    fun scoreFloorsAtOneWithMalware() {
        val many = List(5) { malware("offline:OFFLINE_MALWARE:m$it") }
        assertEquals(99, ScoreEngine.deduction(many))
        assertEquals(1, ScoreEngine.score(many))
    }

    @Test
    fun marginalDeductionsAreLeaveOneOut() {
        val dangers = listOf(malware(), combo())
        val marginals = ScoreEngine.marginalDeductions(dangers)
        // Fixing the malware now restores 60; fixing the combo restores 8.
        assertEquals(60, marginals["offline:OFFLINE_MALWARE:com.example.app"])
        assertEquals(8, marginals["combo-com.example.app"])
        // Two malware: each marginal is 15 (the other keeps the −60).
        val two = listOf(malware("m1"), malware("m2"))
        val twoMarginals = ScoreEngine.marginalDeductions(two)
        assertEquals(15, twoMarginals["m1"])
        assertEquals(15, twoMarginals["m2"])
        // Warnings beyond the cap: marginal 0 until below the cap.
        val capped = List(5) { combo("c$it", DangerSeverity.CRITICAL) } // raw 60, cap 40
        assertEquals(0, ScoreEngine.marginalDeductions(capped)["c0"])
    }

    @Test
    fun pathToFullWithOnlyFixableReaches100() {
        val path = ScoreEngine.pathToFull(listOf(malware(), combo()), shizukuChangeable = false)
        assertEquals(32, path.currentScore)
        assertEquals(100, path.reachableScore)
        assertEquals(2, path.fixableCount)
        assertEquals(0, path.unfixableCount)
        assertTrue(path.reachesFull)
        assertEquals(68, path.fixablePoints)
    }

    @Test
    fun pathToFullStatesHonestMaximumForOldPatch() {
        val patch = danger(
            DangerKind.DEVICE_POSTURE, "posture-patch", DangerSeverity.MEDIUM, app = null,
        )
        val path = ScoreEngine.pathToFull(listOf(patch, combo()), shizukuChangeable = false)
        // Patch −4 (MEDIUM warning) is unfixable; combo −8 fixable.
        assertEquals(88, path.currentScore)
        assertEquals(96, path.reachableScore)
        assertEquals(1, path.fixableCount)
        assertEquals(1, path.unfixableCount)
        assertEquals(setOf(UnfixableReason.SYSTEM_UPDATE), path.unfixableReasons)
        assertFalse(path.reachesFull)
    }

    @Test
    fun systemMalwareUnfixableWithoutShizukuFixableWith() {
        val sysMalware = danger(
            DangerKind.OFFLINE_MALWARE, "offline:OFFLINE_MALWARE:sys",
            DangerSeverity.CRITICAL, app = app("com.sys", system = true),
        )
        val noShizuku = ScoreEngine.pathToFull(listOf(sysMalware), shizukuChangeable = false)
        assertEquals(40, noShizuku.currentScore)
        assertEquals(40, noShizuku.reachableScore)
        assertEquals(0, noShizuku.fixableCount)
        assertEquals(
            setOf(UnfixableReason.SYSTEM_APP_CANNOT_REMOVE),
            noShizuku.unfixableReasons,
        )
        val withShizuku = ScoreEngine.pathToFull(listOf(sysMalware), shizukuChangeable = true)
        assertEquals(100, withShizuku.reachableScore)
        assertEquals(1, withShizuku.fixableCount)
    }

    @Test
    fun testKeysBuildIsUnfixable() {
        val testKeys = danger(
            DangerKind.DEVICE_POSTURE, "posture-testkeys", DangerSeverity.HIGH, app = null,
        )
        val fixability = ScoreFixability.fixabilityOf(testKeys, shizukuChangeable = false)
        assertFalse(fixability.fixable)
        assertEquals(UnfixableReason.DIFFERENT_BUILD, fixability.reason)
    }

    @Test
    fun databaseFailureWarningIsModerateAndFixable() {
        // A protection-database failure surfaces as a plain posture
        // warning: moderate deduction, fixable by retrying the update.
        val dbFailure = danger(
            DangerKind.DEVICE_POSTURE, "posture-db-failure", DangerSeverity.HIGH, app = null,
        )
        assertEquals(ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(dbFailure))
        assertEquals(92, ScoreEngine.score(listOf(dbFailure)))
        assertTrue(ScoreFixability.fixabilityOf(dbFailure, shizukuChangeable = false).fixable)
        val path = ScoreEngine.pathToFull(listOf(dbFailure), shizukuChangeable = false)
        assertEquals(100, path.reachableScore)
        assertEquals(1, path.fixableCount)
    }

    // -------------------------------------------------------------------
    // Non-threat exclusion: never counts; mark restores, unmark re-applies
    // -------------------------------------------------------------------

    @Test
    fun nonThreatMarkExcludesFromScoreAndRestoresOnMark() {
        val c = combo()
        val withDanger = ScoreEngine.score(listOf(c, malware()))
        assertEquals(32, withDanger)
        // Mark the combo non-threat (hash-bound): the scan pipeline
        // filters suppressed dangers before scoring.
        val mark = NonThreatLogic.markFrom(c, apkSha256 = "hash1", nowMs = 1_000L)!!
        val marks = listOf(mark)
        assertTrue(NonThreatLogic.isSuppressed(c, marks, currentHash = "hash1"))
        val visible = listOf(c, malware()).filterNot {
            NonThreatLogic.isSuppressed(it, marks, currentHash = "hash1")
        }
        // Points restored immediately: only the malware deducts.
        assertEquals(40, ScoreEngine.score(visible))
        // App updated (hash changed) → mark no longer suppresses.
        assertFalse(NonThreatLogic.isSuppressed(c, marks, currentHash = "hash2"))
        // Unmark → danger returns on rescan → deduction re-applies.
        val unmarked = NonThreatLogic.removeMark(marks, c.app!!.packageName, c.id)
        assertTrue(unmarked.isEmpty())
        assertFalse(NonThreatLogic.isSuppressed(c, unmarked, currentHash = "hash1"))
        assertEquals(withDanger, ScoreEngine.score(listOf(c, malware())))
    }

    @Test
    fun markedMalwareNeverCountsInScore() {
        val m = malware()
        val mark = NonThreatLogic.markFrom(m, apkSha256 = "hash1", nowMs = 1_000L)!!
        val visible = listOf(m).filterNot {
            NonThreatLogic.isSuppressed(it, listOf(mark), currentHash = "hash1")
        }
        assertEquals(100, ScoreEngine.score(visible))
    }

    // -------------------------------------------------------------------
    // Notification content: malware title + category routing fields
    // -------------------------------------------------------------------

    private fun strings(): ThreatStrings = ThreatStrings(
        threatDetectedTitle = "⚠ Threat Detected",
        securityAlertTitle = "⚠ Security Alert",
        warningTitle = "⚠ Warning",
        malwareTitle = "⛔ Malware detected",
        malwareSummaryTitle = "⛔ %1\$d threats — malware found",
        suspiciousAppHeadline = "Suspicious application detected",
        deviceIssueHeadline = "Device security issue detected",
        appLine = "App: %1\$s",
        deviceLine = "Device",
        detectionLine = "Detection: %1\$s",
        evidenceLine = "Evidence: %1\$s",
        actionLine = "Action recommended: %1\$s",
        reviewImmediately = "Review immediately",
        reviewSoon = "Review when you can",
        checkInApp = "Check in Amar Security",
        reviewThreatAction = "Review Threat",
        appDetailsAction = "App Details",
        summaryTitle = "⚠ %1\$d new threats detected",
        summaryLine = "%1\$s — %2\$s",
        channelHighName = "Threat alerts",
        channelDefaultName = "Security notices",
        channelDescription = "desc",
        detectionByKind = mapOf(
            DangerKind.OFFLINE_MALWARE to "Known malware fingerprint or pattern match",
            DangerKind.SENSITIVE_COMBO to "Dangerous permission combination",
        ),
    )

    @Test
    fun malwareContentUsesExtremeTitleAndCategory() {
        val content = ThreatNotificationContentBuilder.build(malware(), strings())
        assertEquals("⛔ Malware detected", content.title)
        assertEquals(ThreatCategory.MALWARE, content.category)
        assertTrue(content.highImportance)
        assertEquals("Review immediately", content.recommendedAction)
    }

    @Test
    fun warningContentStaysCalm() {
        val content = ThreatNotificationContentBuilder.build(combo(), strings())
        assertEquals("⚠ Warning", content.title)
        assertEquals(ThreatCategory.WARNING, content.category)
        assertFalse(content.highImportance)
    }

    @Test
    fun summaryTitleUsesMalwareVariantOnlyWithMalware() {
        assertEquals(
            "⛔ 2 threats — malware found",
            ThreatNotificationContentBuilder.summaryTitleFor(
                listOf(malware(), combo()), strings(),
            ),
        )
        assertEquals(
            "⚠ 1 new threats detected",
            ThreatNotificationContentBuilder.summaryTitleFor(listOf(combo()), strings()),
        )
    }

    @Test
    fun malwareImpliesThreatTier() {
        // Category/tier consistency: every MALWARE danger is THREAT-tier.
        for (d in listOf(
            malware(),
            danger(DangerKind.KNOWN_SPYWARE, "offline:KNOWN_SPYWARE:p", DangerSeverity.HIGH),
            danger(DangerKind.NETWORK_THREAT_FEED, "feedmatch-p", DangerSeverity.HIGH),
            danger(DangerKind.SIDELOADED_RISK, "threat-p", DangerSeverity.HIGH),
        )) {
            assertEquals(ThreatCategory.MALWARE, ThreatCategoryClassifier.categoryFor(d))
            assertEquals(AlertTier.THREAT, DangerTierMapping.tierFor(d))
        }
    }
}
