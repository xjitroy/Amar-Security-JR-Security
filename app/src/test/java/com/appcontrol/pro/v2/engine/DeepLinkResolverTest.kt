package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Deep-link + history-tap resolution (v2.1.3, Worker B — Jit
 * 8 Dec 2026 07:31): tapping a history entry, a threat
 * notification or the island must always land on that danger's
 * details — live when present, recorded (with resolved state)
 * when not, and never on a blank screen.
 */
class DeepLinkResolverTest {

    private fun entry(
        id: String = "offline:OFFLINE_MALWARE:com.example.bad",
        outcome: DangerOutcome = DangerOutcome.ACTIVE,
        packageName: String? = "com.example.bad",
        resolvedMs: Long? = null,
    ): DangerHistoryEntry = DangerHistoryEntry(
        id = id,
        kind = DangerKind.OFFLINE_MALWARE,
        severity = DangerSeverity.CRITICAL,
        packageName = packageName,
        appName = "Bad App",
        isSystemApp = false,
        title = "Known malware found",
        reason = "reason",
        evidence = "ESET hash: Trojan.Android.Agent; APK SHA-256 abc123",
        destinationHost = null,
        destinationIp = null,
        firstSeenMs = 1_000,
        lastSeenMs = 2_000,
        outcome = outcome,
        resolvedMs = resolvedMs,
    )

    private fun resolve(
        dangerId: String,
        liveIds: Set<String> = emptySet(),
        reportIds: Set<String> = emptySet(),
        historyEntry: DangerHistoryEntry? = null,
        rescanAlreadyTried: Boolean = false,
    ): DangerDeepLinkResolver.Resolution = DangerDeepLinkResolver.resolve(
        dangerId, liveIds, reportIds, historyEntry, rescanAlreadyTried,
    )

    // -----------------------------------------------------------------------
    // Resolver: where a tap lands
    // -----------------------------------------------------------------------

    @Test
    fun liveDangerOpensLiveDetails() {
        val resolution = resolve("danger-1", liveIds = setOf("danger-1", "danger-2"))
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenLive("danger-1"),
            resolution,
        )
    }

    @Test
    fun dangerInLatestReportOpensLiveDetails() {
        // Cold start from a notification: no live state yet, but
        // the persisted report carries the danger.
        val resolution = resolve("danger-1", reportIds = setOf("danger-1"))
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenLive("danger-1"),
            resolution,
        )
    }

    @Test
    fun correctDangerOpensAmongMany() {
        val live = setOf("danger-1", "danger-2", "danger-3")
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenLive("danger-2"),
            resolve("danger-2", liveIds = live),
        )
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenLive("danger-3"),
            resolve("danger-3", liveIds = live),
        )
    }

    @Test
    fun resolvedDangerOpensRecordedDetailsNotBlank() {
        // Danger resolved between notification and tap: recorded
        // details with the resolved state, never a blank screen.
        val solved = entry(outcome = DangerOutcome.SOLVED, resolvedMs = 3_000)
        val resolution = resolve(solved.id, historyEntry = solved)
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenRecorded(solved),
            resolution,
        )
    }

    @Test
    fun activeHistoryOnlyDangerOpensRecordedDetails() {
        val active = entry(outcome = DangerOutcome.ACTIVE)
        val resolution = resolve(active.id, historyEntry = active)
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenRecorded(active),
            resolution,
        )
    }

    @Test
    fun unknownDangerRescansOnceThenFallsBackToHistory() {
        // Stale id (history pruned / app gone): one rescan…
        assertEquals(
            DangerDeepLinkResolver.Resolution.RescanThenResolve("danger-x"),
            resolve("danger-x"),
        )
        // …and if still unknown, Threat History — never blank.
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenHistoryFallback("danger-x"),
            resolve("danger-x", rescanAlreadyTried = true),
        )
    }

    @Test
    fun rescanFindingTheDangerOpensLiveDetails() {
        // After the rescan the danger is live: live details win
        // even over a history entry.
        val active = entry()
        assertEquals(
            DangerDeepLinkResolver.Resolution.OpenLive(active.id),
            resolve(
                active.id,
                liveIds = setOf(active.id),
                historyEntry = active,
                rescanAlreadyTried = true,
            ),
        )
    }

    // -----------------------------------------------------------------------
    // History detail presentation: recorded evidence + honest actions
    // -----------------------------------------------------------------------

    @Test
    fun livePresentAlwaysUsesLiveFinding() {
        val presentation = HistoryDetailPolicy.present(
            entry = entry(outcome = DangerOutcome.SOLVED, resolvedMs = 3_000),
            livePresent = true,
            appInstalled = true,
        )
        assertTrue(presentation.useLiveFinding)
        assertTrue(presentation.showLiveActions)
        assertEquals(HistoryDetailPolicy.OutcomeLine.NONE, presentation.outcomeLine)
        assertFalse(presentation.appGone)
    }

    @Test
    fun resolvedDetectionShowsResolvedStateWithoutLiveActions() {
        val presentation = HistoryDetailPolicy.present(
            entry = entry(outcome = DangerOutcome.SOLVED, resolvedMs = 3_000),
            livePresent = false,
            appInstalled = true,
        )
        assertFalse(presentation.useLiveFinding)
        assertFalse(presentation.showLiveActions)
        assertEquals(HistoryDetailPolicy.OutcomeLine.RESOLVED, presentation.outcomeLine)
        assertFalse(presentation.appGone)
    }

    @Test
    fun ignoredAndNonThreatShowTheirOutcomeWithoutActions() {
        val ignored = HistoryDetailPolicy.present(
            entry(outcome = DangerOutcome.IGNORED),
            livePresent = false,
            appInstalled = true,
        )
        assertEquals(HistoryDetailPolicy.OutcomeLine.IGNORED, ignored.outcomeLine)
        assertFalse(ignored.showLiveActions)

        val nonThreat = HistoryDetailPolicy.present(
            entry(outcome = DangerOutcome.NON_THREAT),
            livePresent = false,
            appInstalled = true,
        )
        assertEquals(HistoryDetailPolicy.OutcomeLine.NON_THREAT, nonThreat.outcomeLine)
        assertFalse(nonThreat.showLiveActions)
    }

    @Test
    fun activeRecordedDetectionKeepsActionsWhileAppInstalled() {
        val presentation = HistoryDetailPolicy.present(
            entry = entry(outcome = DangerOutcome.ACTIVE),
            livePresent = false,
            appInstalled = true,
        )
        assertFalse(presentation.useLiveFinding)
        assertTrue(presentation.showLiveActions)
        assertEquals(
            HistoryDetailPolicy.OutcomeLine.RECORDED_ACTIVE,
            presentation.outcomeLine,
        )
        assertFalse(presentation.appGone)
    }

    @Test
    fun uninstalledAppSaysSoAndDropsActions() {
        val presentation = HistoryDetailPolicy.present(
            entry = entry(outcome = DangerOutcome.ACTIVE),
            livePresent = false,
            appInstalled = false,
        )
        assertTrue(presentation.appGone)
        assertFalse(presentation.showLiveActions)
        // The outcome line still shows (recorded evidence stays).
        assertEquals(
            HistoryDetailPolicy.OutcomeLine.RECORDED_ACTIVE,
            presentation.outcomeLine,
        )
    }

    @Test
    fun deviceDangerIsNeverAppGone() {
        val presentation = HistoryDetailPolicy.present(
            entry = entry(packageName = null, outcome = DangerOutcome.ACTIVE),
            livePresent = false,
            appInstalled = false,
        )
        assertFalse(presentation.appGone)
        assertTrue(presentation.showLiveActions)
    }

    @Test
    fun historyEntryRebuildsRecordedEvidenceForDetails() {
        // The recorded details sheet shows the ORIGINAL evidence.
        val solved = entry(outcome = DangerOutcome.SOLVED, resolvedMs = 3_000)
        val danger = solved.toDanger()
        assertEquals(solved.id, danger.id)
        assertEquals("ESET hash: Trojan.Android.Agent; APK SHA-256 abc123", danger.evidence)
        assertEquals("com.example.bad", danger.app?.packageName)
    }
}
