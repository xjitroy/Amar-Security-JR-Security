package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Live Monitoring Island engine tests (v2.1.4 Worker K) against
 * hidden_files/v2/live-island-spec.md §4–§6: sequential live
 * line, 10 s warning window + persistent danger badge,
 * resolve-by-decision, throttling, idle.
 */
class LiveIslandEngineTest {

    private fun obs(
        country: String?,
        ip: String,
        host: String? = null,
        verdict: LiveVerdict = LiveVerdict.NORMAL,
        atMs: Long = 0L,
        app: String? = "Chrome",
    ): DestObservation = DestObservation(
        destKey = liveDestKey(host, ip),
        host = host,
        ip = ip,
        countryCode = country,
        appLabel = app,
        packageName = "com.android.chrome",
        verdict = verdict,
        protocol = "TCP",
        txBytes = 100L,
        rxBytes = 200L,
        firstSeenMs = atMs,
        lastSeenMs = atMs,
    )

    private fun running(): LiveIslandEngine {
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        engine.confirmRendered(0L)
        return engine
    }

    private fun live(engine: LiveIslandEngine, nowMs: Long): LiveIslandUiState.Live =
        engine.currentState(nowMs) as LiveIslandUiState.Live

    // -- Verdicts ---------------------------------------------------------------

    @Test
    fun verdictMappingHonest() {
        assertEquals(
            LiveVerdict.NORMAL,
            LiveIslandVerdict.of(false, false, DestinationDecision.NONE),
        )
        assertEquals(
            LiveVerdict.RISKY_BLOCKED,
            LiveIslandVerdict.of(true, true, DestinationDecision.NONE),
        )
        assertEquals(
            LiveVerdict.RISKY_UNBLOCKED,
            LiveIslandVerdict.of(true, false, DestinationDecision.NONE),
        )
        assertEquals(
            LiveVerdict.USER_ALLOWED,
            LiveIslandVerdict.of(true, false, DestinationDecision.ALLOW),
        )
        assertEquals(
            LiveVerdict.NORMAL,
            LiveIslandVerdict.of(false, false, DestinationDecision.ALLOW),
        )
        assertEquals(
            LiveVerdict.USER_BLOCKED,
            LiveIslandVerdict.of(true, true, DestinationDecision.BLOCK),
        )
        assertEquals(
            LiveVerdict.USER_BLOCKED,
            LiveIslandVerdict.of(false, true, DestinationDecision.NONE),
        )
    }

    @Test
    fun verdictMappingFlaggedBlocked() {
        // Packet-time flagged-country block (Jit, 9 Dec 2026):
        // blocked, not a threat, no user decision yet.
        assertEquals(
            LiveVerdict.FLAGGED_BLOCKED,
            LiveIslandVerdict.of(false, true, DestinationDecision.NONE, flaggedBlocked = true),
        )
        // Threat outranks the country block.
        assertEquals(
            LiveVerdict.RISKY_BLOCKED,
            LiveIslandVerdict.of(true, true, DestinationDecision.NONE, flaggedBlocked = true),
        )
        // A user allow (Allow Once / Always Allow) overrides:
        // the destination passes and reads normal (no threat).
        assertEquals(
            LiveVerdict.NORMAL,
            LiveIslandVerdict.of(false, true, DestinationDecision.ALLOW, flaggedBlocked = true),
        )
        // Monitor mode: flagged but not blocked stays normal.
        assertEquals(
            LiveVerdict.NORMAL,
            LiveIslandVerdict.of(false, false, DestinationDecision.NONE, flaggedBlocked = true),
        )
    }

    @Test
    fun flaggedCountryBlocksUntilDecidedThenBlocksAgain() {
        val engine = running()
        // Flagged-country connection arrives blocked at packet
        // time: warning entry, blocked, decision offered.
        engine.onObservations(
            listOf(obs("RU", "37.9.64.225", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        val warning = engine.currentState(0L) as LiveIslandUiState.Warning
        val entry = warning.entry as LiveIslandEntry.Danger
        assertEquals(LiveDangerFlavor.FLAGGED_COUNTRY, entry.flavor)
        assertTrue("flagged entry is blocked", entry.blocked)
        assertEquals(1, engine.unresolvedCount)

        // Allow Once: entry resolves, transient shows.
        val allowed = engine.onAllowOnce("|37.9.64.225", 1_000L)
        assertTrue(allowed.state is LiveIslandUiState.AllowedTransient)
        assertEquals(0, engine.unresolvedCount)

        // The next flagged-country destination blocks again.
        engine.onObservations(
            listOf(obs("RU", "213.180.204.36", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 5_000L)),
            blockedCount = 2, nowMs = 5_000L,
        )
        val warning2 = engine.currentState(5_000L) as LiveIslandUiState.Warning
        assertTrue((warning2.entry as LiveIslandEntry.Danger).blocked)
        assertEquals(1, engine.unresolvedCount)

        // Keep Blocked: resolves; the destination then reads as
        // blocked-by-you, no fresh warning.
        engine.onKeepBlocked("|213.180.204.36", 6_000L)
        assertEquals(0, engine.unresolvedCount)
        engine.onObservations(
            listOf(obs("RU", "213.180.204.36", verdict = LiveVerdict.USER_BLOCKED, atMs = 7_000L)),
            blockedCount = 3, nowMs = 7_000L,
        )
        // Display rotation steps to the kept-blocked
        // destination; it reads blocked-by-you, no warning.
        engine.onTimer(20_000L)
        val live = engine.currentState(20_000L) as LiveIslandUiState.Live
        assertEquals("|213.180.204.36", live.displayed?.destKey)
        assertEquals(LiveVerdict.USER_BLOCKED, live.displayed?.verdict)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun allowOnceReleasesOnlyThatConnectionBadgeAdvances() {
        val engine = running()
        // Two flagged-country destinations blocked at once.
        engine.onObservations(
            listOf(
                obs("RU", "37.9.64.225", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L),
                obs("CN", "223.5.5.5", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L),
            ),
            blockedCount = 2, nowMs = 0L,
        )
        assertEquals(2, engine.unresolvedCount)
        // Decide the first: only it resolves; the badge count
        // drops and the top entry advances to the second
        // (decision-list behavior, Jit 9 Dec 2026).
        engine.onAllowOnce("|37.9.64.225", 1_000L)
        assertEquals(1, engine.unresolvedCount)
        // The remaining blocked item is a Threat awaiting its
        // decision: no Review badge, top actionable advances.
        assertEquals(1, engine.threatCount)
        assertEquals(0, engine.reviewCount)
        assertEquals(
            "danger:flagged-live-|223.5.5.5",
            engine.topActionableEntry()?.key,
        )
        // The second stays blocked until its own decision.
        val second = engine.entryByKey("danger:flagged-live-|223.5.5.5")
            as LiveIslandEntry.Danger
        assertTrue(second.blocked)
        engine.onKeepBlocked("|223.5.5.5", 21_000L)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun flaggedSyntheticTransfersToPipelineDanger() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "37.9.64.225", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        assertEquals(1, engine.unresolvedCount)
        // The danger pipeline reports the same destination: one
        // entry, now the real danger (no double count).
        engine.onDanger(
            LiveDangerEvent(
                dangerId = "flagged-com.android.chrome",
                kind = DangerKind.FLAGGED_COUNTRY,
                category = ThreatCategory.WARNING,
                packageName = "com.android.chrome",
                appLabel = "Chrome",
                destKey = liveDestKey(null, "37.9.64.225"),
                host = null,
                ip = "37.9.64.225",
                countryCode = "RU",
                atMs = 1_000L,
            ),
            nowMs = 1_000L,
        )
        assertEquals(1, engine.unresolvedCount)
        val entry = engine.entryByKey("danger:flagged-com.android.chrome")
            as LiveIslandEntry.Danger
        assertTrue("pipeline entry keeps the blocked state", entry.blocked)
        assertEquals(null, engine.entryByKey("danger:flagged-live-|37.9.64.225"))
    }

    @Test
    fun scanAndNetworkCountsStaySeparate() {
        // #12 (Jit, 9 Dec 2026): the ⚠ badge counts pending
        // network reviews only; scan threats carry their own
        // shield count synced from the report. Install-scan
        // findings never inflate the network badge.
        val engine = running()
        // One pending network review.
        engine.onObservations(
            listOf(obs("RU", "37.9.64.225", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        // Twelve active scan threats synced from the report.
        engine.onScanThreatsSynced((1..12).map { "combo-app$it" }.toSet(), 500L)
        assertEquals(12, engine.scanThreatCount)
        assertEquals(1, engine.unresolvedCount)
        val warning = engine.currentState(500L) as LiveIslandUiState.Warning
        assertEquals(12, warning.scanThreatCount)
        assertEquals(1, warning.totalEntries)
        // After the warning window the live badge still counts
        // only the network review, with the shield beside it.
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", verdict = LiveVerdict.NORMAL, atMs = 20_000L)),
            blockedCount = 1, nowMs = 20_000L,
        )
        val live = live(engine, 20_000L)
        // Blocked flagged item = Threat (no ⚠ badge); the
        // shield count stays separate (Jit, 9 Dec 2026).
        assertNull(live.badge)
        assertEquals(1, engine.threatCount)
        assertEquals(12, live.scanThreatCount)
        // Resolving the review clears the network badge; the
        // shield count is untouched until the report syncs.
        engine.onKeepBlocked("|37.9.64.225", 21_000L)
        assertEquals(0, engine.unresolvedCount)
        assertEquals(12, engine.scanThreatCount)
        engine.onScanThreatsSynced(emptySet(), 22_000L)
        assertEquals(0, engine.scanThreatCount)
    }

    // -- Live line ----------------------------------------------------------------

    @Test
    fun placeholderUntilFirstDestination() {
        val engine = running()
        val state = live(engine, 0L)
        assertNull(state.displayed)
        assertNull(state.badge)
        assertFalse(state.idle)
    }

    @Test
    fun destinationsStepSequentially() {
        // v2.1.6 latest-wins: destinations arriving in separate
        // batches display in order, one pace apart; a single
        // batch converges to its newest destination.
        val engine = running()
        val first = engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        assertEquals(
            "142.250.1.2",
            (first.state as LiveIslandUiState.Live).displayed?.ip,
        )
        engine.confirmRendered(1_000L)
        engine.onObservations(
            listOf(obs("IN", "203.0.113.9", host = "reels-cdn.example", atMs = 2_000L, app = "Instagram")),
            blockedCount = 0, nowMs = 2_000L,
        )
        engine.confirmRendered(2_000L)
        val step1 = engine.onTimer(2_000L)
        assertEquals(
            "203.0.113.9",
            (step1.state as LiveIslandUiState.Live).displayed?.ip,
        )
        engine.confirmRendered(2_000L)
        engine.onObservations(
            listOf(obs("DE", "198.51.100.7", atMs = 3_000L, app = "Maps")),
            blockedCount = 0, nowMs = 3_000L,
        )
        val step2 = engine.onTimer(3_000L)
        assertEquals(
            "198.51.100.7",
            (step2.state as LiveIslandUiState.Live).displayed?.ip,
        )
    }

    @Test
    fun displayQueueBounded() {
        val engine = running()
        val batch = (1..20).map { obs("US", "142.250.1.$it", atMs = it * 10L) }
        engine.onObservations(batch, blockedCount = 0, nowMs = 1_000L)
        engine.confirmRendered(1_000L)
        // Latest-wins: a 20-destination burst converges to the
        // newest destination within one pace; intermediates
        // stay in the feed, not the display queue.
        val stepped = engine.onTimer(2_000L)
        assertEquals(
            "142.250.1.20",
            (stepped.state as LiveIslandUiState.Live).displayed?.ip,
        )
        assertEquals(20, engine.feed().size)
        assertEquals("142.250.1.20", engine.feed().first().ip)
    }

    @Test
    fun updatesContinueAfterQueueDrains() {
        // v2.1.6 stall regression: queue drains, time passes
        // beyond the pace, a new batch arrives — the island
        // must step to it (previously the past-due deadline
        // was dropped and the timer cancelled forever).
        val engine = running()
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        engine.confirmRendered(1_000L)
        val next = engine.onObservations(
            listOf(obs("IN", "203.0.113.9", atMs = 5_000L, app = "Instagram")),
            blockedCount = 0, nowMs = 5_000L,
        )
        assertEquals(
            "203.0.113.9",
            (next.state as LiveIslandUiState.Live).displayed?.ip,
        )
        assertTrue(next.renderAtMs != null || next.nextTimerAtMs != null)
        // And again after another long quiet gap.
        engine.confirmRendered(5_000L)
        val later = engine.onObservations(
            listOf(obs("DE", "198.51.100.7", atMs = 60_000L, app = "Maps")),
            blockedCount = 0, nowMs = 60_000L,
        )
        assertEquals(
            "198.51.100.7",
            (later.state as LiveIslandUiState.Live).displayed?.ip,
        )
    }

    @Test
    fun burstConvergesToNewestWithinOnePace() {
        val engine = running()
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        engine.confirmRendered(0L)
        // Three sites inside one pace window.
        engine.onObservations(
            listOf(
                obs("IN", "203.0.113.9", atMs = 100L, app = "Instagram"),
                obs("DE", "198.51.100.7", atMs = 200L, app = "Maps"),
                obs("GB", "192.0.2.44", atMs = 300L, app = "ChatGPT"),
            ),
            blockedCount = 0, nowMs = 300L,
        )
        val stepped = engine.onTimer(1_000L)
        assertEquals(
            "192.0.2.44",
            (stepped.state as LiveIslandUiState.Live).displayed?.ip,
        )
    }

    @Test
    fun updatesContinueAfterFlaggedEvent() {
        val engine = running()
        engine.onObservations(
            listOf(obs("CN", "203.0.113.50", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        assertTrue(engine.currentState(0L) is LiveIslandUiState.Warning)
        engine.confirmRendered(0L)
        // User keeps it blocked; live updates must keep flowing.
        engine.onKeepBlocked(liveDestKey(null, "203.0.113.50"), 500L)
        engine.confirmRendered(500L)
        val next = engine.onObservations(
            listOf(obs("IN", "203.0.113.9", atMs = 2_000L, app = "Instagram")),
            blockedCount = 1, nowMs = 2_000L,
        )
        val stepped = engine.onTimer(2_000L)
        val displayed = (stepped.state as? LiveIslandUiState.Live)?.displayed
            ?: (next.state as? LiveIslandUiState.Live)?.displayed
        assertEquals("203.0.113.9", displayed?.ip)
    }

    @Test
    fun feedNewestFirstBoundedAndReobservationMovesTop() {
        val engine = running()
        engine.onObservations(
            listOf(
                obs("US", "142.250.1.2", atMs = 1_000L),
                obs("IN", "203.0.113.9", atMs = 2_000L, app = "Instagram"),
            ),
            blockedCount = 0, nowMs = 2_000L,
        )
        var feed = engine.feed()
        assertEquals(2, feed.size)
        assertEquals("203.0.113.9", feed[0].ip)
        assertEquals("142.250.1.2", feed[1].ip)
        // Re-observing the older destination moves it to top.
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 3_000L)),
            blockedCount = 0, nowMs = 3_000L,
        )
        feed = engine.feed()
        assertEquals(2, feed.size)
        assertEquals("142.250.1.2", feed[0].ip)
        assertEquals(3_000L, feed[0].lastSeenMs)
        // Bound: 35 destinations → 30 rows, newest kept.
        val many = (1..35).map { obs("US", "10.0.0.$it", atMs = 4_000L + it) }
        engine.onObservations(many, blockedCount = 0, nowMs = 5_000L)
        feed = engine.feed()
        assertEquals(LiveIslandEngine.MAX_FEED_ENTRIES, feed.size)
        assertEquals("10.0.0.35", feed[0].ip)
    }

    // -- Threat vs Review (v2.1.6) ------------------------------------------------

    @Test
    fun blockedIsThreatPendingIsReview() {
        val engine = running()
        engine.onObservations(
            listOf(
                obs("CN", "203.0.113.50", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L),
                obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L),
            ),
            blockedCount = 1, nowMs = 0L,
        )
        val threats = engine.threatEntries().map { it.destKey }
        val reviews = engine.reviewEntries().map { it.destKey }
        assertTrue(threats.contains(liveDestKey(null, "203.0.113.50")))
        assertFalse(reviews.contains(liveDestKey(null, "203.0.113.50")))
        assertTrue(reviews.contains(liveDestKey(null, "185.220.101.4")))
        assertFalse(threats.contains(liveDestKey(null, "185.220.101.4")))
        assertEquals(1, engine.threatCount)
        assertEquals(1, engine.reviewCount)
        assertTrue(engine.decisionPending(0L))
    }

    @Test
    fun blockDecisionMovesReviewToThreat() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals(1, engine.reviewCount)
        engine.onBlockDestination(liveDestKey(null, "185.220.101.4"), 100L)
        assertEquals(0, engine.reviewCount)
        assertEquals(1, engine.threatCount)
        // Acknowledged blocked stays listed as Threat and is
        // no longer actionable/pending.
        assertFalse(engine.decisionPending(100L))
        assertTrue(engine.actionableEntries().isEmpty())
    }

    @Test
    fun allowDecisionClearsReview() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals(1, engine.reviewCount)
        engine.onAllowOnce(liveDestKey(null, "185.220.101.4"), 100L)
        assertEquals(0, engine.reviewCount)
        assertEquals(0, engine.threatCount)
    }

    @Test
    fun badgeCountsReviewOnly() {
        val engine = running()
        engine.onObservations(
            listOf(
                obs("CN", "203.0.113.50", verdict = LiveVerdict.FLAGGED_BLOCKED, atMs = 0L),
                obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L),
                obs("IN", "203.0.113.9", atMs = 0L, app = "Instagram"),
            ),
            blockedCount = 1, nowMs = 0L,
        )
        // Warning window first; after it expires the badge
        // counts only the pending Review destination.
        engine.confirmRendered(0L)
        val after = engine.onTimer(LiveIslandEngine.WARNING_MS + 1_000L)
        val liveState = after.state as LiveIslandUiState.Live
        assertEquals(1, liveState.badge?.count)
    }

    @Test
    fun reobservingSameDestinationDoesNotRerender() {
        val engine = running()
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        engine.confirmRendered(1_000L)
        val again = engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 2_000L)),
            blockedCount = 0, nowMs = 2_000L,
        )
        assertNull(again.renderAtMs)
    }

    @Test
    fun idleAfterQuietPeriod() {
        val engine = running()
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        engine.confirmRendered(1_000L)
        assertFalse(live(engine, 10_000L).idle)
        val idleAt = 1_000L + LiveIslandEngine.IDLE_AFTER_MS
        val result = engine.onTimer(idleAt)
        assertTrue((result.state as LiveIslandUiState.Live).idle)
        // New activity clears idle.
        engine.onObservations(
            listOf(obs("IN", "203.0.113.9", atMs = idleAt)),
            blockedCount = 0, nowMs = idleAt,
        )
        assertFalse(live(engine, idleAt).idle)
    }

    @Test
    fun liveStepsThrottleToSpeed() {
        val engine = running()
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        engine.confirmRendered(0L)
        val burst = engine.onObservations(
            listOf(obs("IN", "203.0.113.9", atMs = 100L)),
            blockedCount = 0, nowMs = 100L,
        )
        // Displayed destination unchanged: no immediate render;
        // the queued step is scheduled via the timer at the
        // speed pace (last step + speed), and onTimer renders
        // the stepped line then.
        assertNull(burst.renderAtMs)
        assertEquals(1_000L, burst.nextTimerAtMs)
        // Relaxed speed widens the window.
        engine.onSpeedChanged(2_000L, 100L)
        val relaxed = engine.onObservations(
            listOf(obs("DE", "198.51.100.7", atMs = 200L)),
            blockedCount = 0, nowMs = 200L,
        )
        assertNull(relaxed.renderAtMs)
        assertEquals(2_000L, relaxed.nextTimerAtMs)
    }

    // -- Risky / warning / badge ---------------------------------------------------

    @Test
    fun riskyBlockedWarnsThenBadgePersists() {
        val engine = running()
        val result = engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        val warning = result.state as LiveIslandUiState.Warning
        assertTrue(warning.entry is LiveIslandEntry.Risky)
        assertEquals(1, warning.totalEntries)
        assertEquals(0L, result.renderAtMs) // priority: immediate
        engine.confirmRendered(0L)
        // After the 10 s window the live line resumes. The
        // blocked item is a Threat (Jit, 9 Dec 2026): no ⚠
        // Review badge, but the decision is still pending.
        val resumed = engine.onTimer(10_000L)
        val liveState = resumed.state as LiveIslandUiState.Live
        assertNull(liveState.badge)
        assertEquals(1, engine.threatCount)
        assertEquals(0, engine.reviewCount)
        assertTrue(engine.decisionPending(10_000L))
        // New safe destinations keep stepping meanwhile.
        engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 11_000L)),
            blockedCount = 1, nowMs = 11_000L,
        )
        val stepped = engine.onTimer(12_000L)
        val after = stepped.state as LiveIslandUiState.Live
        assertEquals("142.250.1.2", after.displayed?.ip)
        assertNull(after.badge)
    }

    @Test
    fun riskyUnblockedIsDangerNotBlockedClaim() {
        val engine = running()
        val result = engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        val warning = result.state as LiveIslandUiState.Warning
        val entry = warning.entry as LiveIslandEntry.Danger
        assertFalse(entry.blocked)
        assertEquals(LiveDangerFlavor.RISKY, entry.flavor)
        // Once actually blocked, it becomes a Risky entry.
        val blocked = engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 1_000L)),
            blockedCount = 1, nowMs = 1_000L,
        )
        assertTrue((blocked.state as LiveIslandUiState.Warning).entry is LiveIslandEntry.Risky)
    }

    @Test
    fun malwareDangerOutranksRisky() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        engine.onTimer(10_000L)
        val danger = engine.onDanger(
            LiveDangerEvent(
                dangerId = "feedmatch-spy-com.example.bad",
                kind = DangerKind.NETWORK_THREAT_FEED,
                category = ThreatCategory.MALWARE,
                packageName = "com.example.bad",
                appLabel = "Bad App",
                destKey = liveDestKey(null, "198.51.100.99"),
                host = null,
                ip = "198.51.100.99",
                countryCode = "KP",
                atMs = 11_000L,
            ),
            nowMs = 11_000L,
        )
        val warning = danger.state as LiveIslandUiState.Warning
        assertEquals(2, warning.totalEntries)
        assertEquals(LiveDangerFlavor.MALWARE, (warning.entry as LiveIslandEntry.Danger).flavor)
        // Both destinations are blocked Threats (malware is
        // blocked at packet time): no Review badge; the
        // malware entry tops the decision list.
        val resumed = engine.onTimer(21_000L)
        val badge = (resumed.state as LiveIslandUiState.Live).badge
        assertNull(badge)
        assertEquals(2, engine.threatCount)
        assertEquals(
            "danger:feedmatch-spy-com.example.bad",
            engine.topActionableEntry()?.key,
        )
    }

    @Test
    fun viewingNeverResolves() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        // Panel data exists but merely building it changes nothing.
        val entry = engine.entryByKey("risky:|185.220.101.4")
        assertTrue(entry != null)
        IslandPanelBuilder.build(entry, engine.displayedObservation())
        assertEquals(1, engine.unresolvedCount)
        assertTrue(engine.currentState(20_000L) is LiveIslandUiState.Live)
        // Blocked = Threat, not a Review badge (Jit, 9 Dec 2026).
        assertNull(live(engine, 20_000L).badge)
        assertEquals(1, engine.threatCount)
    }

    // -- Decisions -------------------------------------------------------------------

    @Test
    fun allowOnceResolvesWithTransient() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        val allowed = engine.onAllowOnce("|185.220.101.4", 5_000L)
        val transient = allowed.state as LiveIslandUiState.AllowedTransient
        assertEquals("185.220.101.4", transient.destinationLabel)
        assertNull(transient.badge)
        assertEquals(0, engine.unresolvedCount)
        val after = engine.onTimer(5_000L + LiveIslandEngine.ALLOWED_TRANSIENT_MS)
        assertTrue(after.state is LiveIslandUiState.Live)
        assertNull((after.state as LiveIslandUiState.Live).badge)
    }

    @Test
    fun keepBlockedResolvesAndMarksDisplayed() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        val kept = engine.onKeepBlocked("|185.220.101.4", 5_000L)
        val state = kept.state as LiveIslandUiState.Live
        assertNull(state.badge)
        assertEquals(LiveVerdict.USER_BLOCKED, state.displayed?.verdict)
    }

    @Test
    fun blockDestinationResolvesFlagged() {
        val engine = running()
        engine.onDanger(
            LiveDangerEvent(
                dangerId = "flagged-com.example.chat",
                kind = DangerKind.FLAGGED_COUNTRY,
                category = ThreatCategory.WARNING,
                packageName = "com.example.chat",
                appLabel = "Chat",
                destKey = liveDestKey("chat.example", "203.0.113.5"),
                host = "chat.example",
                ip = "203.0.113.5",
                countryCode = "CN",
                atMs = 0L,
            ),
            nowMs = 0L,
        )
        assertEquals(1, engine.unresolvedCount)
        engine.onBlockDestination("chat.example|203.0.113.5", 1_000L)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun normalObservationClearsRiskyBackstop() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        // Decision written elsewhere (in-app Allow): verdict clears.
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.USER_ALLOWED, atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun dangersResolvedAndReconcile() {
        val engine = running()
        engine.onDanger(
            LiveDangerEvent(
                dangerId = "feedmatch-com.example.bad",
                kind = DangerKind.NETWORK_THREAT_FEED,
                category = ThreatCategory.MALWARE,
                packageName = "com.example.bad",
                appLabel = "Bad",
                destKey = liveDestKey(null, "198.51.100.99"),
                host = null,
                ip = "198.51.100.99",
                countryCode = "KP",
                atMs = 0L,
            ),
            nowMs = 0L,
        )
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_UNBLOCKED, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals(2, engine.unresolvedCount)
        // Reconcile: pipeline danger gone from report -> resolved;
        // synthetic entry exempt.
        engine.onReconcileRemove(emptySet(), 1_000L)
        assertEquals(1, engine.unresolvedCount)
        assertTrue(engine.entryByKey("danger:live-risky-|185.220.101.4") != null)
        engine.onDangersResolved(listOf("live-risky-|185.220.101.4"), 2_000L)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun nonNetworkDangersIgnored() {
        val engine = running()
        engine.onDanger(
            LiveDangerEvent(
                dangerId = "perm-1",
                kind = DangerKind.SENSITIVE_COMBO,
                category = ThreatCategory.WARNING,
                packageName = "com.example.x",
                appLabel = "X",
                destKey = null,
                host = null,
                ip = null,
                countryCode = null,
                atMs = 0L,
            ),
            nowMs = 0L,
        )
        assertEquals(0, engine.unresolvedCount)
    }

    // -- Visibility ---------------------------------------------------------------------

    @Test
    fun monitoringOffHidesAndClears() {
        val engine = running()
        engine.onObservations(
            listOf(obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L)),
            blockedCount = 1, nowMs = 0L,
        )
        val off = engine.onMonitoringActive(false, 1_000L)
        assertTrue(off.state is LiveIslandUiState.Hidden)
        assertEquals(0, engine.unresolvedCount)
        assertNull(off.nextTimerAtMs)
    }

    @Test
    fun islandDisabledHidesButMonitoringContinues() {
        val engine = running()
        engine.onIslandEnabled(false, 0L)
        val result = engine.onObservations(
            listOf(obs("US", "142.250.1.2", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        assertTrue(result.state is LiveIslandUiState.Hidden)
        // Re-enable: the destination is already known.
        engine.onIslandEnabled(true, 2_000L)
        assertEquals("142.250.1.2", live(engine, 2_000L).displayed?.ip)
    }

    @Test
    fun timerScheduledForWarningAndSteps() {
        val engine = running()
        val result = engine.onObservations(
            listOf(
                obs("RU", "185.220.101.4", verdict = LiveVerdict.RISKY_BLOCKED, atMs = 0L),
                obs("US", "142.250.1.2", atMs = 0L),
            ),
            blockedCount = 1, nowMs = 0L,
        )
        // Latest-wins stepping already displayed the newest
        // destination; the next wakeup is the warning expiry.
        assertEquals(10_000L, result.nextTimerAtMs)
    }

    // -- Panel builder ---------------------------------------------------------------------

    @Test
    fun panelClassificationsAndActions() {
        val safe = IslandPanelBuilder.build(null, obs("US", "142.250.1.2"))!!
        assertEquals(PanelClassification.SAFE, safe.classification)
        assertEquals(
            listOf(LiveIslandAction.BLOCK),
            safe.actions.map { it.action },
        )

        val risky = IslandPanelBuilder.build(
            LiveIslandEntry.Risky(
                destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
                countryCode = "RU", appLabel = "Chrome",
                packageName = "com.android.chrome", dangerId = "feedmatch-1",
                createdAtMs = 5_000L,
            ),
            null,
        )!!
        assertEquals(PanelClassification.RISKY_BLOCKED, risky.classification)
        assertTrue(risky.blocked)
        assertEquals(5_000L, risky.detectionTimeMs)
        val byAction = risky.actions.associateBy { it.action }
        assertEquals(
            setOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED, LiveIslandAction.VIEW_DETAILS,
            ),
            byAction.keys,
        )
        assertFalse(byAction.getValue(LiveIslandAction.ALLOW_ONCE).requiresConfirmation)
        assertTrue(byAction.getValue(LiveIslandAction.ALLOW_ALWAYS).requiresConfirmation)
        assertFalse(byAction.getValue(LiveIslandAction.ALLOW_ALWAYS).maliciousConfirmation)

        val malicious = IslandPanelBuilder.build(
            LiveIslandEntry.Danger(
                dangerId = "feedmatch-spy-x", kind = DangerKind.NETWORK_THREAT_FEED,
                flavor = LiveDangerFlavor.MALWARE, destKey = "|198.51.100.99",
                host = null, ip = "198.51.100.99", countryCode = "KP",
                appLabel = "Bad", packageName = "com.example.bad",
                createdAtMs = 0L, blocked = true,
            ),
            null,
        )!!
        assertEquals(PanelClassification.MALICIOUS, malicious.classification)
        val malByAction = malicious.actions.associateBy { it.action }
        assertTrue(malByAction.getValue(LiveIslandAction.ALLOW_ONCE).requiresConfirmation)
        assertTrue(malByAction.getValue(LiveIslandAction.ALLOW_ONCE).maliciousConfirmation)
        assertTrue(malByAction.getValue(LiveIslandAction.ALLOW_ALWAYS).maliciousConfirmation)
        assertFalse(malByAction.getValue(LiveIslandAction.KEEP_BLOCKED).requiresConfirmation)
        // Only the override actions carry the malicious
        // confirmation; Keep blocked / View details never do.
        assertFalse(malByAction.getValue(LiveIslandAction.KEEP_BLOCKED).maliciousConfirmation)
        assertFalse(malByAction.getValue(LiveIslandAction.VIEW_DETAILS).maliciousConfirmation)
        assertFalse(malByAction.getValue(LiveIslandAction.VIEW_DETAILS).requiresConfirmation)

        val flagged = IslandPanelBuilder.build(
            LiveIslandEntry.Danger(
                dangerId = "flagged-x", kind = DangerKind.FLAGGED_COUNTRY,
                flavor = LiveDangerFlavor.FLAGGED_COUNTRY, destKey = "chat.example|203.0.113.5",
                host = "chat.example", ip = "203.0.113.5", countryCode = "CN",
                appLabel = "Chat", packageName = "com.example.chat",
                createdAtMs = 0L, blocked = false,
            ),
            null,
        )!!
        assertEquals(PanelClassification.FLAGGED_COUNTRY, flagged.classification)
        val flagByAction = flagged.actions.associateBy { it.action }
        assertTrue(flagByAction.getValue(LiveIslandAction.ALLOW_ADDRESS).requiresConfirmation)
        assertTrue(flagByAction.containsKey(LiveIslandAction.BLOCK))
    }
}
