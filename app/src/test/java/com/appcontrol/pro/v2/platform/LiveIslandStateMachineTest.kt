package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.engine.ThreatCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Live Monitoring Island state-machine tests (v2.1.4 Worker C),
 * against the landed Jit-spec engine: Hidden / Live (displayed
 * queue + idle + persistent badge) / Warning (10 s) /
 * AllowedTransient (2.5 s). Display sequencing: destinations
 * queue and step at the user's speed; repeats dedupe.
 */
class LiveIslandStateMachineTest {

    private fun obs(
        ip: String,
        verdict: LiveVerdict = LiveVerdict.NORMAL,
        atMs: Long = 0,
    ): DestObservation = DestObservation(
        destKey = liveDestKey(null, ip),
        host = null,
        ip = ip,
        countryCode = "IN",
        appLabel = "Chrome",
        packageName = "com.android.chrome",
        verdict = verdict,
        lastSeenMs = atMs,
    )

    private fun dangerEvent(
        id: String = "feedmatch-1",
        category: ThreatCategory = ThreatCategory.WARNING,
        atMs: Long = 0,
    ): LiveDangerEvent = LiveDangerEvent(
        dangerId = id,
        kind = DangerKind.NETWORK_THREAT_FEED,
        category = category,
        packageName = "com.android.chrome",
        appLabel = "Chrome",
        destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
        host = "evil-c2.example",
        ip = "185.220.101.4",
        countryCode = "RU",
        atMs = atMs,
    )

    private fun liveEngine(): LiveIslandEngine {
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0)
        return engine
    }

    @Test
    fun verdictTaxonomyMatchesSpec() {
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
            LiveVerdict.USER_BLOCKED,
            LiveIslandVerdict.of(false, true, DestinationDecision.NONE),
        )
        assertEquals(
            LiveVerdict.USER_ALLOWED,
            LiveIslandVerdict.of(true, false, DestinationDecision.ALLOW),
        )
    }

    @Test
    fun monitoringStartShowsPlaceholderThenDestination() {
        val engine = liveEngine()
        val start = engine.currentState(0) as LiveIslandUiState.Live
        assertNull(start.displayed)
        assertNull(start.badge)
        engine.onObservations(listOf(obs("142.250.1.2", atMs = 100)), 0, 100)
        val after = engine.currentState(100) as LiveIslandUiState.Live
        assertEquals("142.250.1.2", after.displayed?.ip)
    }

    @Test
    fun sequencingStepsThroughQueueAndDedupes() {
        // Latest-wins (Jit, 9 Dec 2026): the newest destination
        // displays at once; stale intermediates never replay.
        val engine = liveEngine()
        engine.onObservations(
            listOf(
                obs("142.250.1.2", atMs = 100),
                obs("203.0.113.9", atMs = 100),
                obs("142.250.1.2", atMs = 100),
            ),
            0, 100,
        )
        val first = engine.currentState(100) as LiveIslandUiState.Live
        assertEquals("203.0.113.9", first.displayed?.ip)
        engine.confirmRendered(5_100)
        val repeat = engine.onObservations(
            listOf(obs("203.0.113.9", atMs = 5_200)), 0, 5_200,
        )
        assertNull("unchanged destination must not re-render", repeat.renderAtMs)
    }

    @Test
    fun idleStateAfterQuietPeriod() {
        val engine = liveEngine()
        engine.onObservations(listOf(obs("142.250.1.2", atMs = 100)), 0, 100)
        val idle = engine.currentState(100 + 120_000) as LiveIslandUiState.Live
        assertTrue("quiet line must go idle", idle.idle)
        assertNotNull(idle.displayed)
    }

    @Test
    fun riskyBlockedEntersWarningThenBadgePersists() {
        val engine = liveEngine()
        engine.onObservations(
            listOf(obs("185.220.101.4", LiveVerdict.RISKY_BLOCKED, 100)), 1, 100,
        )
        val warning = engine.currentState(100)
        assertTrue(
            "risky-blocked must enter the warning window: $warning",
            warning is LiveIslandUiState.Warning,
        )
        val after = engine.onTimer(100 + 11_000).state as LiveIslandUiState.Live
        // Blocked = Threat (Jit, 9 Dec 2026): no Review badge,
        // but the decision stays pending until decided.
        assertNull("blocked items carry no Review badge", after.badge)
        assertEquals(1, engine.threatCount)
        assertEquals(1, engine.unresolvedCount)
        assertTrue(engine.decisionPending(100 + 11_000))
    }

    @Test
    fun riskyUnblockedEntersWarningAsDanger() {
        val engine = liveEngine()
        engine.onObservations(
            listOf(obs("185.220.101.4", LiveVerdict.RISKY_UNBLOCKED, 100)), 0, 100,
        )
        val warning = engine.currentState(100) as LiveIslandUiState.Warning
        assertTrue(warning.entry is LiveIslandEntry.Danger)
    }

    @Test
    fun allowOnceShowsTransientThenLiveAndClearsBadge() {
        val engine = liveEngine()
        engine.onObservations(
            listOf(obs("185.220.101.4", LiveVerdict.RISKY_BLOCKED, 100)), 1, 100,
        )
        val key = liveDestKey(null, "185.220.101.4")
        val allowed = engine.onAllowOnce(key, 200).state
        assertTrue(allowed is LiveIslandUiState.AllowedTransient)
        val after = engine.onTimer(200 + 3_000).state as LiveIslandUiState.Live
        assertNull("allow resolves the entry", after.badge)
    }

    @Test
    fun keepBlockedResolvesEntryAndStaysBlocked() {
        val engine = liveEngine()
        engine.onObservations(
            listOf(obs("185.220.101.4", LiveVerdict.RISKY_BLOCKED, 100)), 1, 100,
        )
        val key = liveDestKey(null, "185.220.101.4")
        val kept = engine.onKeepBlocked(key, 200).state as LiveIslandUiState.Live
        assertNull(kept.badge)
        assertEquals(LiveVerdict.USER_BLOCKED, kept.displayed?.verdict)
    }

    @Test
    fun noDecisionKeepsBadgeAcrossObservations() {
        val engine = liveEngine()
        repeat(3) { round ->
            engine.onObservations(
                listOf(
                    obs(
                        "185.220.101.4", LiveVerdict.RISKY_BLOCKED,
                        100L + round * 1_000,
                    ),
                ),
                1, 100L + round * 1_000,
            )
        }
        // Still inside the initial 10 s warning window
        // (t=100 → 10100): refreshes neither resolve nor
        // duplicate the entry — one warning, one entry.
        val warning = engine.currentState(2_200) as LiveIslandUiState.Warning
        assertEquals("one entry, not three", 1, warning.totalEntries)
        assertEquals(1, engine.unresolvedCount)
        // After the warning window the live line resumes; the
        // blocked Threat stays undecided (no Review badge).
        val state = engine.onTimer(10_100).state as LiveIslandUiState.Live
        assertNull("blocked Threat carries no Review badge", state.badge)
        assertEquals(1, engine.threatCount)
        assertEquals(1, engine.unresolvedCount)
    }

    @Test
    fun malwareDangerWarnsWithMalwareFlavor() {
        val engine = liveEngine()
        engine.onDanger(dangerEvent(category = ThreatCategory.MALWARE), 100)
        val warning = engine.currentState(100) as LiveIslandUiState.Warning
        val entry = warning.entry as LiveIslandEntry.Danger
        assertEquals(LiveDangerFlavor.MALWARE, entry.flavor)
    }

    @Test
    fun queueRanksMalwareAboveRiskyAndCountsAll() {
        val engine = liveEngine()
        engine.onObservations(
            listOf(obs("185.220.101.4", LiveVerdict.RISKY_BLOCKED, 100)), 1, 100,
        )
        engine.onDanger(
            dangerEvent(id = "malware-1", category = ThreatCategory.MALWARE),
            200,
        )
        val warning = engine.currentState(200) as LiveIslandUiState.Warning
        assertEquals(2, warning.totalEntries)
        val top = engine.topEntry()
        assertTrue(
            "malware must rank top: $top",
            top is LiveIslandEntry.Danger &&
                top.flavor == LiveDangerFlavor.MALWARE,
        )
        assertEquals(2, engine.unresolvedCount)
    }

    @Test
    fun dangersResolvedClearsEntriesAndBadge() {
        val engine = liveEngine()
        engine.onDanger(dangerEvent(), 100)
        engine.onDangersResolved(listOf("feedmatch-1"), 200)
        val state = engine.currentState(200) as LiveIslandUiState.Live
        assertNull(state.badge)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun startupReconcileReentersUnresolvedDangers() {
        val engine = liveEngine()
        engine.onReconcileAdd(listOf(dangerEvent()), 100)
        assertEquals(1, engine.unresolvedCount)
        engine.onReconcileRemove(emptySet(), 200)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun toggleAndMonitoringStopHideImmediately() {
        val engine = liveEngine()
        engine.onObservations(listOf(obs("142.250.1.2", atMs = 100)), 0, 100)
        assertTrue(engine.onIslandEnabled(false, 200).state is LiveIslandUiState.Hidden)
        assertTrue(engine.onIslandEnabled(true, 300).state is LiveIslandUiState.Live)
        assertTrue(engine.onMonitoringActive(false, 400).state is LiveIslandUiState.Hidden)
    }

    @Test
    fun rapidChangesCoalesceWithoutFlicker() {
        val engine = liveEngine()
        engine.onObservations(listOf(obs("142.250.1.1", atMs = 100)), 0, 100)
        engine.confirmRendered(100)
        var lastRenderAt = 0L
        repeat(20) { i ->
            val result = engine.onObservations(
                listOf(obs("142.250.1.${i + 2}", atMs = 110L + i * 10)),
                0, 110L + i * 10,
            )
            val at = result.renderAtMs
            if (at != null) {
                assertTrue("render times monotonic", at >= lastRenderAt)
                lastRenderAt = at
            }
        }
        val state = engine.onTimer(100 + 60_000).state as LiveIslandUiState.Live
        assertNotNull(state.displayed)
    }

    @Test
    fun threatIslandToggleIndependentOfLiveEngine() {
        val malware = com.appcontrol.pro.v2.domain.Danger(
            id = "m1",
            app = com.appcontrol.pro.v2.domain.AppRef(
                packageName = "com.evil.fakebank",
                label = "FakeBank",
                uid = 10123,
                isSystem = false,
                versionCode = 1,
                installer = null,
                firstInstallMs = 0,
                lastUpdateMs = 0,
                hasLauncher = true,
            ),
            kind = DangerKind.OFFLINE_MALWARE,
            severity = com.appcontrol.pro.v2.domain.DangerSeverity.CRITICAL,
            title = "Malware",
            reason = "Matched",
            evidence = "Hash match",
            action = com.appcontrol.pro.v2.domain.DangerAction.UNINSTALL_APP,
        )
        assertTrue(IslandStateMachine.shouldShow(malware, true, true))
        assertTrue(!IslandStateMachine.shouldShow(malware, false, true))
        val engine = liveEngine()
        engine.onObservations(listOf(obs("142.250.1.2", atMs = 100)), 0, 100)
        assertTrue(engine.currentState(100) is LiveIslandUiState.Live)
    }
}
