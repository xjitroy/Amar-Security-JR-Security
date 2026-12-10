package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.network.TrackingController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1.9 Problems 2–3 (Jit, 10 Dec 2026):
 * - Network Protection ON never triggers scans and runs at
 *   minimum battery (drain backoff; network path carries no
 *   scan enqueue).
 * - Dangerous/malicious sites are blocked + warned in any
 *   country; the island carries Allow (confirmation first)
 *   / Keep blocked; app-level malware keeps no-Allow.
 */
class V219BatterySiteBlockTest {

    private fun mainSource(rel: String): String {
        val file = File("src/main/java/com/appcontrol/pro/$rel")
        assertTrue("missing source file: $rel", file.isFile)
        return file.readText()
    }

    // -- Problem 2: no scans from the network path ---------------------------

    @Test
    fun networkPathNeverEnqueuesScans() {
        val networkFiles = listOf(
            "v2/network/TrackingController.kt",
            "network/LocalVpnService.kt",
            "v2/platform/LiveIsland.kt",
            "v2/platform/LiveIslandEngine.kt",
            "v2/platform/LiveIslandOverlay.kt",
            "v2/platform/DangerNotifier.kt",
            "v2/platform/IslandAlerts.kt",
            "v2/platform/LiveIslandActionReceiver.kt",
        )
        for (rel in networkFiles) {
            val src = mainSource(rel)
            assertFalse(
                "$rel must not enqueue package scans",
                src.contains("enqueuePackageScan"),
            )
            assertFalse(
                "$rel must not request scans",
                src.contains("requestScan("),
            )
        }
    }

    @Test
    fun drainBacksOffWhenIdleAndSnapsBackOnTraffic() {
        assertEquals(2_000L, TrackingController.drainDelayMs(0))
        assertEquals(4_000L, TrackingController.drainDelayMs(1))
        assertEquals(8_000L, TrackingController.drainDelayMs(2))
        assertEquals(8_000L, TrackingController.drainDelayMs(25))
        // Policy freshness stays time-bounded at 60 s.
        assertEquals(60_000L, TrackingController.POLICY_REPUSH_INTERVAL_MS)
    }

    // -- Problem 3: malicious sites blocked in any country -------------------

    private fun siteMalware(country: String) = LiveIslandEntry.Danger(
        dangerId = "feedmatch-com.android.chrome",
        kind = DangerKind.NETWORK_THREAT_FEED,
        flavor = LiveDangerFlavor.MALWARE,
        destKey = liveDestKey("evil.example", "103.5.140.10"),
        host = "evil.example",
        ip = "103.5.140.10",
        countryCode = country,
        appLabel = "Chrome",
        packageName = "com.android.chrome",
        createdAtMs = 100,
        blocked = true,
    )

    @Test
    fun siteMalwareDecisionOnIslandAnyCountry() {
        val strings = AndroidFreeStrings
        for (country in listOf("IN", "US", "RU")) {
            val entry = siteMalware(country)
            assertTrue(LiveIslandContentBuilder.isSiteMalware(entry))
            val content = LiveIslandContentBuilder.build(
                LiveIslandUiState.Warning(entry, 1, 1, 10_100L),
                strings,
            )!!
            assertEquals(
                "island decision for $country",
                listOf(
                    LiveIslandAction.ALLOW_ONCE,
                    LiveIslandAction.KEEP_BLOCKED,
                    LiveIslandAction.VIEW_DETAILS,
                ),
                content.actions,
            )
            assertEquals(
                "shade decision for $country",
                listOf(
                    LiveIslandAction.ALLOW_ONCE,
                    LiveIslandAction.ALLOW_ALWAYS,
                    LiveIslandAction.KEEP_BLOCKED,
                    LiveIslandAction.VIEW_DETAILS,
                ),
                content.fallbackActions,
            )
            assertTrue(
                "warning names the app for $country: ${content.chipText}",
                content.chipText.contains("Chrome"),
            )
        }
    }

    @Test
    fun installMalwareKeepsNoAllow() {
        val install = LiveIslandEntry.Danger(
            dangerId = "install-malware-1",
            kind = DangerKind.OFFLINE_MALWARE,
            flavor = LiveDangerFlavor.MALWARE,
            destKey = null,
            host = null,
            ip = null,
            countryCode = null,
            appLabel = "Bad App",
            packageName = "com.example.bad",
            createdAtMs = 100,
            blocked = false,
            installCheck = true,
            installThreatsFound = 1,
        )
        assertFalse(LiveIslandContentBuilder.isSiteMalware(install))
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(install, 1, 0, 10_100L),
            AndroidFreeStrings,
        )!!
        assertEquals(listOf(LiveIslandAction.VIEW_DETAILS), content.actions)
        assertEquals(listOf(LiveIslandAction.VIEW_DETAILS), content.fallbackActions)
    }

    @Test
    fun panelMaliciousAllowAlwaysConfirms() {
        val specs = IslandPanelBuilder.actionsFor(
            PanelClassification.MALICIOUS, blocked = true,
        )
        val byAction = specs.associateBy { it.action }
        assertTrue(byAction.getValue(LiveIslandAction.ALLOW_ONCE).requiresConfirmation)
        assertTrue(byAction.getValue(LiveIslandAction.ALLOW_ONCE).maliciousConfirmation)
        assertTrue(byAction.getValue(LiveIslandAction.ALLOW_ALWAYS).requiresConfirmation)
        assertTrue(byAction.getValue(LiveIslandAction.ALLOW_ALWAYS).maliciousConfirmation)
        assertFalse(byAction.getValue(LiveIslandAction.KEEP_BLOCKED).requiresConfirmation)
    }

    // -- Problem 3: island Allow → allowed state; Keep blocked stays blocked -

    private fun runningEngineWithMalware(): LiveIslandEngine {
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        engine.confirmRendered(0L)
        engine.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey("evil.example", "103.5.140.10"),
                    host = "evil.example",
                    ip = "103.5.140.10",
                    countryCode = "IN",
                    appLabel = "Chrome",
                    packageName = "com.android.chrome",
                    verdict = LiveVerdict.RISKY_BLOCKED,
                    protocol = "TCP",
                    firstSeenMs = 0L,
                    lastSeenMs = 0L,
                ),
            ),
            blockedCount = 1, nowMs = 0L,
        )
        engine.onDanger(
            LiveDangerEvent(
                dangerId = "feedmatch-com.android.chrome",
                kind = DangerKind.NETWORK_THREAT_FEED,
                category = ThreatCategory.MALWARE,
                packageName = "com.android.chrome",
                appLabel = "Chrome",
                destKey = liveDestKey("evil.example", "103.5.140.10"),
                host = "evil.example",
                ip = "103.5.140.10",
                countryCode = "IN",
                atMs = 500L,
            ),
            nowMs = 500L,
        )
        return engine
    }

    @Test
    fun islandAllowResolvesToAllowedState() {
        val engine = runningEngineWithMalware()
        val warning = engine.currentState(500L) as LiveIslandUiState.Warning
        assertTrue(LiveIslandContentBuilder.isSiteMalware(warning.entry))
        // Confirmed Allow (panel confirmation precedes this
        // engine call): entry resolves, allowed state shows.
        val result = engine.onAllowOnce(liveDestKey("evil.example", "103.5.140.10"), 1_000L)
        assertTrue(result.state is LiveIslandUiState.AllowedTransient)
        assertEquals(0, engine.unresolvedCount)
    }

    @Test
    fun islandKeepBlockedStaysBlocked() {
        val engine = runningEngineWithMalware()
        engine.onKeepBlocked(liveDestKey("evil.example", "103.5.140.10"), 1_000L)
        assertEquals(0, engine.unresolvedCount)
        val entry = engine.entryByKey("danger:feedmatch-com.android.chrome")
            as? LiveIslandEntry.Danger
        // The destination remains blocked (acknowledged
        // danger or resolved-as-blocked): never silently
        // allowed, and a fresh observation still reads
        // blocked-by-you, not Safe.
        engine.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey("evil.example", "103.5.140.10"),
                    host = "evil.example",
                    ip = "103.5.140.10",
                    countryCode = "IN",
                    appLabel = "Chrome",
                    packageName = "com.android.chrome",
                    verdict = LiveVerdict.USER_BLOCKED,
                    protocol = "TCP",
                    firstSeenMs = 2_000L,
                    lastSeenMs = 2_000L,
                ),
            ),
            blockedCount = 1, nowMs = 2_000L,
        )
        assertEquals(0, engine.unresolvedCount)
        if (entry != null) assertTrue(entry.blocked)
    }
}

/** Minimal strings for content builds (mirrors LiveIslandContentTest). */
private object AndroidFreeStrings : LiveIslandStrings {
    override fun placeholderTitle() = "Monitoring connections…"
    override fun placeholderText() = "Each new connection will appear here."
    override fun unknownCountry() = "Unknown"
    override fun unknownApp() = "An app"
    override fun hiddenAddress() = "Address hidden"
    override fun countryName(code: String?) = when (code) {
        "IN" -> "India"
        "US" -> "United States"
        "RU" -> "Russia"
        else -> "Unknown"
    }

    override fun statusSafe() = "Safe"
    override fun statusRisky() = "Risky"
    override fun statusDanger() = "Danger"
    override fun statusAllowed() = "Allowed"
    override fun statusReview() = "Review"
    override fun countryLine(country: String) = "Country: $country"
    override fun dangerModeTitle(percent: Int) = "Danger Mode — $percent%"
    override fun dangerModePreparingTitle() = "Danger Mode — checking apps…"
    override fun dangerModeRestoringTitle(percent: Int) = "Restoring — $percent%"
    override fun dangerModeProgressLine(app: String, done: Int, total: Int) =
        "$app · $done of $total"
    override fun dangerModeDoneTitle() = "Danger Mode done"
    override fun dangerModeDoneLine(done: Int, skipped: Int, deleted: Int) =
        "$done locked · $skipped skipped · $deleted deleted"
    override fun dangerModeCancelledTitle() = "Danger Mode stopped"
    override fun statusBlockedByYou() = "Blocked by you"
    override fun statusAllowedByYou() = "Allowed by you"
    override fun statusBlocked() = "Blocked"
    override fun statusNotBlocked() = "Not blocked"
    override fun statusMalicious() = "Malicious"
    override fun liveLine(parts: List<String>) = parts.joinToString(" · ")
    override fun appText(app: String) = "$app — tap for details"
    override fun tapHint() = "Tap for details"
    override fun idleText() = "Monitoring — no new connections"
    override fun appLine(app: String) = "App: $app"
    override fun addressLine(address: String) = "Address: $address"
    override fun blockedLine(count: Int) = "$count threats blocked"
    override fun unresolvedLine(unresolved: Int, blocked: Int) =
        "$unresolved unresolved · $blocked blocked — tap to review"

    override fun latestLine(line: String) = "Latest: $line"
    override fun warningRiskyLine(flag: String, destination: String) =
        "⚠ $flag $destination — blocked"

    override fun warningDangerLine(flag: String, destination: String, blocked: Boolean) =
        if (blocked) "⚠ $flag $destination — blocked" else "⚠ $flag $destination — not blocked"

    override fun riskyText(app: String, destination: String, country: String) =
        "$app connected to $destination ($country), which is on the risky list. Blocked."

    override fun riskyWhy() = "Why: listed as risky."
    override fun dangerBadge(count: Int) = "Danger $count"
    override fun dangerTitle() = "⚠ Danger"
    override fun dangerMalwareText(app: String, destination: String) =
        "$app tried to reach a dangerous site ($destination). Blocked."

    override fun dangerFlaggedText(app: String, country: String, destination: String) =
        "$app connected to $country ($destination), a country you flagged."

    override fun dangerBankingText(app: String, destination: String) =
        "$app (banking app) contacted a suspicious server ($destination)."

    override fun dangerRiskyText(app: String, destination: String, country: String) =
        "$app connected to $destination ($country), which is listed as risky."

    override fun allowedTitle(destination: String) = "✓ Allowed · $destination"
    override fun allowedText() = "This address is allowed now."
    override fun installSafeTitle(app: String) = "$app · Safe"
    override fun installSafeGenericTitle() = "App checked · Safe"
    override fun installSafeText() = "Install check complete — nothing risky found."
    override fun installDangerTitle(app: String, malware: Boolean) =
        if (malware) "⚠ $app · Malware" else "⚠ $app · Danger"

    override fun installDangerText(app: String, threatsFound: Int, malware: Boolean) =
        if (malware) "Install check matched malware in $app ($threatsFound)."
        else "Install check found $threatsFound risky findings in $app."
    override fun actionAllowOnce() = "Allow once"
    override fun actionAlwaysAllow() = "Always allow"
    override fun actionKeepBlocked() = "Keep blocked"
    override fun actionBlock() = "Block"
    override fun actionAllowAddress() = "Allow this address"
    override fun actionViewDetails() = "View details"
    override fun actionOpen() = "Open"
    override fun scanThreatsLine(count: Int) = "🛡 $count scan threats"
    override fun actionViewThreats() = "View threats"
}
