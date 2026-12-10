package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * v2.1.9 Problem 1 (Jit, 10 Dec 2026): the live island must
 * identify the requesting app — its own icon + name — and
 * never fall back to Amar Security's logo for another app's
 * connection. Engine/content side: attribution is never
 * downgraded by a later unattributed row for the same
 * destination, the display step prefers attributed flows,
 * and the pill text always names the app (label →
 * package-derived name → "unknown app").
 */
class V219IslandAppIdentityTest {

    private class FakeStrings : LiveIslandStrings {
        override fun placeholderTitle() = "Monitoring connections…"
        override fun placeholderText() = "Each new connection will appear here."
        override fun unknownCountry() = "Unknown"
        override fun unknownApp() = "An app"
        override fun hiddenAddress() = "Address hidden"
        override fun countryName(code: String?) = when (code) {
            "US" -> "United States"
            "RU" -> "Russia"
            "IN" -> "India"
            "AU" -> "Australia"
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
            "$app connected to a known-malware server ($destination)."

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

    private val strings = FakeStrings()

    private fun obs(
        ip: String,
        app: String?,
        pkg: String?,
        atMs: Long = 0L,
        country: String? = "AU",
        verdict: LiveVerdict = LiveVerdict.NORMAL,
    ): DestObservation = DestObservation(
        destKey = liveDestKey(null, ip),
        host = null,
        ip = ip,
        countryCode = country,
        appLabel = app,
        packageName = pkg,
        verdict = verdict,
        protocol = "UDP",
        firstSeenMs = atMs,
        lastSeenMs = atMs,
    )

    private fun running(): LiveIslandEngine {
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0L)
        engine.confirmRendered(0L)
        return engine
    }

    private fun displayed(engine: LiveIslandEngine, nowMs: Long): DestObservation? =
        (engine.currentState(nowMs) as LiveIslandUiState.Live).displayed

    // -- Attribution is never downgraded ------------------------------------

    @Test
    fun unattributedRowDoesNotDowngradeAttribution() {
        val engine = running()
        engine.onObservations(
            listOf(obs("1.1.1.1", "Chrome", "com.android.chrome", atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals("com.android.chrome", displayed(engine, 0L)?.packageName)
        // Same destination drains again without attribution
        // (Rust aggregates per uid): identity must survive.
        engine.onObservations(
            listOf(obs("1.1.1.1", null, null, atMs = 500L)),
            blockedCount = 0, nowMs = 500L,
        )
        val shown = displayed(engine, 500L)
        assertEquals("com.android.chrome", shown?.packageName)
        assertEquals("Chrome", shown?.appLabel)
        // The feed row keeps the identity too.
        val feedRow = engine.feed().first { it.destKey == liveDestKey(null, "1.1.1.1") }
        assertEquals("com.android.chrome", feedRow.packageName)
    }

    @Test
    fun attributedRowUpgradesUnattributedDisplay() {
        val engine = running()
        engine.onObservations(
            listOf(obs("1.1.1.1", null, null, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals(null, displayed(engine, 0L)?.packageName)
        engine.onObservations(
            listOf(obs("1.1.1.1", "Chrome", "com.android.chrome", atMs = 500L)),
            blockedCount = 0, nowMs = 500L,
        )
        val shown = displayed(engine, 500L)
        assertEquals("com.android.chrome", shown?.packageName)
        assertEquals("Chrome", shown?.appLabel)
    }

    @Test
    fun displayStepPrefersAttributedFlow() {
        val engine = running()
        // One drain batch: an attributed flow and a newer
        // unattributed one. The island heads with the app it
        // can name; the unattributed flow still rotates in
        // later (nothing is hidden).
        engine.onObservations(
            listOf(
                obs("1.1.1.1", "Chrome", "com.android.chrome", atMs = 0L),
                obs("8.8.8.8", null, null, atMs = 100L),
            ),
            blockedCount = 0, nowMs = 100L,
        )
        assertEquals("com.android.chrome", displayed(engine, 100L)?.packageName)
    }

    @Test
    fun unattributedDisplayUpgradesWhenAttributedArrives() {
        val engine = running()
        engine.onObservations(
            listOf(obs("8.8.8.8", null, null, atMs = 0L)),
            blockedCount = 0, nowMs = 0L,
        )
        assertEquals(null, displayed(engine, 0L)?.packageName)
        // A named flow arrives during the dwell: the island
        // switches to it at once instead of sitting on an
        // anonymous line.
        engine.onObservations(
            listOf(obs("1.1.1.1", "Chrome", "com.android.chrome", atMs = 1_000L)),
            blockedCount = 0, nowMs = 1_000L,
        )
        assertEquals("com.android.chrome", displayed(engine, 1_000L)?.packageName)
    }

    // -- Pill text always names the app --------------------------------------

    @Test
    fun pillNamesAppFromPackageWhenLabelMissing() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("1.1.1.1", null, "com.android.chrome"),
                idle = false, badge = null, blockedCount = 0,
            ),
            strings,
        )!!
        assertTrue("chip names the app: ${content.chipText}", content.chipText.contains("Chrome"))
        assertTrue("pill names the app: ${content.shortText}", content.shortText.contains("Chrome"))
        assertTrue(content.title.contains("Chrome"))
    }

    @Test
    fun pillNamesUnknownAppWhenUnattributed() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("203.0.113.7", null, null),
                idle = false, badge = null, blockedCount = 0,
            ),
            strings,
        )!!
        assertTrue("chip says unknown app: ${content.chipText}", content.chipText.contains("An app"))
        assertTrue("pill says unknown app: ${content.shortText}", content.shortText.contains("An app"))
        assertTrue(content.title.contains("An app"))
        assertTrue(content.bigText.contains("App: An app"))
    }

    @Test
    fun pillCarriesAppFlagAndStatus() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("1.1.1.1", "Chrome", "com.android.chrome"),
                idle = false, badge = null, blockedCount = 0,
            ),
            strings,
        )!!
        assertEquals("Chrome 🇦🇺 Safe", content.shortText)
        assertEquals("Chrome · 🇦🇺 · Safe", content.chipText)
    }

    // -- Allowed transient keeps the app identity ----------------------------

    @Test
    fun allowedTransientCarriesAppIdentity() {
        val engine = running()
        engine.onObservations(
            listOf(
                obs(
                    "37.9.64.225", "Chrome", "com.android.chrome",
                    country = "RU", verdict = LiveVerdict.FLAGGED_BLOCKED,
                ),
            ),
            blockedCount = 1, nowMs = 0L,
        )
        val result = engine.onAllowOnce("|37.9.64.225", 1_000L)
        val state = result.state as LiveIslandUiState.AllowedTransient
        assertEquals("com.android.chrome", state.packageName)
        assertEquals("Chrome", state.appLabel)
        val content = LiveIslandContentBuilder.build(state, strings)!!
        assertTrue("chip names the app: ${content.chipText}", content.chipText.contains("Chrome"))
        assertTrue("pill names the app: ${content.shortText}", content.shortText.contains("Chrome"))
    }
}
