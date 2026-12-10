package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Live Monitoring Island content tests (v2.1.4 Worker K, spec
 * §4–§6, §10): capsule line format, chips, warning/badge
 * content, display options, fallback parity, panel view.
 */
class LiveIslandContentTest {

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
        country: String? = "US",
        ip: String = "142.250.1.2",
        host: String? = null,
        verdict: LiveVerdict = LiveVerdict.NORMAL,
        app: String? = "Chrome",
    ) = DestObservation(
        destKey = liveDestKey(host, ip), host = host, ip = ip,
        countryCode = country, appLabel = app,
        packageName = "com.android.chrome", verdict = verdict,
        lastSeenMs = 0L,
    )

    private fun liveState(
        displayed: DestObservation? = obs(),
        badge: LiveBadgeState? = null,
        idle: Boolean = false,
        blockedCount: Int = 0,
    ) = LiveIslandUiState.Live(displayed, idle, badge, blockedCount)

    @Test
    fun normalCapsuleMatchesReference() {
        val content = LiveIslandContentBuilder.build(liveState(), strings)!!
        // Reference State 1: "Chrome · 🇺🇸 142.250.xx.xx · Safe"
        assertEquals("Chrome · 🇺🇸 142.250.1.2 · Safe", content.title)
        // Island (Jit, 9 Dec 2026 15:19): app + flag + status
        // only — no IP on the island; the notification title
        // above keeps the full line.
        assertEquals("Chrome · 🇺🇸 · Safe", content.chipText)
        assertFalse(content.chipText.contains("142.250.1.2"))
        // Card title drops the app name so it never truncates.
        assertEquals("🇺🇸 142.250.1.2 · Safe", content.cardTitle)
        assertEquals(LiveIslandContentBuilder.COLOR_SAFE, content.colorArgb)
        // The Safe card is interactive: Block + View details.
        assertEquals(
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS),
            content.actions,
        )
        assertEquals(
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS),
            content.fallbackActions,
        )
        assertNull(content.tapTarget.entryKey)
        assertEquals(content.title, content.fallbackLine)
        // Scope rule: destinations only — no scan/score text.
        val lower = (content.title + content.text + content.bigText).lowercase()
        for (forbidden in listOf("score", "scan", "points", "%")) {
            assertFalse(lower.contains(forbidden))
        }
    }

    @Test
    fun unknownCountryAndAppHonest() {
        // v2.1.9: a missing label falls back to the
        // package-derived name ("Chrome") — the island line
        // always names the requesting app.
        val content = LiveIslandContentBuilder.build(
            liveState(obs(country = null, app = null)), strings,
        )!!
        assertEquals("Chrome · 🌐 142.250.1.2 · Safe", content.title)
        assertEquals("Chrome · 🌐 · Safe", content.chipText)
        assertEquals("🌐 142.250.1.2 · Safe", content.cardTitle)
        assertEquals("Chrome — tap for details", content.text)
    }

    @Test
    fun displayOptionsFilterParts() {
        val noFlags = LiveIslandContentBuilder.build(
            liveState(), strings, LiveDisplayOptions(showFlags = false),
        )!!
        assertEquals("Chrome · 142.250.1.2 · Safe", noFlags.title)
        assertEquals("Chrome · Safe", noFlags.chipText)

        val hidden = LiveIslandContentBuilder.build(
            liveState(), strings,
            LiveDisplayOptions(addressVisibility = AddressVisibility.HIDDEN),
        )!!
        // No placeholder anywhere (Jit, 9 Dec 2026 15:21):
        // hidden address reads as the country; the island
        // line and card title carry app + flag + status.
        assertEquals("Chrome · 🇺🇸 United States · Safe", hidden.title)
        assertEquals("Chrome · 🇺🇸 · Safe", hidden.chipText)
        assertEquals("Chrome · 🇺🇸 · Safe", hidden.cardTitle)
        assertFalse(hidden.title.contains("Address hidden"))
        assertFalse(hidden.bigText.contains("Address hidden"))
        assertTrue(hidden.bigText.contains("Country: United States"))
        assertFalse(hidden.bigText.contains("142.250.1.2"))

        val domainOnly = LiveIslandContentBuilder.build(
            liveState(obs(host = "example.com")), strings,
            LiveDisplayOptions(addressVisibility = AddressVisibility.DOMAIN_ONLY),
        )!!
        assertTrue(domainOnly.title.contains("example.com"))
        assertFalse(domainOnly.bigText.contains("142.250.1.2"))

        val noApp = LiveIslandContentBuilder.build(
            liveState(), strings, LiveDisplayOptions(hideAppNames = true),
        )!!
        assertEquals("🇺🇸 142.250.1.2 · Safe", noApp.title)

        val noStatus = LiveIslandContentBuilder.build(
            liveState(), strings, LiveDisplayOptions(showStatusWord = false),
        )!!
        assertEquals("Chrome · 🇺🇸 142.250.1.2", noStatus.title)
    }

    @Test
    fun statusWordsPerVerdict() {
        assertTrue(
            LiveIslandContentBuilder.build(
                liveState(obs(verdict = LiveVerdict.USER_ALLOWED)), strings,
            )!!.title.endsWith("Allowed by you"),
        )
        assertTrue(
            LiveIslandContentBuilder.build(
                liveState(obs(verdict = LiveVerdict.USER_BLOCKED)), strings,
            )!!.title.endsWith("Blocked by you"),
        )
    }

    @Test
    fun warningContentRisky() {
        val entry = LiveIslandEntry.Risky(
            destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
            countryCode = "RU", appLabel = "Chrome",
            packageName = "com.android.chrome", dangerId = "feedmatch-1",
            createdAtMs = 0L,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(entry, totalEntries = 2, blockedCount = 1, untilMs = 10_000L),
            strings,
        )!!
        assertEquals("⚠ 🇷🇺 185.220.101.4 — blocked", content.title)
        // Island warning line: ⚠ReviewCount + app + flag +
        // status, no IP (Jit, 9 Dec 2026).
        assertEquals("⚠ Chrome · 🇷🇺 · Blocked", content.chipText)
        assertFalse(content.chipText.contains("185.220.101.4"))
        assertEquals("⚠ 🇷🇺 185.220.101.4 · Blocked", content.cardTitle)
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.actions,
        )
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED, LiveIslandAction.VIEW_DETAILS,
            ),
            content.fallbackActions,
        )
        assertEquals("risky:|185.220.101.4", content.tapTarget.entryKey)
        // Badge counts pending Reviews only; this blocked
        // warning has none, so no badge text.
        assertNull(content.badgeText)
        assertEquals(content.title, content.fallbackLine)
    }

    @Test
    fun warningContentDangerHonestBlocked() {
        val unblocked = LiveIslandEntry.Danger(
            dangerId = "live-risky-|185.220.101.4", kind = com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
            flavor = LiveDangerFlavor.RISKY, destKey = "|185.220.101.4",
            host = null, ip = "185.220.101.4", countryCode = "RU",
            appLabel = "Chrome", packageName = "com.android.chrome",
            createdAtMs = 0L, blocked = false, synthetic = true,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(unblocked, 1, 0, 10_000L), strings,
        )!!
        assertEquals("⚠ 🇷🇺 185.220.101.4 — not blocked", content.title)
        // Unblocked flagged = Review on the island (Jit, 9 Dec 2026).
        assertEquals("⚠ Chrome · 🇷🇺 · Review", content.chipText)
        // No direct allow on a danger card; Block acts
        // directly, Always allow goes through the panel
        // confirmation (spec §6 parity). View details keeps
        // the card interactive.
        assertEquals(
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS),
            content.actions,
        )
        assertEquals(
            listOf(
                LiveIslandAction.BLOCK,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.fallbackActions,
        )
    }

    @Test
    fun badgeContentOnLiveLine() {
        val content = LiveIslandContentBuilder.build(
            liveState(
                badge = LiveBadgeState(count = 3, topEntryKey = "risky:|185.220.101.4"),
                blockedCount = 2,
            ),
            strings,
        )!!
        assertEquals("⚠3 Chrome · 🇺🇸 · Safe", content.chipText)
        assertEquals("Danger 3", content.badgeText)
        assertEquals("risky:|185.220.101.4", content.badgeEntryKey)
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        // Review count headlines the card (Jit, 9 Dec 2026).
        assertTrue(content.text.contains("3 unresolved"))
        assertTrue(content.bigText.contains("3 unresolved"))
        // Badge = Review items: direct Block + View details.
        assertEquals(
            listOf(
                LiveIslandAction.BLOCK,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.actions,
        )
        // Tap opens the badge entry's panel.
        assertEquals("risky:|185.220.101.4", content.tapTarget.entryKey)
    }

    @Test
    fun allowedTransientContent() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.AllowedTransient(
                "185.220.101.4", 2_500L, null,
                appLabel = "Chrome", countryCode = "RU",
            ), strings,
        )!!
        // Island: ✓ + app + flag + Allowed, never the address.
        assertEquals("✓ Chrome · 🇷🇺 · Allowed", content.chipText)
        assertEquals("✓ Allowed · 185.220.101.4", content.title)
        assertEquals(LiveIslandContentBuilder.COLOR_ALLOWED, content.colorArgb)
    }

    @Test
    fun idleTextShown() {
        val content = LiveIslandContentBuilder.build(
            liveState(idle = true), strings,
        )!!
        assertEquals("Monitoring — no new connections", content.text)
    }

    @Test
    fun pillAlwaysCarriesAppFlagIpAndStatus() {
        // Jit, 9 Dec 2026 15:19–15:21: the island shows app +
        // flag + status only (no IP, no placeholder, never
        // scrolls); the notification title keeps the full
        // destination. Card titles stay within the shade budget.
        fun graphemes(text: String): Int =
            LiveIslandContentBuilder.graphemeCount(text)

        val live = LiveIslandContentBuilder.build(liveState(), strings)!!
        assertTrue(live.chipText.contains("Chrome"))
        assertTrue(live.chipText.contains("🇺🇸"))
        assertFalse(live.chipText.contains("142.250.1.2"))
        assertTrue(live.chipText.contains("Safe"))
        assertTrue(live.title.contains("142.250.1.2"))
        assertTrue(graphemes(live.cardTitle) <= LiveIslandContentBuilder.CARD_TITLE_MAX_GRAPHEMES)

        // IPv6: ellipsized in pill/card, full in title + panel.
        val v6 = LiveIslandContentBuilder.build(
            liveState(obs(country = "RU", ip = "2a02:6b8:23:1234:5678:9abc:def0:1111")), strings,
        )!!
        // Island carries no address at all now; the card
        // title ellipsizes the IPv6 within budget.
        assertFalse(v6.chipText.contains("2a02"))
        assertTrue(v6.chipText.contains("Safe"))
        assertTrue(v6.cardTitle.contains("…"))
        assertTrue(v6.title.contains("2a02:6b8:23:1234:5678:9abc:def0:1111"))
        assertTrue(graphemes(v6.cardTitle) <= LiveIslandContentBuilder.CARD_TITLE_MAX_GRAPHEMES)

        // Long domain (no IP known path uses host only via
        // DOMAIN_ONLY): ellipsized, status survives.
        val longHost = LiveIslandContentBuilder.build(
            liveState(obs(host = "very-long-subdomain.example-domain.com", ip = "142.250.1.2")),
            strings,
            LiveDisplayOptions(addressVisibility = AddressVisibility.DOMAIN_ONLY),
        )!!
        assertFalse(longHost.chipText.contains("example-domain"))
        assertTrue(longHost.chipText.endsWith("Safe"))
        assertTrue(longHost.cardTitle.contains("…"))
        assertTrue(graphemes(longHost.cardTitle) <= LiveIslandContentBuilder.CARD_TITLE_MAX_GRAPHEMES)

        // Badge pill: Review count + app + flag + status.
        val badge = LiveIslandContentBuilder.build(
            liveState(badge = LiveBadgeState(12, "risky:|x")), strings,
        )!!
        assertTrue(badge.chipText.startsWith("⚠12"))
        assertFalse(badge.chipText.contains("142.250.1.2"))

        // Warning pill: app + flag + Blocked, no IP.
        val warning = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(
                LiveIslandEntry.Risky(
                    destKey = "|1.2.3.4", host = null, ip = "1.2.3.4",
                    countryCode = "RU", appLabel = "Chrome",
                    packageName = "com.android.chrome", dangerId = null,
                    createdAtMs = 0L,
                ),
                totalEntries = 12, blockedCount = 12, untilMs = 0L,
            ),
            strings,
        )!!
        assertFalse(warning.chipText.contains("1.2.3.4"))
        assertTrue(warning.chipText.contains("Blocked"))
        assertTrue(warning.title.contains("1.2.3.4"))
        assertTrue(graphemes(warning.cardTitle) <= LiveIslandContentBuilder.CARD_TITLE_MAX_GRAPHEMES)
    }

    @Test
    fun ipFirstWhenHostKnown() {
        // Notification title: with host + IP known the line
        // leads with the IP; the domain stays in the expanded
        // address line. (The island shows no address.)
        val content = LiveIslandContentBuilder.build(
            liveState(obs(host = "example.com")), strings,
        )!!
        assertEquals("Chrome · 🇺🇸 142.250.1.2 · Safe", content.title)
        assertTrue(content.bigText.contains("example.com (142.250.1.2)"))
    }

    @Test
    fun flaggedCountryBlockedCarriesDecision() {
        // Jit, 9 Dec 2026: flagged-country traffic is blocked at
        // packet time; island + notification carry the decision.
        val blocked = LiveIslandEntry.Danger(
            dangerId = "flagged-com.android.chrome",
            kind = com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
            flavor = LiveDangerFlavor.FLAGGED_COUNTRY, destKey = "|37.9.64.225",
            host = null, ip = "37.9.64.225", countryCode = "RU",
            appLabel = "Chrome", packageName = "com.android.chrome",
            createdAtMs = 0L, blocked = true, synthetic = false,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(blocked, 1, 1, 10_000L), strings,
        )!!
        assertEquals("⚠ Chrome · 🇷🇺 · Blocked", content.chipText)
        assertTrue(content.title.contains("37.9.64.225"))
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.actions,
        )
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.ALLOW_ADDRESS,
                LiveIslandAction.KEEP_BLOCKED, LiveIslandAction.VIEW_DETAILS,
            ),
            content.fallbackActions,
        )
        // Panel: Allow once / Always allow (confirmed) / Keep
        // blocked / View details.
        val panel = IslandPanelBuilder.build(blocked, null)!!
        assertEquals(PanelClassification.FLAGGED_COUNTRY, panel.classification)
        assertTrue(panel.blocked)
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.ALLOW_ADDRESS,
                LiveIslandAction.KEEP_BLOCKED, LiveIslandAction.VIEW_DETAILS,
            ),
            panel.actions.map { it.action },
        )
        assertTrue(
            panel.actions.first { it.action == LiveIslandAction.ALLOW_ADDRESS }
                .requiresConfirmation,
        )
        // Legacy unblocked flagged entry still offers Block.
        val unblocked = blocked.copy(blocked = false)
        val legacy = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(unblocked, 1, 0, 10_000L), strings,
        )!!
        assertEquals(
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS),
            legacy.actions,
        )
    }

    @Test
    fun scanShieldCountStaysSeparateFromNetworkBadge() {
        // #12: ⚠N = pending network reviews; 🛡N = scan
        // threats. Both visible, never merged into one count.
        val badge = LiveBadgeState(
            count = 2, topEntryKey = "danger:flagged-com.android.chrome",
            topEntryBlocked = true,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs(), idle = false, badge = badge,
                blockedCount = 2, scanThreatCount = 12,
            ),
            strings,
        )!!
        assertTrue(content.chipText.startsWith("⚠2 "))
        assertTrue(content.chipText.endsWith(" 🛡12"))
        assertEquals(12, content.scanThreatCount)
        assertTrue(content.bigText.contains("🛡 12 scan threats"))
        assertTrue(content.bigText.contains("2 unresolved"))
        assertTrue(LiveIslandAction.VIEW_THREATS in content.actions)
        assertTrue(LiveIslandAction.VIEW_THREATS in content.fallbackActions)
        // No scan threats: no shield segment, no action.
        val clean = LiveIslandContentBuilder.build(liveState(), strings)!!
        assertFalse(clean.chipText.contains("🛡"))
        assertFalse(LiveIslandAction.VIEW_THREATS in clean.actions)
    }

    @Test
    fun unknownAddressShowsCountryNeverPlaceholder() {
        // Jit, 9 Dec 2026 15:34 (ChatGPT → GB, address
        // unknown): no "Address hidden" in title, island, or
        // body — app + flag + country + status instead.
        val content = LiveIslandContentBuilder.build(
            liveState(obs(country = "GB", ip = "", host = null, app = "ChatGPT")),
            strings,
        )!!
        assertFalse(content.title.contains("Address hidden"))
        assertFalse(content.chipText.contains("Address hidden"))
        assertFalse(content.cardTitle.contains("Address hidden"))
        assertFalse(content.bigText.contains("Address hidden"))
        assertTrue(content.title.contains("ChatGPT"))
        assertTrue(content.title.contains("🇬🇧"))
        assertEquals("ChatGPT · 🇬🇧 · Safe", content.chipText)
        assertTrue(content.bigText.contains("Country:"))
    }

    @Test
    fun shortTextFitsPillAndExpandedTitleBalanced() {
        // Jit, 9 Dec 2026 design fix: the pill's short text
        // is flag + status (+ counts), grapheme-capped so it
        // never clips into a logo-only side; the expanded
        // title carries app + flag + country + status.
        // v2.1.9 (Jit, 10 Dec 2026): the requesting app's
        // short name rides the pill too — the island must
        // identify whose connection it shows.
        val live = LiveIslandContentBuilder.build(liveState(), strings)!!
        assertEquals("Chrome 🇺🇸 Safe", live.shortText)
        assertEquals("Chrome · 🇺🇸 United States · Safe", live.expandedTitle)
        assertTrue(
            LiveIslandContentBuilder.graphemeCount(live.shortText) <=
                LiveIslandContentBuilder.SHORT_TEXT_MAX_GRAPHEMES,
        )
        assertTrue(
            LiveIslandContentBuilder.graphemeCount(live.expandedTitle) <=
                LiveIslandContentBuilder.EXPANDED_TITLE_MAX_GRAPHEMES,
        )

        // Pending Reviews + scan threats ride the short text.
        val badge = LiveIslandContentBuilder.build(
            liveState(
                badge = LiveBadgeState(count = 2, topEntryKey = "risky:|x"),
                blockedCount = 1,
            ),
            strings,
        )!!
        assertEquals("⚠2 Chrome 🇺🇸 Safe", badge.shortText)
        // Review count is the card headline.
        assertTrue(badge.text.contains("2 unresolved"))

        // Warning: ⚠ + flag + Blocked; expanded names the app.
        val warning = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(
                LiveIslandEntry.Risky(
                    destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
                    countryCode = "RU", appLabel = "Chrome",
                    packageName = "com.android.chrome", dangerId = "feedmatch-1",
                    createdAtMs = 0L,
                ),
                totalEntries = 2, blockedCount = 1, untilMs = 10_000L,
                reviewCount = 1, reviewTopEntryKey = "risky:|185.220.101.4",
            ),
            strings,
        )!!
        // Warning: ⚠ + app (fit-ellipsized) + flag + Blocked;
        // expanded names the app in full.
        assertEquals("⚠1 Ch… 🇷🇺 Blocked", warning.shortText)
        assertEquals("⚠ Chrome · 🇷🇺 Russia · Blocked", warning.expandedTitle)

        // Long app names ellipsize in the expanded title;
        // flag + status survive.
        val longApp = LiveIslandContentBuilder.build(
            liveState(obs(app = "A Very Long Application Name Indeed")),
            strings,
        )!!
        assertTrue(
            LiveIslandContentBuilder.graphemeCount(longApp.expandedTitle) <=
                LiveIslandContentBuilder.EXPANDED_TITLE_MAX_GRAPHEMES,
        )
        assertTrue(longApp.expandedTitle.contains("🇺🇸"))
        assertTrue(longApp.expandedTitle.endsWith("Safe"))
        // v2.1.9: the pill carries the app name ellipsized,
        // never the full long name.
        assertTrue(longApp.shortText.startsWith("A Very"))
        assertFalse(longApp.shortText.contains("Very Long"))
        assertTrue(
            LiveIslandContentBuilder.graphemeCount(longApp.shortText) <=
                LiveIslandContentBuilder.SHORT_TEXT_MAX_GRAPHEMES,
        )
    }

    @Test
    fun hiddenBuildsNull() {
        assertNull(LiveIslandContentBuilder.build(LiveIslandUiState.Hidden, strings))
    }

    // -- Expanded panel view -----------------------------------------------------

    @Test
    fun expandedPanelViewFields() {
        val entry = LiveIslandEntry.Risky(
            destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
            countryCode = "RU", appLabel = "Chrome",
            packageName = "com.android.chrome", dangerId = "feedmatch-1",
            createdAtMs = 60_000L,
        )
        val panel = LiveIslandPanelBuilder.buildPanel(
            LiveIslandUiState.Warning(entry, 1, 1, 10_000L), strings,
        )!!
        assertEquals("Chrome", panel.appLabel)
        assertEquals("185.220.101.4", panel.ip)
        assertEquals("Russia", panel.countryName)
        assertTrue(panel.classification.lowercase().contains("risky"))
        assertEquals("Blocked", panel.status)
        assertEquals(60_000L, panel.detectionTimeMs)
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE, LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED, LiveIslandAction.VIEW_DETAILS,
            ),
            panel.actions,
        )
        assertTrue(panel.confirmationRequired) // Always allow confirms

        val safe = LiveIslandPanelBuilder.buildPanel(liveState(), strings)!!
        assertFalse(safe.actions.contains(LiveIslandAction.ALLOW_ONCE))
        assertFalse(safe.actions.contains(LiveIslandAction.KEEP_BLOCKED))
        assertFalse(safe.confirmationRequired)
    }

    @Test
    fun allowPolicyMatrix() {
        assertTrue(IslandAllowPolicy.requiresConfirmation(malicious = true, permanent = false))
        assertTrue(IslandAllowPolicy.requiresConfirmation(malicious = false, permanent = true))
        assertFalse(IslandAllowPolicy.requiresConfirmation(malicious = false, permanent = false))
    }
}
