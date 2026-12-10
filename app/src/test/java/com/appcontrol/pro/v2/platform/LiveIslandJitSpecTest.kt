package com.appcontrol.pro.v2.platform

import android.app.Notification
import android.app.NotificationManager
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.FirewallPolicyProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.GraphicsMode

/**
 * Jit-spec island tests (v2.1.4 Worker C) against landed APIs:
 * normal capsule (shield + app + flag + IP + Safe), Danger-N
 * badge persistence + tap target, expanded panel fields and
 * blocked-only actions, confirmation rules, narrow allow
 * scoping, enhanced notification + update-in-place, settings
 * customization (flags / IP-domain / speed / privacy),
 * lock-screen privacy.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class LiveIslandJitSpecTest {

    private val context get() = RuntimeEnvironment.getApplication()
    private val strings get() = AndroidLiveIslandStrings(context)

    private fun obs(
        ip: String,
        verdict: LiveVerdict = LiveVerdict.NORMAL,
        country: String? = "US",
        app: String = "Chrome",
    ): DestObservation = DestObservation(
        destKey = liveDestKey(null, ip),
        host = null,
        ip = ip,
        countryCode = country,
        appLabel = app,
        packageName = "com.android.chrome",
        verdict = verdict,
        lastSeenMs = 100,
    )

    private fun riskyEntry(): LiveIslandEntry.Risky = LiveIslandEntry.Risky(
        createdAtMs = 100,
        destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
        host = "evil-c2.example",
        ip = "185.220.101.4",
        countryCode = "RU",
        appLabel = "Chrome",
        packageName = "com.android.chrome",
        dangerId = "feedmatch-1",
    )

    @Test
    fun normalCapsuleShowsAppFlagIpSafe() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("142.250.1.2"),
                idle = false,
                badge = null,
                blockedCount = 0,
            ),
            strings,
        )!!
        val all = listOf(
            content.chipText, content.title, content.text, content.bigText,
        ).joinToString("\n")
        assertTrue("capsule names the app: $all", all.contains("Chrome"))
        assertTrue("capsule shows the IP: $all", all.contains("142.250.1.2"))
        assertTrue(
            "capsule shows Safe status: $all",
            all.lowercase().contains("safe"),
        )
        // Jit, 9 Dec 2026 15:19: the island shows app + flag
        // + status only — NO IP on the island (the IP lives
        // in the notification title, asserted above).
        assertTrue(
            "pill carries flag: ${content.chipText}",
            content.chipText.contains("🇺🇸"),
        )
        assertFalse(
            "pill carries no IP: ${content.chipText}",
            content.chipText.contains("142.250.1.2"),
        )
        assertTrue(
            "notification title carries IP: ${content.title}",
            content.title.contains("142.250.1.2"),
        )
        assertTrue(
            "pill carries Safe: ${content.chipText}",
            content.chipText.lowercase().contains("safe"),
        )
        assertTrue(
            "pill names the app: ${content.chipText}",
            content.chipText.contains("Chrome"),
        )
        for (forbidden in listOf("score", "scan", "points", "%")) {
            assertFalse(
                "live line must not carry '$forbidden': $all",
                all.lowercase().contains(forbidden),
            )
        }
    }

    @Test
    fun badgePersistsAfterWarningWithCountAndTapTarget() {
        val badge = LiveBadgeState(count = 2, topEntryKey = riskyEntry().key)
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("142.250.1.2"),
                idle = false,
                badge = badge,
                blockedCount = 1,
            ),
            strings,
        )!!
        assertNotNull("Danger-N badge text present", content.badgeText)
        assertTrue(
            "badge carries the count: ${content.badgeText}",
            content.badgeText!!.contains("2"),
        )
        assertEquals(
            "badge tap targets the top entry",
            riskyEntry().key, content.badgeEntryKey,
        )
        // Live line itself stays the normal destination line.
        assertTrue(content.title.contains("142.250.1.2"))
    }

    @Test
    fun warningContentIsRedWithBlockedState() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(
                entry = riskyEntry(),
                totalEntries = 1,
                blockedCount = 1,
                untilMs = 10_100,
            ),
            strings,
        )!!
        assertEquals(
            LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb,
        )
        val all = (content.title + content.text).lowercase()
        assertTrue("warning states blocked: $all", all.contains("blocked"))
        assertTrue(
            "warning names destination: $all",
            all.contains("185.220.101.4") || all.contains("evil-c2"),
        )
    }

    @Test
    fun expandedPanelFieldsAndBlockedOnlyActions() {
        val panel = IslandPanelBuilder.build(riskyEntry(), null)!!
        assertEquals("Chrome", panel.appLabel)
        assertEquals("185.220.101.4", panel.ip)
        assertEquals("RU", panel.countryCode)
        assertEquals(PanelClassification.RISKY_BLOCKED, panel.classification)
        assertTrue(panel.blocked)
        assertNotNull(panel.detectionTimeMs)
        val actions = panel.actions.map { it.action }
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            actions,
        )
        // Safe panel: no allow actions (nothing blocked).
        val safe = IslandPanelBuilder.build(null, obs("142.250.1.2"))!!
        assertEquals(PanelClassification.SAFE, safe.classification)
        assertFalse(safe.blocked)
        assertTrue(
            "safe panel must not offer allow actions: ${safe.actions}",
            safe.actions.none {
                it.action == LiveIslandAction.ALLOW_ONCE ||
                    it.action == LiveIslandAction.KEEP_BLOCKED
            },
        )
    }

    @Test
    fun maliciousOverrideAndPermanentExceptionNeedConfirmation() {
        assertTrue(IslandAllowPolicy.requiresConfirmation(true, false))
        assertTrue(IslandAllowPolicy.requiresConfirmation(false, true))
        assertFalse(IslandAllowPolicy.requiresConfirmation(false, false))
        val malicious = IslandPanelBuilder.actionsFor(
            PanelClassification.MALICIOUS,
        )
        val allowOnce = malicious.firstOrNull {
            it.action == LiveIslandAction.ALLOW_ONCE
        }
        if (allowOnce != null) {
            assertTrue(
                "malicious override needs confirmation",
                allowOnce.requiresConfirmation && allowOnce.maliciousConfirmation,
            )
        }
        val risky = IslandPanelBuilder.actionsFor(
            PanelClassification.RISKY_BLOCKED,
        )
        val always = risky.first { it.action == LiveIslandAction.ALLOW_ALWAYS }
        assertTrue(
            "permanent exception needs confirmation",
            always.requiresConfirmation,
        )
        val once = risky.first { it.action == LiveIslandAction.ALLOW_ONCE }
        assertFalse("plain allow once is direct", once.requiresConfirmation)
    }

    @Test
    fun allowScopingIsNarrow() {
        val provider = FirewallPolicyProvider(context)
        runBlocking {
            provider.allowDestination("evil-c2.example", "185.220.101.4")
        }
        assertEquals(
            DestinationDecision.ALLOW,
            provider.decisionFor("evil-c2.example", "185.220.101.4"),
        )
        assertEquals(
            "allow must not leak to other destinations",
            DestinationDecision.NONE,
            provider.decisionFor("other.example", "203.0.113.9"),
        )
    }

    @Test
    fun settingsCustomizationAffectsContent() {
        val state = LiveIslandUiState.Live(
            displayed = obs("142.250.1.2"),
            idle = false,
            badge = null,
            blockedCount = 0,
        )
        val withFlags = LiveIslandContentBuilder.build(
            state, strings, LiveDisplayOptions(showFlags = true),
        )!!
        val withoutFlags = LiveIslandContentBuilder.build(
            state, strings, LiveDisplayOptions(showFlags = false),
        )!!
        assertTrue(
            "flag toggle changes the chip",
            withFlags.chipText != withoutFlags.chipText ||
                withFlags.title != withoutFlags.title,
        )
        val hidden = LiveIslandContentBuilder.build(
            state, strings,
            LiveDisplayOptions(addressVisibility = AddressVisibility.HIDDEN),
        )!!
        assertFalse(
            "address hidden when the user hides IPs: ${hidden.title}",
            hidden.title.contains("142.250.1.2"),
        )
    }

    @Test
    fun notificationUpdatesInPlaceAndLockScreenPrivate() {
        LiveIsland.ensureChannel(context)
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("142.250.1.2", app = "Instagram"),
                idle = false,
                badge = null,
                blockedCount = 0,
            ),
            strings,
        )!!
        val render = LiveIslandRender(
            state = LiveIslandUiState.Live(
                displayed = obs("142.250.1.2", app = "Instagram"),
                idle = false,
                badge = null,
                blockedCount = 0,
            ),
            presentation = IslandPresentation.NATIVE,
            promoted = true,
            mode = IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = false,
            overlayRestricted = false,
            needsOverlayPermission = false,
            nativePreferredOverCustom = false,
            displayOptions = LiveDisplayOptions(),
            fallbackActive = false,
        )
        val notification = LiveIsland.buildNativeNotification(
            context, render, content,
        )
        assertEquals(
            "lock screen must not leak traffic data by default",
            Notification.VISIBILITY_PRIVATE, notification.visibility,
        )
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.notify(LiveIsland.NOTIF_ID, notification)
        manager.notify(LiveIsland.NOTIF_ID, notification)
        val posted = Shadows.shadowOf(manager).allNotifications
        assertEquals("same id updates in place", 1, posted.size)
        val text = notification.extras
            .getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        assertTrue(
            "notification carries destination data: $text",
            text.contains("Instagram") || text.contains("142.250.1.2"),
        )
    }

    @Test
    fun malwarePanelOffersNoDirectAllow() {
        val danger = LiveIslandEntry.Danger(
            createdAtMs = 100,
            dangerId = "malware-1",
            kind = DangerKind.NETWORK_THREAT_FEED,
            flavor = LiveDangerFlavor.MALWARE,
            destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
            host = "evil-c2.example",
            ip = "185.220.101.4",
            countryCode = "RU",
            appLabel = "Chrome",
            packageName = "com.android.chrome",
            blocked = true,
        )
        val panel = IslandPanelBuilder.build(danger, null)!!
        assertEquals(PanelClassification.MALICIOUS, panel.classification)
        for (spec in panel.actions) {
            if (spec.action == LiveIslandAction.ALLOW_ONCE ||
                spec.action == LiveIslandAction.ALLOW_ALWAYS
            ) {
                assertTrue(
                    "malicious allow always confirms",
                    spec.requiresConfirmation,
                )
            }
        }
        // ThreatCategory import anchor for danger-event parity.
        assertEquals(ThreatCategory.MALWARE.name, "MALWARE")
    }
}
