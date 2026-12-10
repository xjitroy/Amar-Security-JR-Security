package com.appcontrol.pro.v2.platform

import android.app.Notification
import android.app.NotificationManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * Live island content + native notification contract tests
 * (v2.1.4 Worker C): destination-only live line, risky red +
 * Allow distinct from details, danger no direct Allow,
 * fallback action parity, promoted ongoing notification with
 * LOW silent channel (DND never bypassed), lock-screen private.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class LiveIslandNotificationTest {

    private val context get() = RuntimeEnvironment.getApplication()
    private val strings get() = AndroidLiveIslandStrings(context)

    private fun obs(
        ip: String,
        verdict: LiveVerdict = LiveVerdict.NORMAL,
        country: String? = "IN",
    ): DestObservation = DestObservation(
        destKey = liveDestKey(null, ip),
        host = null,
        ip = ip,
        countryCode = country,
        appLabel = "Chrome",
        packageName = "com.android.chrome",
        verdict = verdict,
        lastSeenMs = 100,
    )

    private fun riskyEntry(): LiveIslandEntry.Risky = LiveIslandEntry.Risky(
        destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
        host = "evil-c2.example",
        ip = "185.220.101.4",
        countryCode = "RU",
        appLabel = "Chrome",
        packageName = "com.android.chrome",
        dangerId = "feedmatch-1",
        createdAtMs = 100,
    )

    private fun render(state: LiveIslandUiState): LiveIslandRender =
        LiveIslandRender(
            state = state,
            presentation = IslandPresentation.NATIVE,
            promoted = true,
            mode = IslandPresentationMode.AUTOMATIC,
            needsOverlayPermission = false,
            nativePreferredOverCustom = false,
            nativeSupported = true,
            overlayPermitted = false,
            overlayRestricted = false,
            displayOptions = LiveDisplayOptions(),
            fallbackActive = false,
        )

    @Test
    fun liveLineCarriesDestinationDataOnly() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("142.250.1.2"),
                idle = false,
                badge = null,
                blockedCount = 0,
            ),
            strings,
        )!!
        val line = content.title.lowercase()
        assertTrue("line carries the IP: ${content.title}", line.contains("142.250.1.2"))
        for (forbidden in listOf(
            "score", "scan", "scanning", "points", "protected",
            "threats blocked", "%",
        )) {
            assertFalse(
                "live line must not carry '$forbidden': ${content.title}",
                line.contains(forbidden),
            )
        }
        assertEquals(
            "fallback line mirrors the island title",
            content.title, content.fallbackLine,
        )
        // Safe card is interactive (Jit, 9 Dec 2026): Block +
        // View details; the island carries app + flag +
        // status, the notification title carries the IP.
        assertEquals(
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS),
            content.actions,
        )
        assertTrue(
            "island carries app + flag + status, no IP: ${content.chipText}",
            content.chipText.contains("Chrome") &&
                content.chipText.contains("🇮🇳") &&
                content.chipText.lowercase().contains("safe") &&
                !content.chipText.contains("142.250.1.2"),
        )
        assertTrue(
            "card title carries IP + status, no truncation risk: ${content.cardTitle}",
            content.cardTitle.contains("142.250.1.2") &&
                content.cardTitle.lowercase().contains("safe"),
        )
    }

    @Test
    fun placeholderAndUnknownCountryAreHonest() {
        val placeholder = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = null, idle = false, badge = null, blockedCount = 0,
            ),
            strings,
        )!!
        assertTrue(placeholder.title.isNotBlank())
        val unknown = LiveIslandContentBuilder.build(
            LiveIslandUiState.Live(
                displayed = obs("203.0.113.9", country = null),
                idle = false, badge = null, blockedCount = 0,
            ),
            strings,
        )!!
        assertTrue(
            "unknown country stays honest: ${unknown.bigText}",
            unknown.bigText.lowercase().contains("unknown") ||
                unknown.chipText.contains("🌐"),
        )
    }

    @Test
    fun riskyWarningRedWithAllowAndFallbackParity() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(
                entry = riskyEntry(),
                totalEntries = 1,
                blockedCount = 1,
                untilMs = 10_100,
            ),
            strings,
        )!!
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        assertTrue(
            "island offers Allow once: ${content.actions}",
            LiveIslandAction.ALLOW_ONCE in content.actions,
        )
        assertTrue(
            "Allow is distinct from the details tap target",
            content.tapTarget.entryKey == riskyEntry().key,
        )
        // Fallback expanded actions: full parity set.
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.fallbackActions,
        )
        val all = (content.title + content.text).lowercase()
        assertTrue(all.contains("blocked"))
    }

    @Test
    fun dangerWarningSiteMalwareCarriesIslandDecision() {
        // v2.1.9 (Jit, 10 Dec 2026): a feed-matched
        // malicious site is blocked + warned, and the
        // island itself carries the decision — Allow
        // (confirmation-routed, never silent) / Keep
        // blocked. App-level malware keeps no-Allow
        // (covered in V219 tests).
        val danger = LiveIslandEntry.Danger(
            dangerId = "malware-1",
            kind = com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
            flavor = LiveDangerFlavor.MALWARE,
            destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
            host = "evil-c2.example",
            ip = "185.220.101.4",
            countryCode = "RU",
            appLabel = "Chrome",
            packageName = "com.android.chrome",
            createdAtMs = 100,
            blocked = true,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(
                entry = danger,
                totalEntries = 3,
                blockedCount = 2,
                untilMs = 10_100,
                reviewCount = 3,
            ),
            strings,
        )!!
        assertEquals(LiveIslandContentBuilder.COLOR_DANGER, content.colorArgb)
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.actions,
        )
        assertEquals(
            listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.fallbackActions,
        )
        assertTrue(
            "chip carries the count: ${content.chipText}",
            content.chipText.contains("3"),
        )
    }

    @Test
    fun allowedTransientContent() {
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.AllowedTransient(
                destinationLabel = "185.220.101.4",
                expiresAtMs = 2_600,
                badge = null,
            ),
            strings,
        )!!
        assertEquals(LiveIslandContentBuilder.COLOR_ALLOWED, content.colorArgb)
        assertTrue(
            "allowed state is stated: ${content.title}",
            content.title.lowercase().contains("allow"),
        )
    }

    @Test
    fun nativeNotificationContract() {
        LiveIsland.ensureChannel(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        val channel = manager.getNotificationChannel(LiveIsland.CHANNEL_ID)
        assertNotNull(channel)
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        assertFalse("DND never bypassed", channel.canBypassDnd())

        val state = LiveIslandUiState.Warning(
            entry = riskyEntry(),
            totalEntries = 1,
            blockedCount = 1,
            untilMs = 10_100,
        )
        val content = LiveIslandContentBuilder.build(state, strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(state), content,
        )
        assertEquals(LiveIsland.CHANNEL_ID, notification.channelId)
        assertTrue(
            "ongoing",
            notification.flags and Notification.FLAG_ONGOING_EVENT != 0,
        )
        assertEquals(Notification.VISIBILITY_PRIVATE, notification.visibility)
        assertTrue(
            "Allow action present on the notification",
            notification.actions.any {
                it.title.toString().lowercase().contains("allow")
            },
        )
        assertNotNull("dismiss intent present", notification.deleteIntent)
        val title = notification.extras
            .getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        assertTrue(
            "notification title carries the blocked state: $title",
            title.lowercase().contains("blocked") ||
                title.contains("185.220.101.4"),
        )
    }
}
