package com.appcontrol.pro.v2.platform

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.FirewallPolicyProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows

/**
 * Live Monitoring Island Android-layer tests (v2.1.4 Worker K):
 * channel/DND, native Live Update structure, lock-screen
 * privacy, settings persistence + independence, receiver
 * decisions (allow once session-only vs always persisted).
 */
@RunWith(RobolectricTestRunner::class)
class LiveIslandRobolectricTest {

    private val context: Context get() = RuntimeEnvironment.getApplication()

    private fun render(
        state: LiveIslandUiState,
        presentation: IslandPresentation = IslandPresentation.NATIVE,
        promoted: Boolean = true,
    ) = LiveIslandRender(
        state = state,
        presentation = presentation,
        promoted = promoted,
        mode = IslandPresentationMode.AUTOMATIC,
        needsOverlayPermission = false,
        nativePreferredOverCustom = false,
        nativeSupported = true,
        overlayPermitted = false,
        overlayRestricted = false,
        displayOptions = LiveDisplayOptions(),
        fallbackActive = presentation == IslandPresentation.NOTIFICATION,
    )

    private fun liveState() = LiveIslandUiState.Live(
        displayed = DestObservation(
            destKey = liveDestKey(null, "142.250.1.2"), host = null,
            ip = "142.250.1.2", countryCode = "US", appLabel = "Chrome",
            packageName = "com.android.chrome", verdict = LiveVerdict.NORMAL,
            lastSeenMs = 0L,
        ),
        idle = false, badge = null, blockedCount = 0,
    )

    @Test
    fun channelLowSilentNoBypass() {
        LiveIsland.ensureChannel(context)
        val nm = context.getSystemService(NotificationManager::class.java)
        val channel = nm.getNotificationChannel(LiveIsland.CHANNEL_ID)
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        assertEquals(null, channel.sound)
        assertFalse(channel.shouldVibrate())
        assertFalse(channel.canBypassDnd())
    }

    @Test
    fun nativeNotificationPromotedStructure() {
        LiveIsland.ensureChannel(context)
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(liveState(), strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(liveState()), content,
        )
        assertTrue(NotificationCompat.isRequestPromotedOngoing(notification))
        // Pill short text (v2.1.9): app + flag + status,
        // grapheme-capped — the pill names the requesting app.
        assertEquals(
            "Chrome 🇺🇸 Safe",
            NotificationCompat.getShortCriticalText(notification),
        )
        assertTrue(notification.flags and Notification.FLAG_ONGOING_EVENT != 0)
        // Expanded title: app + flag + country + status.
        assertEquals(
            "Chrome · 🇺🇸 United States · Safe",
            notification.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString(),
        )
        // Safe card actions: Block + View details.
        assertEquals(
            listOf("Turn off island", "Block", "View details"),
            notification.actions.map { it.title.toString() },
        )
        assertEquals(Notification.VISIBILITY_PRIVATE, notification.visibility)
        // Public (lock-screen) version carries no traffic data.
        val publicText = notification.publicVersion?.extras
            ?.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        assertFalse(publicText.contains("142.250.1.2"))
        assertFalse(publicText.contains("Chrome"))
        assertEquals(null, notification.fullScreenIntent)
    }

    @Test
    fun nativeNotificationDemotedDuringThreatWindow() {
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(liveState(), strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(liveState(), promoted = false), content,
        )
        assertFalse(NotificationCompat.isRequestPromotedOngoing(notification))
    }

    @Test
    fun nativeWarningActionsAllowOnceAndKeepBlocked() {
        val entry = LiveIslandEntry.Risky(
            destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
            countryCode = "RU", appLabel = "Chrome",
            packageName = "com.android.chrome", dangerId = "feedmatch-1",
            createdAtMs = 0L,
        )
        val state = LiveIslandUiState.Warning(entry, 1, 1, 10_000L)
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(state, strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(state), content,
        )
        val titles = notification.actions.map { it.title.toString() }
        assertEquals(
            listOf("Turn off island", "Allow once", "Keep blocked", "View details"),
            titles,
        )
        // v2.1.9: the pill names the requesting app
        // (fit-ellipsized) beside flag + status.
        assertEquals(
            "⚠ Chr… 🇷🇺 Blocked",
            NotificationCompat.getShortCriticalText(notification),
        )
    }

    @Test
    fun dismissalBadgePunchesThrough() {
        // Spec §5: swipe-dismiss is honored for the live line
        // only — a warning or unresolved badge stays visible.
        val badge = LiveBadgeState(count = 2, topEntryKey = "risky:|185.220.101.4")
        val liveWithBadge = LiveIslandUiState.Live(
            displayed = liveState().displayed, idle = false,
            badge = badge, blockedCount = 1,
        )
        assertTrue(LiveIsland.badgePunchesThroughDismissal(liveWithBadge))
        assertFalse(LiveIsland.badgePunchesThroughDismissal(liveState()))
        val warning = LiveIslandUiState.Warning(
            entry = LiveIslandEntry.Risky(
                destKey = "|185.220.101.4", host = null, ip = "185.220.101.4",
                countryCode = "RU", appLabel = "Chrome",
                packageName = "com.android.chrome", dangerId = "feedmatch-1",
                createdAtMs = 0L,
            ),
            totalEntries = 1, blockedCount = 1, untilMs = 10_000L,
        )
        assertTrue(LiveIsland.badgePunchesThroughDismissal(warning))
        assertFalse(
            LiveIsland.badgePunchesThroughDismissal(LiveIslandUiState.Hidden),
        )
        // Native card for a dismissed capsule with a badge:
        // still promoted, chip carries ⚠N, danger actions stay.
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(liveWithBadge, strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context,
            render(liveWithBadge).copy(capsuleDismissed = true),
            content,
        )
        assertTrue(NotificationCompat.isRequestPromotedOngoing(notification))
        assertEquals(
            "⚠2 Chrome 🇺🇸 Safe",
            NotificationCompat.getShortCriticalText(notification),
        )
        // Danger actions stay on the card content (the native
        // builder resolves their target through the live
        // engine, which this unit test does not populate).
        // Problem 7: blocked = Threat; after dismissal the
        // island returns to the live line and the Threat
        // stays actionable in the Blocked list + panel.
        assertEquals(
            listOf(
                LiveIslandAction.BLOCK,
                LiveIslandAction.VIEW_DETAILS,
            ),
            content.actions,
        )
        assertTrue(
            "island returns to the live line: ${content.chipText}",
            content.chipText.contains("Safe"),
        )
    }

    @Test
    fun updateInPlaceSameId() {
        LiveIsland.ensureChannel(context)
        val nm = context.getSystemService(NotificationManager::class.java)
        val strings = AndroidLiveIslandStrings(context)
        val first = LiveIsland.buildNativeNotification(
            context, render(liveState()),
            LiveIslandContentBuilder.build(liveState(), strings)!!,
        )
        nm.notify(LiveIsland.NOTIF_ID, first)
        val secondState = LiveIslandUiState.Live(
            displayed = DestObservation(
                destKey = liveDestKey("reels-cdn.example", "203.0.113.9"),
                host = "reels-cdn.example", ip = "203.0.113.9",
                countryCode = "IN", appLabel = "Instagram",
                packageName = "com.instagram.android", verdict = LiveVerdict.NORMAL,
                lastSeenMs = 1_000L,
            ),
            idle = false, badge = null, blockedCount = 0,
        )
        val second = LiveIsland.buildNativeNotification(
            context, render(secondState),
            LiveIslandContentBuilder.build(secondState, strings)!!,
        )
        nm.notify(LiveIsland.NOTIF_ID, second)
        val active = Shadows.shadowOf(nm).allNotifications
        assertEquals(1, active.size)
        // Expanded title: app + flag + country + status;
        // the IP lives in the expanded text (Jit, 9 Dec 2026).
        val title = active[0].extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        assertTrue(title!!.contains("Instagram"))
        assertTrue(title.lowercase().contains("safe"))
        val bigText = active[0].extras
            .getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        assertTrue(bigText.contains("Instagram"))
        assertTrue(bigText.contains("reels-cdn.example"))
        assertTrue(bigText.contains("203.0.113.9"))
    }

    @Test
    fun settingsDefaultAutomaticAndPersist() {
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            LiveIslandSettings.mode(context),
        )
        LiveIslandSettings.setMode(context, IslandPresentationMode.CUSTOM)
        assertEquals(
            IslandPresentationMode.CUSTOM,
            LiveIslandSettings.mode(context),
        )
        LiveIslandSettings.setShowFlags(context, false)
        assertFalse(LiveIslandSettings.displayOptions(context).showFlags)
        LiveIslandSettings.setUpdateSpeed(context, LiveUpdateSpeed.FAST)
        assertEquals(LiveUpdateSpeed.FAST, LiveIslandSettings.updateSpeed(context))
        assertTrue(LiveIslandSettings.hideOnLockScreen(context))
    }

    @Test
    fun twoSystemsIndependentPrefs() {
        // Threat toggle never touches live-island prefs and vice versa.
        IslandSettings.setEnabled(context, false)
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            LiveIslandSettings.mode(context),
        )
        LiveIslandSettings.setMode(context, IslandPresentationMode.OFF)
        assertFalse(IslandSettings.isEnabled(context))
        IslandSettings.setEnabled(context, true)
        assertEquals(
            IslandPresentationMode.OFF,
            LiveIslandSettings.mode(context),
        )
    }

    @Test
    fun allowOnceIsSessionOnlyAlwaysPersists() = runBlocking {
        val provider = FirewallPolicyProvider(context)
        provider.allowOnce("risky.example", "185.220.101.4")
        assertEquals(
            DestinationDecision.ALLOW,
            provider.decisionFor("risky.example", "185.220.101.4"),
        )
        assertTrue(provider.isAllowOnce("risky.example", "185.220.101.4"))
        // Not persisted: a fresh provider (process restart) has no exception.
        val restarted = FirewallPolicyProvider(context)
        assertEquals(
            DestinationDecision.NONE,
            restarted.decisionFor("risky.example", "185.220.101.4"),
        )
        // Monitoring stop clears the session exception.
        provider.clearAllowOnce()
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor("risky.example", "185.220.101.4"),
        )
        // Always allow persists across providers.
        provider.allowDestination("risky.example", "185.220.101.4")
        assertEquals(
            DestinationDecision.ALLOW,
            FirewallPolicyProvider(context).decisionFor("risky.example", "185.220.101.4"),
        )
        // Narrow scoping: other destinations unaffected.
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor("other.example", "198.51.100.7"),
        )
        // Revoke re-blocks to policy.
        provider.clearDecision("risky.example", "185.220.101.4")
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor("risky.example", "185.220.101.4"),
        )
        provider.blockDestination("risky.example", "185.220.101.4")
        assertEquals(
            DestinationDecision.BLOCK,
            provider.decisionFor("risky.example", "185.220.101.4"),
        )
    }

    @Test
    fun appCountryExceptionPersistsAndRevokes() = runBlocking {
        // Jit, 9 Dec 2026: Always Allow on a blocked-country
        // connection = per-app exception only.
        val provider = FirewallPolicyProvider(context)
        assertFalse(provider.isAppCountryAllowed("com.example.chat", "CN"))
        provider.allowAppCountry("com.example.chat", "CN")
        assertTrue(provider.isAppCountryAllowed("com.example.chat", "CN"))
        assertFalse(
            "exception is per-app: other apps stay blocked",
            provider.isAppCountryAllowed("com.example.other", "CN"),
        )
        assertFalse(
            "exception is per-country: other countries stay blocked",
            provider.isAppCountryAllowed("com.example.chat", "RU"),
        )
        // Persists across providers (process restart).
        assertTrue(
            FirewallPolicyProvider(context)
                .isAppCountryAllowed("com.example.chat", "CN"),
        )
        provider.clearAppCountryAllow("com.example.chat", "CN")
        assertFalse(provider.isAppCountryAllowed("com.example.chat", "CN"))
    }

    @Test
    fun receiverIgnoresConfirmationActions() {
        // A broadcast carrying ALWAYS_ALLOW must never execute:
        // confirmation actions open the panel instead.
        val provider = FirewallPolicyProvider(context)
        val intent = Intent(context, LiveIslandActionReceiver::class.java).apply {
            action = LiveIslandActionReceiver.ACTION_DIRECT
            putExtra(LiveIslandActionReceiver.EXTRA_ACTION, "ALLOW_ALWAYS")
            putExtra(LiveIslandActionReceiver.EXTRA_DEST_KEY, "|185.220.101.4")
            putExtra(LiveIslandActionReceiver.EXTRA_IP, "185.220.101.4")
        }
        LiveIslandActionReceiver().onReceive(context, intent)
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor(null, "185.220.101.4"),
        )
    }


    @Test
    fun flaggedBlockedNotificationCarriesDecision() {
        // Jit, 9 Dec 2026: flagged-country traffic is blocked at
        // packet time; the notification carries the decision.
        val entry = LiveIslandEntry.Danger(
            dangerId = "flagged-com.android.chrome",
            kind = com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
            flavor = LiveDangerFlavor.FLAGGED_COUNTRY, destKey = "|37.9.64.225",
            host = null, ip = "37.9.64.225", countryCode = "RU",
            appLabel = "Chrome", packageName = "com.android.chrome",
            createdAtMs = 0L, blocked = true, synthetic = false,
        )
        val state = LiveIslandUiState.Warning(entry, 1, 1, 10_000L)
        val strings = AndroidLiveIslandStrings(context)
        val content = LiveIslandContentBuilder.build(state, strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(state), content,
        )
        assertEquals(
            listOf("Turn off island", "Allow once", "Keep blocked", "View details"),
            notification.actions.map { it.title.toString() },
        )
        // v2.1.9: the pill names the requesting app.
        assertEquals(
            "⚠ Chr… 🇷🇺 Blocked",
            NotificationCompat.getShortCriticalText(notification),
        )
    }

    @Test
    fun smallIconIsRequestingAppIcon() {
        // v2.1.9 (Jit, 10 Dec 2026): the island pill shows
        // the requesting app's own icon — Amar Security's
        // logo is never a stand-in for another app. The
        // app icon is the small icon (pill) and the large
        // icon (expanded card); an unattributed live
        // destination gets the neutral generic icon; only
        // placeholder/own states keep the launcher icon.
        LiveIsland.seedAppIconBitmapForTest(
            "com.example.flaggedapp",
            android.graphics.Bitmap.createBitmap(
                96, 96, android.graphics.Bitmap.Config.ARGB_8888,
            ),
        )
        val strings = AndroidLiveIslandStrings(context)
        val appState = LiveIslandUiState.Live(
            displayed = DestObservation(
                destKey = liveDestKey(null, "142.250.1.2"), host = null,
                ip = "142.250.1.2", countryCode = "US",
                appLabel = "Flagged App", packageName = "com.example.flaggedapp",
                verdict = LiveVerdict.NORMAL, lastSeenMs = 0L,
            ),
            idle = false, badge = null, blockedCount = 0,
        )
        val withApp = LiveIsland.buildNativeNotification(
            context, render(appState),
            LiveIslandContentBuilder.build(appState, strings)!!,
        )
        assertEquals(
            android.graphics.drawable.Icon.TYPE_BITMAP, withApp.smallIcon.type,
        )
        assertTrue(
            "expanded card carries the app icon as large icon",
            withApp.extras.containsKey(Notification.EXTRA_LARGE_ICON) ||
                withApp.getLargeIcon() != null,
        )
        // Pill text names the app and never exceeds the cap.
        val short = NotificationCompat.getShortCriticalText(withApp).orEmpty()
        assertTrue("pill names the app: $short", short.contains("Flagged"))
        assertTrue(
            LiveIslandContentBuilder.graphemeCount(short) <=
                LiveIslandContentBuilder.SHORT_TEXT_MAX_GRAPHEMES,
        )

        // Unattributed live destination: generic icon, never
        // Amar Security's logo.
        val unknownState = LiveIslandUiState.Live(
            displayed = DestObservation(
                destKey = liveDestKey(null, "203.0.113.7"), host = null,
                ip = "203.0.113.7", countryCode = "AU",
                appLabel = null, packageName = null,
                verdict = LiveVerdict.NORMAL, lastSeenMs = 0L,
            ),
            idle = false, badge = null, blockedCount = 0,
        )
        val unknown = LiveIsland.buildNativeNotification(
            context, render(unknownState),
            LiveIslandContentBuilder.build(unknownState, strings)!!,
        )
        assertEquals(
            android.graphics.drawable.Icon.TYPE_RESOURCE, unknown.smallIcon.type,
        )
        assertEquals(
            com.appcontrol.pro.R.drawable.ic_island_generic_app,
            unknown.smallIcon.resId,
        )
        assertTrue(
            "expanded card carries the generic icon as large icon",
            unknown.getLargeIcon() != null,
        )

        // Placeholder (no destination yet): Amar Security's
        // own icon is correct — it is Amar's own state.
        val placeholderState = LiveIslandUiState.Live(
            displayed = null, idle = false, badge = null, blockedCount = 0,
        )
        val placeholder = LiveIsland.buildNativeNotification(
            context, render(placeholderState),
            LiveIslandContentBuilder.build(placeholderState, strings)!!,
        )
        assertEquals(
            com.appcontrol.pro.R.mipmap.ic_launcher,
            placeholder.smallIcon.resId,
        )
    }

    @Test
    fun siteMalwareShadeAllowOpensPanelConfirmation() {
        // v2.1.9 (Jit, 10 Dec 2026): the shade card carries
        // Allow / Keep blocked for a blocked malicious site;
        // Allow opens the island panel confirmation (never a
        // silent direct allow), Keep blocked acts at once.
        val strings = AndroidLiveIslandStrings(context)
        val state = LiveIslandUiState.Warning(
            entry = LiveIslandEntry.Danger(
                dangerId = "feedmatch-com.android.chrome",
                kind = com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
                flavor = LiveDangerFlavor.MALWARE,
                destKey = liveDestKey("evil.example", "103.5.140.10"),
                host = "evil.example",
                ip = "103.5.140.10",
                countryCode = "IN",
                appLabel = "Chrome",
                packageName = "com.android.chrome",
                createdAtMs = 100,
                blocked = true,
            ),
            totalEntries = 1, blockedCount = 1, untilMs = 10_100L,
        )
        val content = LiveIslandContentBuilder.build(state, strings)!!
        val notification = LiveIsland.buildNativeNotification(
            context, render(state), content,
        )
        val titles = notification.actions.map { it.title.toString() }
        assertTrue("shade carries Allow once: $titles", titles.contains("Allow once"))
        assertTrue("shade carries Keep blocked: $titles", titles.contains("Keep blocked"))
        // Allow once → panel activity with the pending action
        // (confirmation), not a direct receiver apply.
        val allowAction = notification.actions.first { it.title.toString() == "Allow once" }
        val allowIntent = org.robolectric.Shadows.shadowOf(allowAction.actionIntent).savedIntent
        assertEquals(
            com.appcontrol.pro.MainActivity::class.java.name,
            allowIntent.component?.className,
        )
        assertEquals(
            LiveIslandAction.ALLOW_ONCE.name,
            allowIntent.getStringExtra(LiveIsland.EXTRA_PANEL_ACTION),
        )
        // Keep blocked → direct receiver action.
        val keepAction = notification.actions.first { it.title.toString() == "Keep blocked" }
        val keepIntent = org.robolectric.Shadows.shadowOf(keepAction.actionIntent).savedIntent
        assertEquals(
            LiveIslandActionReceiver::class.java.name,
            keepIntent.component?.className,
        )
    }

    @Test
    fun singleNotificationAcrossLiveEvents() {
        // Jit, 9 Dec 2026 15:34: exactly ONE Amar Security
        // notification for the live state — a blocked event
        // updates the same notification with decision actions.
        LiveIsland.ensureChannel(context)
        val nm = context.getSystemService(NotificationManager::class.java)
        val shadow = Shadows.shadowOf(nm)
        val strings = AndroidLiveIslandStrings(context)

        val liveContent = LiveIslandContentBuilder.build(liveState(), strings)!!
        nm.notify(
            LiveIsland.NOTIF_ID,
            LiveIsland.buildUnifiedNotification(
                context, render(liveState()), liveContent,
                frameTitle = null, frameSuffix = "Protection on",
                publicText = "Monitoring on", extraActions = emptyList(),
            ),
        )
        assertEquals(1, shadow.activeNotifications.size)
        assertEquals(LiveIsland.NOTIF_ID, shadow.activeNotifications[0].id)

        val blockedState = LiveIslandUiState.Warning(
            entry = LiveIslandEntry.Danger(
                dangerId = "flagged-com.android.chrome",
                kind = com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
                flavor = LiveDangerFlavor.FLAGGED_COUNTRY,
                destKey = "|203.0.113.50", host = null, ip = "203.0.113.50",
                countryCode = "CN", appLabel = "Chrome",
                packageName = "com.android.chrome",
                createdAtMs = 0L, blocked = true, synthetic = false,
            ),
            totalEntries = 1, blockedCount = 1, untilMs = 10_000L,
        )
        val blockedContent = LiveIslandContentBuilder.build(blockedState, strings)!!
        nm.notify(
            LiveIsland.NOTIF_ID,
            LiveIsland.buildUnifiedNotification(
                context, render(blockedState), blockedContent,
                frameTitle = null, frameSuffix = "Protection on",
                publicText = "Monitoring on", extraActions = emptyList(),
            ),
        )
        assertEquals(
            "blocked event must update the same single notification",
            1, shadow.activeNotifications.size,
        )
        val updated = shadow.activeNotifications[0].notification
        val actionTitles = updated.actions.map { it.title.toString() }
        assertTrue(actionTitles.contains("Allow once"))
        assertTrue(actionTitles.contains("Keep blocked"))
        val title = updated.extras
            .getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        assertTrue(title.contains("Chrome"))
        assertFalse(title.contains("Address hidden"))
    }

    @Test
    fun unknownAddressNotificationShowsCountry() {
        // ChatGPT → GB with unknown address (Jit screenshot):
        // country shown, no placeholder text anywhere.
        val strings = AndroidLiveIslandStrings(context)
        val state = LiveIslandUiState.Live(
            displayed = DestObservation(
                destKey = liveDestKey(null, ""), host = null, ip = "",
                countryCode = "GB", appLabel = "ChatGPT",
                packageName = "com.openai.chatgpt",
                verdict = LiveVerdict.NORMAL, lastSeenMs = 0L,
            ),
            idle = false, badge = null, blockedCount = 0,
        )
        val content = LiveIslandContentBuilder.build(state, strings)!!
        val notification = LiveIsland.buildUnifiedNotification(
            context, render(state), content,
            frameTitle = null, frameSuffix = null,
            publicText = null, extraActions = emptyList(),
        )
        val title = notification.extras
            .getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val bigText = notification.extras
            .getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        assertFalse(title.contains("Address hidden"))
        assertFalse(bigText.contains("Address hidden"))
        assertTrue(title.contains("ChatGPT"))
        assertTrue(title.contains("🇬🇧"))
        assertEquals(
            "ChatGPT 🇬🇧 Safe",
            NotificationCompat.getShortCriticalText(notification),
        )
    }

    @Test
    fun twoStageIslandTapExpandsThenOpensApp() {
        // Jit, 9 Dec 2026: first tap expands the island in
        // place (never opens the app); second tap on the
        // expanded island opens the app details.
        val shadowApp = Shadows.shadowOf(
            context.applicationContext as android.app.Application,
        )
        LiveIsland.closePanel()
        try {
            LiveIsland.onIslandBodyTap(context, LiveIslandTapTarget())
            assertEquals(
                "first tap expands in place; it must not launch the app",
                null, shadowApp.nextStartedActivity,
            )
            LiveIsland.onIslandBodyTap(context, LiveIslandTapTarget())
            val started = shadowApp.nextStartedActivity
            assertTrue(
                "second tap must open the app details",
                started != null,
            )
        } finally {
            LiveIsland.closePanel()
        }
    }

    @Test
    fun tapThroughDismissalGuard() {
        // Jit, 9 Dec 2026: a tap must expand, never kill the
        // island. A dismissal arriving right after the panel
        // opened is the OEM tap artifact, not a swipe.
        assertTrue(LiveIsland.isTapThroughDismissal(1_000L, 1_500L))
        assertTrue(LiveIsland.isTapThroughDismissal(1_000L, 3_999L))
        assertFalse(LiveIsland.isTapThroughDismissal(1_000L, 4_000L))
        assertFalse(LiveIsland.isTapThroughDismissal(0L, 60_000L))
        // Behavioral: dismissal immediately after openPanel does
        // not dismiss the capsule.
        LiveIslandSettings.setMode(context, IslandPresentationMode.AUTOMATIC)
        LiveIsland.openPanel(context, null)
        LiveIsland.onUserDismissed(context)
        assertFalse(LiveIsland.render.value.capsuleDismissed)
        LiveIsland.closePanel()
    }

    @Test
    fun panelIntentCarriesTargetAndPendingAction() {
        val pending = LiveIsland.panelActionPendingIntent(
            context, "risky:|185.220.101.4", LiveIslandAction.ALLOW_ALWAYS,
        )
        val intent = Shadows.shadowOf(pending).savedIntent
        assertEquals(
            "risky:|185.220.101.4",
            intent.getStringExtra(LiveIsland.EXTRA_OPEN_PANEL),
        )
        assertEquals(
            "ALLOW_ALWAYS",
            intent.getStringExtra(LiveIsland.EXTRA_PANEL_ACTION),
        )
    }
}
