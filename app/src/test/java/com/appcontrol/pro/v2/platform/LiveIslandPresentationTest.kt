package com.appcontrol.pro.v2.platform

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * Part-13 presentation + cutout tests (v2.1.4 Worker C)
 * against landed IslandArbiter / IslandPresentationResolver /
 * IslandLayoutCalculator: Automatic native > custom >
 * notification; manual modes honored; native + custom never
 * simultaneous; strict native rule (no overlay, no prompt);
 * fresh-install default Automatic; overlay prompt only when
 * the custom path is needed; cutout adaptation never overlaps.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class LiveIslandPresentationTest {

    private val context get() = RuntimeEnvironment.getApplication()

    @Test
    fun automaticPrefersNativeThenCustomThenNotification() {
        assertEquals(
            IslandPresentation.NATIVE,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.AUTOMATIC,
                nativeSupported = true, overlayGranted = false,
            ),
        )
        assertEquals(
            IslandPresentation.CUSTOM,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.AUTOMATIC,
                nativeSupported = false, overlayGranted = true,
            ),
        )
        assertEquals(
            IslandPresentation.NOTIFICATION,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.AUTOMATIC,
                nativeSupported = false, overlayGranted = false,
            ),
        )
    }

    @Test
    fun manualModesHonoredAndStrictNativeRule() {
        // Manual Native on a non-native phone degrades honestly.
        assertEquals(
            IslandPresentation.NOTIFICATION,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.NATIVE,
                nativeSupported = false, overlayGranted = true,
            ),
        )
        // Manual Custom on a native phone: the normal live
        // line stays native; the custom island appears only
        // while a decision is pending (Jit, 9 Dec 2026).
        val strict = IslandArbiter.resolve(
            IslandPresentationMode.CUSTOM,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
        )
        assertEquals(IslandPresentation.NATIVE, strict.presentation)
        assertTrue(strict.nativePreferredOverCustom)
        assertFalse(
            "overlay granted: no prompt needed",
            strict.needsOverlayPermission,
        )
        assertEquals(
            IslandPresentation.CUSTOM,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.CUSTOM,
                nativeSupported = false, overlayGranted = true,
            ),
        )
        assertEquals(
            IslandPresentation.NOTIFICATION,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.NOTIFICATION,
                nativeSupported = true, overlayGranted = true,
            ),
        )
        assertEquals(
            IslandPresentation.OFF,
            IslandPresentationResolver.resolve(
                IslandPresentationMode.OFF,
                nativeSupported = true, overlayGranted = true,
            ),
        )
        // Exactly one presentation in every combination.
        for (mode in IslandPresentationMode.entries) {
            for (native in listOf(true, false)) {
                for (overlay in listOf(true, false)) {
                    val result = IslandPresentationResolver.resolve(
                        mode, native, overlay,
                    )
                    assertTrue(result in IslandPresentation.entries)
                    if (native) {
                        assertTrue(
                            "native phones never resolve CUSTOM ($mode)",
                            result != IslandPresentation.CUSTOM,
                        )
                    }
                }
            }
        }
    }

    @Test
    fun decisionPendingPresentsCustomIslandOnNativePhones() {
        // Jit, 9 Dec 2026: blocked/danger decisions must work
        // from the island itself — the native pill has no
        // tappable in-island actions, so a pending decision
        // presents the custom island with real buttons.
        val pending = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
            decisionPending = true,
        )
        assertEquals(IslandPresentation.CUSTOM, pending.presentation)

        // No overlay permission: native card carries the
        // decision and settings prompts for the permission.
        val noPermission = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = false,
            overlayRestricted = false,
            threatWindowActive = false,
            decisionPending = true,
        )
        assertEquals(IslandPresentation.NATIVE, noPermission.presentation)
        assertTrue(noPermission.needsOverlayPermission)

        // Explicit Native mode is honored even with a
        // pending decision (card actions + panel).
        val explicitNative = IslandArbiter.resolve(
            IslandPresentationMode.NATIVE,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
            decisionPending = true,
        )
        assertEquals(IslandPresentation.NATIVE, explicitNative.presentation)

        // Threat window hides the custom island.
        val threat = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = true,
            decisionPending = true,
        )
        assertEquals(IslandPresentation.NOTIFICATION, threat.presentation)

        // Decision resolved: back to the native live line.
        val resolved = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
            decisionPending = false,
        )
        assertEquals(IslandPresentation.NATIVE, resolved.presentation)
    }

    @Test
    fun freshInstallDefaultIsAutomatic() {
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            IslandPresentationMode.fromStored(null),
        )
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            IslandPresentationMode.fromStored("garbage"),
        )
        assertEquals(
            IslandPresentationMode.AUTOMATIC,
            LiveIslandSettings.mode(context),
        )
    }

    @Test
    fun overlayPromptOnlyWhenCustomPathNeeded() {
        assertFalse(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.NATIVE, true, false,
            ),
        )
        assertFalse(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.NOTIFICATION, false, false,
            ),
        )
        // Native phones prompt too now: pending decisions
        // present the custom island (Jit, 9 Dec 2026).
        assertTrue(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.AUTOMATIC, true, false,
            ),
        )
        assertTrue(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.CUSTOM, false, false,
            ),
        )
        assertTrue(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.AUTOMATIC, false, false,
            ),
        )
        assertFalse(
            IslandPresentationResolver.needsOverlayPrompt(
                IslandPresentationMode.CUSTOM, false, true,
            ),
        )
    }

    @Test
    fun threatWindowDemotesNativeAndHidesCustom() {
        val native = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayPermitted = false,
            overlayRestricted = false,
            threatWindowActive = true,
        )
        assertEquals(IslandPresentation.NATIVE, native.presentation)
        assertFalse("chip released during threat window", native.promoted)
        val custom = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = false,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = true,
        )
        assertEquals(
            "custom hides during the threat window",
            IslandPresentation.NOTIFICATION, custom.presentation,
        )
        val resumed = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = false,
            overlayPermitted = true,
            overlayRestricted = false,
            threatWindowActive = false,
        )
        assertEquals(IslandPresentation.CUSTOM, resumed.presentation)
    }

    @Test
    fun overlayRestrictedFallsBackToNotification() {
        val restricted = IslandArbiter.resolve(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = false,
            overlayPermitted = true,
            overlayRestricted = true,
            threatWindowActive = false,
        )
        assertEquals(IslandPresentation.NOTIFICATION, restricted.presentation)
    }

    private fun metrics(
        cutouts: List<CutoutRect>,
        safeInsetTop: Int = 0,
    ): IslandScreenMetrics = IslandScreenMetrics(
        screenWidthPx = 1080,
        screenHeightPx = 2400,
        statusBarHeightPx = 80,
        density = 2.625f,
        cutouts = cutouts,
        cutoutSafeInsetTopPx = safeInsetTop,
    )

    @Test
    fun cutoutAdaptationNeverOverlaps() {
        val cases = listOf(
            "none" to metrics(emptyList()),
            "center" to metrics(listOf(CutoutRect(500, 0, 580, 80)), 80),
            "left" to metrics(listOf(CutoutRect(40, 0, 120, 80)), 80),
            "right" to metrics(listOf(CutoutRect(960, 0, 1040, 80)), 80),
            "waterdrop" to metrics(listOf(CutoutRect(490, 0, 590, 60)), 60),
            "notch" to metrics(listOf(CutoutRect(340, 0, 740, 90)), 90),
        )
        for ((name, m) in cases) {
            val layout = IslandLayoutCalculator.compute(m)
            assertTrue(
                "$name: window starts below status bar/cutout",
                layout.windowTopPx >= maxOf(
                    m.statusBarHeightPx, m.cutoutSafeInsetTopPx,
                ),
            )
            assertTrue(
                "$name: capsule fits the screen",
                layout.capsuleMaxWidthPx in 1..m.screenWidthPx,
            )
            assertTrue(
                "$name: capsule height sane",
                layout.capsuleMinHeightPx > 0,
            )
        }
        // Center punch: content pads around the hole.
        val center = IslandLayoutCalculator.compute(
            metrics(listOf(CutoutRect(500, 0, 580, 80)), 80),
        )
        assertEquals(CutoutKind.CENTER_PUNCH, center.kind)
        assertTrue(
            "center pads clear the punch hole",
            center.contentPadLeftPx >= 40 && center.contentPadRightPx >= 40,
        )
        // Side punches shrink the capsule symmetrically.
        val none = IslandLayoutCalculator.compute(metrics(emptyList()))
        val left = IslandLayoutCalculator.compute(
            metrics(listOf(CutoutRect(40, 0, 120, 80)), 80),
        )
        assertEquals(CutoutKind.LEFT_PUNCH, left.kind)
        assertTrue(
            "side punch narrows the capsule",
            left.capsuleMaxWidthPx <= none.capsuleMaxWidthPx,
        )
        val right = IslandLayoutCalculator.compute(
            metrics(listOf(CutoutRect(960, 0, 1040, 80)), 80),
        )
        assertEquals(CutoutKind.RIGHT_PUNCH, right.kind)
        assertFalse("badge moves off the right cutout side", right.badgeOnRight)
        val notch = IslandLayoutCalculator.compute(
            metrics(listOf(CutoutRect(340, 0, 740, 90)), 90),
        )
        assertEquals(CutoutKind.NOTCH, notch.kind)
        assertFalse(notch.badgeOnRight)
    }

    @Test
    fun fallbackExpandedActionsParityWithIsland() {
        val strings = AndroidLiveIslandStrings(context)
        val risky = LiveIslandEntry.Risky(
            destKey = liveDestKey("evil-c2.example", "185.220.101.4"),
            host = "evil-c2.example",
            ip = "185.220.101.4",
            countryCode = "RU",
            appLabel = "Chrome",
            packageName = "com.android.chrome",
            dangerId = "feedmatch-1",
            createdAtMs = 100,
        )
        val content = LiveIslandContentBuilder.build(
            LiveIslandUiState.Warning(risky, 1, 1, 10_100), strings,
        )!!
        // Island actions are a subset of fallback actions; the
        // fallback expanded view exposes the full set with the
        // same confirmation rules (panel specs).
        assertTrue(
            content.fallbackActions.containsAll(content.actions),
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
        val panel = IslandPanelBuilder.build(risky, null)!!
        assertEquals(
            content.fallbackActions, panel.actions.map { it.action },
        )
    }
}
