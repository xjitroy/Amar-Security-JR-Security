package com.appcontrol.pro.v2.platform

import android.view.WindowManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.GraphicsMode

/**
 * Custom-island optimization + strict-rule tests (v2.1.4
 * Worker C) against landed LiveIslandOverlay: touch
 * pass-through outside bounds (WRAP_CONTENT + NOT_FOCUSABLE +
 * NOT_TOUCH_MODAL), rotation repositioning, lock/unlock and
 * sensitive-screen hide/resume, permission revoke mid-session
 * -> window removed (notification fallback carries the line,
 * monitoring uninterrupted), single-window invariant across
 * lifecycle churn, update coalescing (same window, no
 * remove+add), strict native rule (overlay never created on
 * native-supporting phones in any mode).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class CustomIslandOptimizationTest {

    private val context get() = RuntimeEnvironment.getApplication()

    private fun windowViewCount(): Int {
        // Robolectric 4.18 ShadowWindowManager has no getViews();
        // count the views WindowManagerGlobal actually holds.
        val global = Class.forName("android.view.WindowManagerGlobal")
        val instance = global.getMethod("getInstance").invoke(null)
        val views = global.getDeclaredField("mViews").apply {
            isAccessible = true
        }.get(instance) as List<*>
        return views.size
    }

    @Test
    fun touchPassThroughOutsideBounds() {
        val overlay = LiveIslandOverlay(context)
        val params = overlay.windowParams()
        assertEquals(
            WindowManager.LayoutParams.WRAP_CONTENT, params.width,
        )
        assertEquals(
            WindowManager.LayoutParams.WRAP_CONTENT, params.height,
        )
        assertTrue(
            "NOT_FOCUSABLE",
            params.flags and WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE != 0,
        )
        assertTrue(
            "NOT_TOUCH_MODAL: touches outside pass through",
            params.flags and WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL != 0,
        )
        assertEquals(
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, params.type,
        )
    }

    @Test
    fun rotationRepositionsWithinBounds() {
        val overlay = LiveIslandOverlay(context)
        val portrait = overlay.layoutFor(1080, 2400)
        val landscape = overlay.layoutFor(2400, 1080)
        assertTrue(portrait.x >= 0 && portrait.x + portrait.width <= 1080)
        assertTrue(landscape.x >= 0 && landscape.x + landscape.width <= 2400)
        assertTrue(
            "rotation repositions the island",
            portrait.x != landscape.x || portrait.width != landscape.width,
        )
    }

    @Test
    fun lockHidesUnlockResumes() {
        val overlay = LiveIslandOverlay(context)
        assertTrue(overlay.show())
        assertTrue(overlay.isShowing())
        overlay.onScreenLocked(true)
        assertFalse("locked: window removed", overlay.isShowing())
        overlay.onScreenLocked(false)
        assertTrue("unlocked: island resumes", overlay.isShowing())
    }

    @Test
    fun sensitiveScreenAutoHidesAndResumes() {
        val overlay = LiveIslandOverlay(context)
        assertTrue(overlay.show())
        overlay.onSensitiveScreen(true)
        assertFalse(overlay.isShowing())
        overlay.onSensitiveScreen(false)
        assertTrue(overlay.isShowing())
    }

    @Test
    fun revokeMidSessionRemovesWindowMonitoringUninterrupted() {
        val overlay = LiveIslandOverlay(context)
        assertTrue(overlay.show())
        overlay.onOverlayPermissionChanged(false)
        assertFalse("revoked: window removed", overlay.isShowing())
        // Monitoring/engine unaffected: the fallback line is
        // still produced for the notification surface.
        val engine = LiveIslandEngine()
        engine.onMonitoringActive(true, 0)
        engine.onObservations(
            listOf(
                DestObservation(
                    destKey = liveDestKey(null, "142.250.1.2"),
                    host = null,
                    ip = "142.250.1.2",
                    countryCode = "IN",
                    appLabel = "Chrome",
                    packageName = "com.android.chrome",
                    verdict = LiveVerdict.NORMAL,
                    lastSeenMs = 100,
                ),
            ),
            0, 100,
        )
        val content = LiveIslandContentBuilder.build(
            engine.currentState(100), AndroidLiveIslandStrings(context),
        )!!
        assertTrue(content.fallbackLine.contains("142.250.1.2"))
        overlay.onOverlayPermissionChanged(true)
        assertTrue("re-grant resumes the island", overlay.isShowing())
    }

    @Test
    fun singleWindowInvariantAcrossChurn() {
        val overlay = LiveIslandOverlay(context)
        repeat(5) { assertTrue(overlay.show()) }
        assertEquals("one window after repeated show", 1, windowViewCount())
        overlay.hide()
        assertEquals(0, windowViewCount())
        assertTrue(overlay.show())
        assertEquals(1, windowViewCount())
        // Updates reuse the window (no remove+add flicker).
        repeat(20) { overlay.update() }
        assertEquals("updates never re-add the window", 1, windowViewCount())
        assertTrue(overlay.isShowing())
    }

    @Test
    fun nativeAutomaticNeverCreatesOverlayWindow() {
        val overlay = LiveIslandOverlay(context)
        val presentation = overlay.applyPresentation(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayGranted = false,
        )
        assertEquals(IslandPresentation.NATIVE, presentation)
        assertFalse(overlay.isShowing())
        assertEquals("zero window adds on native phones", 0, windowViewCount())
    }

    @Test
    fun nativeManualCustomPrefersNativeExactlyOne() {
        val overlay = LiveIslandOverlay(context)
        val presentation = overlay.applyPresentation(
            IslandPresentationMode.CUSTOM,
            nativeSupported = true,
            overlayGranted = true,
        )
        assertEquals(IslandPresentation.NATIVE, presentation)
        assertFalse(overlay.isShowing())
        assertEquals(0, windowViewCount())
    }

    @Test
    fun nativeDecisionPendingCreatesCustomOverlay() {
        // Jit, 9 Dec 2026: a pending blocked/danger decision
        // presents the custom island (real buttons) even on
        // native phones; once decided, the native line returns.
        val overlay = LiveIslandOverlay(context)
        val pending = overlay.applyPresentation(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayGranted = true,
            decisionPending = true,
        )
        assertEquals(IslandPresentation.CUSTOM, pending)
        assertTrue(overlay.isShowing())
        assertEquals(1, windowViewCount())
        val resolved = overlay.applyPresentation(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = true,
            overlayGranted = true,
            decisionPending = false,
        )
        assertEquals(IslandPresentation.NATIVE, resolved)
        assertFalse(overlay.isShowing())
        assertEquals(0, windowViewCount())
    }

    @Test
    fun nonNativeAutomaticCreatesCustomOverlay() {
        val overlay = LiveIslandOverlay(context)
        val presentation = overlay.applyPresentation(
            IslandPresentationMode.AUTOMATIC,
            nativeSupported = false,
            overlayGranted = true,
        )
        assertEquals(IslandPresentation.CUSTOM, presentation)
        assertTrue(overlay.isShowing())
        assertEquals(1, windowViewCount())
    }

    @Test
    fun modeSwitchingNeverYieldsBothSurfaces() {
        val overlay = LiveIslandOverlay(context)
        val modes = listOf(
            IslandPresentationMode.AUTOMATIC,
            IslandPresentationMode.CUSTOM,
            IslandPresentationMode.NATIVE,
            IslandPresentationMode.NOTIFICATION,
            IslandPresentationMode.AUTOMATIC,
            IslandPresentationMode.CUSTOM,
        )
        for (mode in modes) {
            val presentation = overlay.applyPresentation(
                mode, nativeSupported = false, overlayGranted = true,
            )
            val customShowing = overlay.isShowing()
            assertEquals(
                "exactly one surface for $mode",
                presentation == IslandPresentation.CUSTOM, customShowing,
            )
            assertTrue(windowViewCount() <= 1)
        }
        // Denied overlay in CUSTOM mode: notification fallback,
        // no window, monitoring continues.
        val denied = overlay.applyPresentation(
            IslandPresentationMode.CUSTOM,
            nativeSupported = false,
            overlayGranted = false,
        )
        assertEquals(IslandPresentation.NOTIFICATION, denied)
        assertFalse(overlay.isShowing())
    }
}
