package com.appcontrol.pro.v2.platform

import android.app.NotificationManager
import com.appcontrol.pro.ui.v2.render.RenderFixtures
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.SafeReportPolicy
import com.appcontrol.pro.v2.engine.ScanNotificationContent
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
 * v2.1.8 Problem 4 (Jit, 22:32 IST): during a full scan the
 * shade must never flood with per-app "X is safe" cards.
 * One progress notification with %; danger → island + alert;
 * one completion summary. Single targeted checks keep their
 * one quiet Safe report.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class V218NotificationFloodTest {

    private val context get() = RuntimeEnvironment.getApplication()
    private val manager
        get() = context.getSystemService(NotificationManager::class.java)

    private fun resetDangerNotifierCore() {
        val field = DangerNotifier::class.java.getDeclaredField("core")
        field.isAccessible = true
        field.set(DangerNotifier, null)
    }

    private fun postedTitles(): List<String> =
        Shadows.shadowOf(manager).allNotifications.map { notification ->
            (
                notification.extras.getCharSequence("android.title")
                    ?.toString().orEmpty() + " " +
                    notification.extras.getCharSequence("android.text")
                        ?.toString().orEmpty()
                ).lowercase()
        }

    @Test
    fun safeReportPolicySuppressesDuringFullScanAndMassDiff() {
        // Single targeted check: Safe report kept.
        assertFalse(SafeReportPolicy.suppressSafeReports(1, fullScanActive = false))
        assertFalse(
            SafeReportPolicy.suppressSafeReports(
                SafeReportPolicy.MASS_CHANGE_THRESHOLD, fullScanActive = false,
            ),
        )
        // Mass diff: suppressed.
        assertTrue(
            SafeReportPolicy.suppressSafeReports(
                SafeReportPolicy.MASS_CHANGE_THRESHOLD + 1, fullScanActive = false,
            ),
        )
        // Full scan running: always suppressed.
        assertTrue(SafeReportPolicy.suppressSafeReports(1, fullScanActive = true))
    }

    @Test
    fun progressPercentIsHonest() {
        assertEquals(0, ScanNotificationContent.percentOf(0, 300))
        assertEquals(40, ScanNotificationContent.percentOf(120, 300))
        assertEquals(100, ScanNotificationContent.percentOf(300, 300))
        assertEquals(0, ScanNotificationContent.percentOf(5, 0))
        assertEquals(100, ScanNotificationContent.percentOf(400, 300))
    }

    @Test
    fun suppressedSafeCompletionPostsNoSafeCard() {
        resetDangerNotifierCore()
        manager.cancelAll()
        // Five safe packages complete targeted checks inside a
        // full-scan/mass context: zero per-app Safe cards.
        runBlocking {
            for (i in 1..5) {
                DangerNotifier.onDangers(
                    context,
                    emptyList(),
                    DangerSource.INSTALL_SCAN,
                    ResolveScope.Package("com.flood.app$i"),
                    suppressSafeReport = true,
                )
            }
        }
        val titles = postedTitles()
        assertTrue(
            "no per-app safe cards during full scan: $titles",
            titles.none { it.contains("is safe") },
        )
    }

    @Test
    fun singleTargetedCheckKeepsItsSafeReport() {
        resetDangerNotifierCore()
        manager.cancelAll()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                emptyList(),
                DangerSource.INSTALL_SCAN,
                ResolveScope.Package("com.single.new"),
                suppressSafeReport = false,
            )
        }
        val titles = postedTitles()
        assertTrue(
            "one quiet Safe report for a single check: $titles",
            titles.any { it.contains("safe") },
        )
    }

    @Test
    fun dangerDuringSuppressedBatchStillAlerts() {
        resetDangerNotifierCore()
        manager.cancelAll()
        val malware = RenderFixtures.malwareDanger()
        runBlocking {
            DangerNotifier.onDangers(
                context,
                listOf(malware),
                DangerSource.INSTALL_SCAN,
                ResolveScope.Package(malware.app!!.packageName),
                suppressSafeReport = true,
            )
        }
        val posted = Shadows.shadowOf(manager).allNotifications
        assertNotNull(
            "danger alert posts even when Safe reports are suppressed",
            posted.firstOrNull { it.channelId.startsWith("malware_alerts") },
        )
    }

    @Test
    fun scanCompletePostsExactlyOneSummary() {
        manager.cancelAll()
        val clean = ScanReport(
            score = 100,
            dangers = emptyList(),
            appsScanned = 300,
            scannedAtMs = 1_800_000_000_000L,
            trackingUsed = false,
            notes = emptyList(),
        )
        SmartRunNotifications.notifyScanComplete(context, clean)
        var titles = postedTitles()
        assertEquals("exactly one completion summary", 1, titles.size)
        assertTrue(titles.single().contains("protected"))

        manager.cancelAll()
        val dirty = clean.copy(
            score = 60,
            dangers = listOf(RenderFixtures.malwareDanger()),
        )
        SmartRunNotifications.notifyScanComplete(context, dirty)
        titles = postedTitles()
        assertEquals(1, titles.size)
        assertTrue(titles.single().contains("action needed"))
    }
}
