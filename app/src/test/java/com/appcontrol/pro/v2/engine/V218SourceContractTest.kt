package com.appcontrol.pro.v2.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1.8 source contracts (Jit, 9 Dec 2026 22:04 IST):
 * Permanent Delete lives on the dashboard (not Settings), and
 * no copy anywhere describes it as a file cleanup.
 */
class V218SourceContractTest {

    private fun source(path: String): String {
        val file = File(path)
        assertTrue("missing source file: $path", file.isFile)
        return file.readText()
    }

    private fun mainSource(rel: String): String =
        source("src/main/java/com/appcontrol/pro/$rel")

    private fun resSource(rel: String): String = source("src/main/res/$rel")

    @Test
    fun permanentDeleteIsOnDashboardNotSettings() {
        val dashboard = mainSource("ui/v2/screens/DashboardScreen.kt")
        assertTrue(
            "dashboard must offer the Permanent Delete row",
            dashboard.contains("key = \"permanent_delete\""),
        )
        assertTrue(dashboard.contains("R.string.v218_pd_dash_sub"))
        assertTrue(dashboard.contains("onClick = onOpenPermanentDelete"))

        val settings = mainSource("ui/v2/screens/SettingsScreen.kt")
        assertFalse(
            "Settings must not host Permanent Delete (Jit 22:04)",
            settings.contains("settings_permanent_delete"),
        )
        assertFalse(settings.contains("onOpenPermanentDelete"))
    }

    @Test
    fun noCleanupWordingRemains() {
        val en213 = resSource("values/strings_v213_e.xml")
        assertFalse(en213.contains("Free space cleanup"))
        val bn213 = resSource("values-bn/strings_v213_e.xml")
        assertFalse(bn213.contains("ফাঁকা জায়গা পরিষ্কার"))

        val en = resSource("values/strings.xml")
        assertTrue(
            "confirm body must state the no-recovery truth plainly",
            en.contains("so they can never be recovered"),
        )
        val bn = resSource("values-bn/strings.xml")
        assertTrue(bn.contains("আর কখনোই ফেরত পাওয়া না যায়"))

        val v218 = resSource("values/strings_v218.xml")
        assertTrue(v218.contains("Your current files are safe"))
        assertTrue(v218.contains("can never be recovered"))
        val v218bn = resSource("values-bn/strings_v218.xml")
        assertTrue(v218bn.contains("আপনার বর্তমান ফাইল নিরাপদ"))
        assertTrue(v218bn.contains("আর কখনোই ফেরত পাওয়া যাবে না"))
    }

    @Test
    fun howItWorksIsCollapsedByDefault() {
        val screen = mainSource("ui/v2/screens/PermanentDeleteScreen.kt")
        assertTrue(screen.contains("pd_how_it_works"))
        assertTrue(
            "How-it-works must start collapsed",
            screen.contains("var expanded by remember { mutableStateOf(false) }"),
        )
        assertTrue(screen.contains("R.string.v218_pd_how_4"))
    }

    /**
     * Problem 2 (Jit, 22:17 IST): a notification tap must
     * never recreate MainActivity or stop running work.
     * singleTop launchMode + SINGLE_TOP on every
     * notification open intent; cancel lives only on
     * explicit action buttons, never on content intents.
     */
    @Test
    fun notificationTapsCannotRecreateActivityOrStopWork() {
        val manifest = source("src/main/AndroidManifest.xml")
        assertTrue(
            "MainActivity must be singleTop",
            manifest.contains("android:launchMode=\"singleTop\""),
        )
        val intentFiles = listOf(
            "v2/engine/ScanService.kt",
            "network/LocalVpnService.kt",
            "v2/platform/LiveIsland.kt",
            "v2/platform/IslandAlerts.kt",
            "v2/platform/DangerModeService.kt",
            "v2/permanentdelete/PermanentDeleteService.kt",
        )
        for (rel in intentFiles) {
            val text = mainSource(rel)
            assertTrue(
                "$rel open intents must carry SINGLE_TOP",
                text.contains("FLAG_ACTIVITY_SINGLE_TOP"),
            )
        }
        // The scan shell's only cancel path is its explicit
        // ACTION_CANCEL action button.
        val scanService = mainSource("v2/engine/ScanService.kt")
        assertTrue(scanService.contains("ACTION_CANCEL"))
        assertTrue(
            "service destroy must not cancel the coordinator",
            !scanService.contains("onDestroy") ||
                scanService.substringAfter("onDestroy")
                    .substringBefore("}")
                    .let { !it.contains("cancelCurrent") },
        )
        // App-open while a scan runs binds, never re-requests.
        val vm = mainSource("ui/v2/DashboardViewModel.kt")
        assertTrue(vm.contains("ScanCoordinator.isActive()"))
    }

    /**
     * Problem 3 (Jit, 22:18 IST): checkpoint wiring — the
     * coordinator loads/saves/clears the checkpoint, a
     * manual stop clears it, completion clears it, and the
     * 24 h window gates resume.
     */
    @Test
    fun fullScanCheckpointIsWired() {
        val coordinator = mainSource("v2/engine/ScanCoordinator.kt")
        assertTrue(coordinator.contains("FullScanCheckpointStore"))
        assertTrue(coordinator.contains("loadResumable"))
        assertTrue(coordinator.contains("resumeAvailable"))
        assertTrue(coordinator.contains("checkpointStore.clear()"))
        val checkpoint = mainSource("v2/engine/FullScanCheckpoint.kt")
        assertTrue(checkpoint.contains("RESUME_WINDOW_MS"))
        assertTrue(checkpoint.contains("24L * 60 * 60 * 1000"))
        val engine = mainSource("v2/engine/SmartScanEngine.kt")
        assertTrue(engine.contains("onCheckpoint"))
        assertTrue(engine.contains("remainingQueue"))
    }

    /**
     * Addendum (Jit, 22:21 IST): the big red bottom card is
     * moderately compact — 14dp padding, 44dp connection
     * slot, 48dp buttons — while staying red and prominent.
     */
    @Test
    fun dangerModeCardIsCompact() {
        val section = mainSource("ui/v2/screens/DangerModeSection.kt")
        assertTrue(section.contains("Modifier.padding(14.dp)"))
        assertTrue(section.contains(".height(44.dp)"))
        assertTrue(section.contains(".heightIn(min = 48.dp)"))
        assertFalse(
            "oversized 18dp padding must be gone",
            section.contains("Modifier.padding(18.dp)"),
        )
        // Red prominence kept.
        assertTrue(section.contains("colorScheme.errorContainer"))
        assertTrue(section.contains("containerColor = MaterialTheme.colorScheme.error"))
    }

    /**
     * Problem 4 (Jit, 22:32 IST): full scans never route
     * per-app checks through the targeted Safe-notification
     * path; the diff worker stands down while a full scan
     * runs; the progress notification shows %; completion
     * posts one summary.
     */
    @Test
    fun fullScanNeverFloodsSafeNotifications() {
        val scheduler = mainSource("v2/engine/SmartRunScheduler.kt")
        assertTrue(
            "diff worker must stand down during a full scan",
            scheduler.contains("val fullScanActive = ScanCoordinator.isActive()"),
        )
        assertTrue(scheduler.contains("SafeReportPolicy.suppressSafeReports"))
        assertTrue(scheduler.contains("INPUT_SUPPRESS_SAFE"))
        assertTrue(scheduler.contains("suppressSafeReport = suppressSafe"))

        val notifier = mainSource("v2/platform/DangerNotifier.kt")
        assertTrue(notifier.contains("suppressSafeReport"))
        assertTrue(
            "Safe card posts only when not suppressed",
            notifier.contains("if (!suppressSafeReport)"),
        )

        val scanService = mainSource("v2/engine/ScanService.kt")
        assertTrue(scanService.contains("R.string.v218_scan_notif_progress_fmt"))
        assertTrue(scanService.contains("notifyScanComplete"))

        val notifications = mainSource("v2/platform/SmartRunNotifications.kt")
        assertTrue(notifications.contains("fun notifyScanComplete"))
        assertTrue(notifications.contains("R.string.v218_scan_complete_safe_title"))
    }

    /**
     * Jit's 14-day guarantee (10 Dec 2026 00:13 IST): the
     * daily DB update and boot paths never request a full
     * scan; every automatic full-scan path funnels through
     * the coordinator's schedule gate (core-tested).
     */
    @Test
    fun dbUpdateAndBootNeverRequestFullScan() {
        val dbWorker = mainSource("v2/offline/OfflineDbUpdateWorker.kt")
        assertFalse(
            "DB update must never trigger a scan",
            dbWorker.contains("requestScan"),
        )
        val boot = mainSource("v2/platform/BootReceiver.kt")
        assertFalse(
            "boot must never request a full scan directly",
            boot.contains("requestScan"),
        )
        val schedule = mainSource("v2/engine/ScanSchedule.kt")
        assertTrue(schedule.contains("DEFAULT_INTERVAL_DAYS: Int = 14"))
    }
}
