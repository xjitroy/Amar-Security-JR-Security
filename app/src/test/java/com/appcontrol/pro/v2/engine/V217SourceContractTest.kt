package com.appcontrol.pro.v2.engine

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1.7 source contracts (Problems 2+4+5): code-level
 * guarantees that behavior tests cannot reach cheaply —
 * a DB update starts zero scans, no periodic scan polls
 * remain, and no user-facing "Non-threat" wording survives.
 * These read the module sources from the unit-test working
 * directory (the app module dir).
 */
class V217SourceContractTest {

    private fun source(path: String): String {
        val file = File(path)
        assertTrue("missing source file: $path", file.isFile)
        return file.readText()
    }

    private fun mainSource(rel: String): String =
        source("src/main/java/com/appcontrol/pro/$rel")

    @Test
    fun dbUpdateNeverStartsAScan() {
        val worker = mainSource("v2/offline/OfflineDbUpdateWorker.kt")
        assertFalse(
            "DB worker must not request scans (Jit 19:20 IST)",
            worker.contains("requestScan"),
        )
        assertFalse(worker.contains("ScanCoordinator"))
        // The daily wakeup still runs the schedule due check.
        assertTrue(worker.contains("FullScanDueCheck.run"))
        // Daily cadence.
        assertTrue(worker.contains("24L * 60 * 60 * 1000"))
    }

    @Test
    fun noPeriodicScanPollsRemain() {
        val scheduler = mainSource("v2/engine/SmartRunScheduler.kt")
        assertFalse(
            "15-min diff poll must be gone",
            scheduler.contains("PeriodicWorkRequestBuilder<PackageDiffWorker>"),
        )
        val workers = mainSource("v2/engine/ScanScheduleWorkers.kt")
        assertFalse(
            "download periodic sweep must be gone",
            workers.contains("PeriodicWorkRequestBuilder<DownloadScanWorker>"),
        )
        assertFalse(
            "12 h full-scan periodic must be gone",
            workers.contains("PeriodicWorkRequestBuilder<FullScanScheduleWorker>"),
        )
        val behavior = mainSource("v2/behavior/BehaviorCollectWorker.kt")
        assertFalse(
            "6 h behavior periodic must be gone",
            behavior.contains("PeriodicWorkRequestBuilder<BehaviorCollectWorker>"),
        )
    }

    @Test
    fun deepLinkTapNeverStartsAScan() {
        val vm = mainSource("ui/v2/DashboardViewModel.kt")
        val idx = vm.indexOf("RescanThenResolve")
        assertTrue(idx >= 0)
        val branch = vm.substring(idx, (idx + 900).coerceAtMost(vm.length))
        assertFalse(
            "deep-link branch must not request a scan",
            branch.contains("requestScan"),
        )
    }

    @Test
    fun noNonThreatWordingInUiResources() {
        val resDirs = listOf(File("src/main/res/values"), File("src/main/res/values-bn"))
        val offenders = mutableListOf<String>()
        for (dir in resDirs) {
            dir.listFiles { f -> f.extension == "xml" }?.forEach { file ->
                // Strip XML comments: only string VALUES count.
                val text = file.readText()
                    .replace(Regex("<!--[\\s\\S]*?-->"), "")
                if (text.contains("Non-threat") || text.contains("non-threat")) {
                    offenders += file.name
                }
            }
        }
        assertTrue(
            "Non-threat wording remains in: $offenders",
            offenders.isEmpty(),
        )
    }

    @Test
    fun orbitAndClassicAreGone() {
        val design = mainSource("ui/v2/theme/DashboardDesign.kt")
        assertTrue(design.contains("enum class DashboardDesign { HALO }"))
        val settings = mainSource("ui/v2/screens/SettingsScreen.kt")
        assertFalse(settings.contains("DashboardDesignCard"))
        assertFalse(settings.contains("onDesignChange"))
    }
}
