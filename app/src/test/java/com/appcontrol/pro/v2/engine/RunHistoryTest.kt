package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.RemovalRecord
import com.appcontrol.pro.v2.domain.ScanReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Run history (v2.1.3, Worker B): every scan type and every
 * auto-removal action is recorded with date/time, type, apps
 * checked, threats found and outcome. Covers recording/dedupe,
 * the backfill that keeps history non-empty after scans ran
 * (the "No runs yet" bug), and the JSON codec.
 */
class RunHistoryTest {

    private fun report(
        scannedAtMs: Long,
        appsScanned: Int = 42,
        score: Int = 100,
        dangers: Int = 0,
    ): ScanReport = ScanReport(
        score = score,
        dangers = List(dangers) { i ->
            com.appcontrol.pro.v2.domain.Danger(
                id = "danger-$i",
                app = null,
                kind = com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
                severity = com.appcontrol.pro.v2.domain.DangerSeverity.MEDIUM,
                title = "t",
                reason = "r",
                evidence = "e",
                action = null,
            )
        },
        appsScanned = appsScanned,
        scannedAtMs = scannedAtMs,
        trackingUsed = false,
        notes = emptyList(),
    )

    private fun removal(
        id: Long = 1,
        pkg: String = "com.example.bad",
        kind: String = "DISABLED",
        removedAtMs: Long = 5_000,
        reversed: Boolean = false,
    ): RemovalRecord = RemovalRecord(
        id = id,
        packageName = pkg,
        label = "Bad App",
        kind = kind,
        detail = "",
        removedAtMs = removedAtMs,
        reversed = reversed,
    )

    // -----------------------------------------------------------------------
    // Recording each scan type
    // -----------------------------------------------------------------------

    @Test
    fun manualFullScanRecordsAppsThreatsAndOutcome() {
        val entry = RunHistoryEntry.fullScan(
            type = RunType.MANUAL_FULL,
            reportMs = 10_000,
            finishedMs = 10_500,
            appsChecked = 42,
            threatsFound = 2,
            score = 80,
        )
        val history = RunHistoryLogic.record(emptyList(), entry)
        assertEquals(1, history.size)
        val recorded = history.single()
        assertEquals(RunType.MANUAL_FULL, recorded.type)
        assertEquals(42, recorded.appsChecked)
        assertEquals(2, recorded.threatsFound)
        assertEquals(RunOutcome.THREATS_FOUND, recorded.outcome)
        assertEquals(80, recorded.score)
    }

    @Test
    fun cleanAutomaticScanRecordsCleanOutcome() {
        val entry = RunHistoryEntry.fullScan(
            type = RunType.AUTOMATIC_FULL,
            reportMs = 20_000,
            finishedMs = 20_500,
            appsChecked = 42,
            threatsFound = 0,
            score = 100,
        )
        assertEquals(RunOutcome.CLEAN, entry.outcome)
    }

    @Test
    fun targetedCheckRecordsSingleApp() {
        val entry = RunHistoryEntry.targeted(
            finishedMs = 30_000,
            packageName = "com.example.new",
            detail = "New App",
            threatsFound = 1,
        )
        assertEquals(RunType.TARGETED, entry.type)
        assertEquals(1, entry.appsChecked)
        assertEquals(RunOutcome.THREATS_FOUND, entry.outcome)
        assertEquals("com.example.new", entry.packageName)
    }

    @Test
    fun failedAndCancelledScansRecordHonestly() {
        val failed = RunHistoryEntry.failed(40_000, cancelled = false, detail = "boom")
        assertEquals(RunOutcome.FAILED, failed.outcome)
        val cancelled = RunHistoryEntry.failed(41_000, cancelled = true, detail = "")
        assertEquals(RunOutcome.CANCELLED, cancelled.outcome)
    }

    // -----------------------------------------------------------------------
    // Dedupe + cap
    // -----------------------------------------------------------------------

    @Test
    fun sameFullScanRecordedTwiceCountsOnce() {
        // Worker + UI observer both record a finished scan; the
        // shared reportMs dedupes them.
        val fromWorker = RunHistoryEntry.fullScan(
            RunType.AUTOMATIC_FULL, reportMs = 10_000, finishedMs = 10_400,
            appsChecked = 42, threatsFound = 0, score = 100,
        )
        val fromUi = RunHistoryEntry.fullScan(
            RunType.AUTOMATIC_FULL, reportMs = 10_000, finishedMs = 10_600,
            appsChecked = 42, threatsFound = 0, score = 100,
        )
        val history = RunHistoryLogic.record(
            RunHistoryLogic.record(emptyList(), fromWorker),
            fromUi,
        )
        assertEquals(1, history.size)
    }

    @Test
    fun autoRemovalForSameReportIsNotDedupedAsScan() {
        val scan = RunHistoryEntry.fullScan(
            RunType.MANUAL_FULL, reportMs = 10_000, finishedMs = 10_400,
            appsChecked = 42, threatsFound = 1, score = 40,
        )
        val removalEntry = RunHistoryEntry.autoRemoval(
            reportMs = 10_000, finishedMs = 10_800,
            packageName = "com.example.bad", appLabel = "Bad App",
            outcome = RunOutcome.REMOVED, restorable = true,
        )
        val history = RunHistoryLogic.record(
            RunHistoryLogic.record(emptyList(), scan),
            removalEntry,
        )
        assertEquals(2, history.size)
        assertTrue(
            RunHistoryLogic.hasAutoRemovalFor(history, 10_000, "com.example.bad"),
        )
        assertFalse(
            RunHistoryLogic.hasAutoRemovalFor(history, 10_000, "com.example.other"),
        )
        assertFalse(
            RunHistoryLogic.hasAutoRemovalFor(history, 99_000, "com.example.bad"),
        )
    }

    @Test
    fun historyIsNewestFirstAndCapped() {
        var history = emptyList<RunHistoryEntry>()
        for (i in 1..150) {
            history = RunHistoryLogic.record(
                history,
                RunHistoryEntry.targeted(
                    finishedMs = i * 1_000L,
                    packageName = "com.example.$i",
                    detail = "App $i",
                    threatsFound = 0,
                ),
            )
        }
        assertEquals(RunHistoryLogic.MAX_ENTRIES, history.size)
        assertEquals(150_000L, history.first().finishedMs)
        assertTrue(
            history.zipWithNext().all { (a, b) -> a.finishedMs >= b.finishedMs },
        )
    }

    // -----------------------------------------------------------------------
    // Backfill: history is never empty after scans ran
    // -----------------------------------------------------------------------

    @Test
    fun lastCompletedScanBackfillsIntoHistory() {
        // The "No runs yet" bug: scans ran and persisted reports,
        // but run history showed nothing. Backfill turns the last
        // completed scan into a run entry.
        val merged = RunHistoryLogic.mergeWithBackfill(
            explicit = emptyList(),
            reports = listOf(report(scannedAtMs = 10_000, dangers = 1, score = 90)),
            removals = emptyList(),
        )
        assertEquals(1, merged.size)
        val entry = merged.single()
        assertEquals(RunType.FULL, entry.type)
        assertEquals(10_000L, entry.reportMs)
        assertEquals(42, entry.appsChecked)
        assertEquals(1, entry.threatsFound)
        assertEquals(RunOutcome.THREATS_FOUND, entry.outcome)
    }

    @Test
    fun explicitEntryWinsOverBackfillForSameReport() {
        val explicit = RunHistoryEntry.fullScan(
            RunType.MANUAL_FULL, reportMs = 10_000, finishedMs = 10_400,
            appsChecked = 42, threatsFound = 0, score = 100,
        )
        val merged = RunHistoryLogic.mergeWithBackfill(
            explicit = listOf(explicit),
            reports = listOf(report(scannedAtMs = 10_000)),
            removals = emptyList(),
        )
        assertEquals(1, merged.size)
        assertEquals(RunType.MANUAL_FULL, merged.single().type)
    }

    @Test
    fun reportMergeArtifactNearTargetedCheckIsNotAFullScan() {
        // A targeted check rewrites the latest report with a fresh
        // timestamp; that row must not backfill as a phantom
        // full scan.
        val targeted = RunHistoryEntry.targeted(
            finishedMs = 100_000,
            packageName = "com.example.new",
            detail = "New App",
            threatsFound = 0,
        )
        val merged = RunHistoryLogic.mergeWithBackfill(
            explicit = listOf(targeted),
            reports = listOf(report(scannedAtMs = 100_500)),
            removals = emptyList(),
        )
        assertEquals(1, merged.size)
        assertEquals(RunType.TARGETED, merged.single().type)
        // A genuinely older full-scan report still backfills.
        val withOlder = RunHistoryLogic.mergeWithBackfill(
            explicit = listOf(targeted),
            reports = listOf(report(scannedAtMs = 100_500), report(scannedAtMs = 1_000)),
            removals = emptyList(),
        )
        assertEquals(2, withOlder.size)
        assertTrue(withOlder.any { it.type == RunType.FULL && it.reportMs == 1_000L })
    }

    @Test
    fun removalsBackfillWithOutcomeAndRestorable() {
        val merged = RunHistoryLogic.mergeWithBackfill(
            explicit = emptyList(),
            reports = emptyList(),
            removals = listOf(
                removal(id = 1, kind = "DISABLED", removedAtMs = 5_000),
                removal(id = 2, pkg = "com.example.two", kind = "CONTAINED", removedAtMs = 6_000),
                removal(id = 3, pkg = "com.example.three", kind = "DISABLED", removedAtMs = 7_000, reversed = true),
            ),
        )
        assertEquals(3, merged.size)
        val byPkg = merged.associateBy { it.packageName }
        assertEquals(RunOutcome.REMOVED, byPkg["com.example.bad"]?.outcome)
        assertTrue(byPkg["com.example.bad"]?.restorable == true)
        assertEquals(RunOutcome.CONTAINED, byPkg["com.example.two"]?.outcome)
        assertFalse(byPkg["com.example.two"]?.restorable == true)
        // A reversed (restored) removal offers no Restore again.
        assertFalse(byPkg["com.example.three"]?.restorable == true)
    }

    @Test
    fun explicitRemovalWinsOverBackfill() {
        val explicit = RunHistoryEntry.autoRemoval(
            reportMs = 4_500, finishedMs = 5_000,
            packageName = "com.example.bad", appLabel = "Bad App",
            outcome = RunOutcome.REMOVED, restorable = true,
        )
        val merged = RunHistoryLogic.mergeWithBackfill(
            explicit = listOf(explicit),
            reports = emptyList(),
            removals = listOf(removal(removedAtMs = 5_200)),
        )
        assertEquals(1, merged.size)
        assertEquals(explicit.id, merged.single().id)
    }

    @Test
    fun removalKindMapping() {
        assertEquals(RunOutcome.REMOVED, RunHistoryLogic.outcomeForRemovalKind("DISABLED"))
        assertEquals(RunOutcome.REMOVED, RunHistoryLogic.outcomeForRemovalKind("UNINSTALLED"))
        assertEquals(RunOutcome.CONTAINED, RunHistoryLogic.outcomeForRemovalKind("CONTAINED"))
        assertEquals(
            RunOutcome.NEEDS_CONFIRMATION,
            RunHistoryLogic.outcomeForRemovalKind("NEEDS_CONFIRMATION"),
        )
        assertEquals(RunOutcome.SKIPPED, RunHistoryLogic.outcomeForRemovalKind("SKIPPED"))
        assertEquals(RunOutcome.REMOVAL_FAILED, RunHistoryLogic.outcomeForRemovalKind("FAILED"))
        assertEquals(RunOutcome.REMOVAL_FAILED, RunHistoryLogic.outcomeForRemovalKind("???"))
    }

    // -----------------------------------------------------------------------
    // Codec
    // -----------------------------------------------------------------------

    @Test
    fun codecRoundTripsAllEntryKinds() {
        val entries = listOf(
            RunHistoryEntry.fullScan(
                RunType.MANUAL_FULL, reportMs = 10_000, finishedMs = 10_400,
                appsChecked = 42, threatsFound = 1, score = 90,
            ),
            RunHistoryEntry.targeted(
                finishedMs = 11_000, packageName = "com.example.new",
                detail = "New App", threatsFound = 0,
            ),
            RunHistoryEntry.autoRemoval(
                reportMs = 10_000, finishedMs = 11_500,
                packageName = "com.example.bad", appLabel = "Bad App",
                outcome = RunOutcome.REMOVED, restorable = true,
            ),
            RunHistoryEntry.failed(12_000, cancelled = true, detail = "user"),
        )
        val decoded = RunHistoryCodec.decode(RunHistoryCodec.encode(entries))
        assertEquals(entries, decoded)
    }

    @Test
    fun codecHandlesGarbage() {
        assertTrue(RunHistoryCodec.decode(null).isEmpty())
        assertTrue(RunHistoryCodec.decode("").isEmpty())
        assertTrue(RunHistoryCodec.decode("not json").isEmpty())
        assertTrue(RunHistoryCodec.decode("[{\"nope\":1}]").isEmpty())
    }
}
