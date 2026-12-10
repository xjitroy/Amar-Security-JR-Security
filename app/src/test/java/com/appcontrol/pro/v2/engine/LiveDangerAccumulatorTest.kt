package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.ScanReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Live-findings accumulator (v2.1.3): streamed detections appear
 * immediately, completed stage reports reconcile the list, and
 * the display filter keeps final-pass-suppressed findings out
 * from the start — the live list and the final list agree.
 */
class LiveDangerAccumulatorTest {

    private fun danger(
        id: String,
        severity: DangerSeverity = DangerSeverity.HIGH,
        evidence: String = "e-$id",
    ): Danger = Danger(
        id = id,
        app = null,
        kind = DangerKind.SENSITIVE_COMBO,
        severity = severity,
        title = "t-$id",
        reason = "r-$id",
        evidence = evidence,
        action = null,
    )

    private fun stageReport(dangers: List<Danger>, appsScanned: Int = 498): ScanReport =
        ScanReport(
            score = 90,
            dangers = dangers,
            appsScanned = appsScanned,
            scannedAtMs = 1_700_000_000_000L,
            trackingUsed = false,
            notes = emptyList(),
        )

    @Test
    fun streamedDetectionsAppearImmediately() {
        val acc = LiveDangerAccumulator()
        acc.onDetections(listOf(danger("d1")))
        assertEquals(listOf("d1"), acc.snapshot().map { it.id })
        acc.onDetections(listOf(danger("d2"), danger("d3")))
        assertEquals(listOf("d1", "d2", "d3"), acc.snapshot().map { it.id })
    }

    @Test
    fun escalationReplacesById() {
        val acc = LiveDangerAccumulator()
        acc.onDetections(listOf(danger("d1", DangerSeverity.MEDIUM)))
        acc.onDetections(listOf(danger("d1", DangerSeverity.CRITICAL, "escalated")))
        assertEquals(1, acc.snapshot().size)
        assertEquals(DangerSeverity.CRITICAL, acc.snapshot().first().severity)
        assertEquals("escalated", acc.snapshot().first().evidence)
    }

    @Test
    fun displayFilterKeepsSuppressedFindingsOut() {
        // The filter stands in for the system-app/non-threat
        // policy: filtered findings never enter the live list.
        val acc = LiveDangerAccumulator(
            displayFilter = { batch -> batch.filterNot { it.id == "core-silent" } },
        )
        acc.onDetections(listOf(danger("core-silent"), danger("real")))
        assertEquals(listOf("real"), acc.snapshot().map { it.id })
    }

    @Test
    fun stageReportAdoptionReconcilesStreamedList() {
        val acc = LiveDangerAccumulator()
        acc.onDetections(listOf(danger("streamed-only"), danger("kept")))
        // Stage pass merged/suppressed: base has "kept" + a
        // stage-generated warning; "streamed-only" is gone.
        acc.onStageReport(stageReport(listOf(danger("kept"), danger("oem-generated"))))
        assertEquals(
            listOf("kept", "oem-generated"),
            acc.snapshot().map { it.id },
        )
    }

    @Test
    fun detectionsAfterStageOverlayTheBase() {
        val acc = LiveDangerAccumulator()
        acc.onStageReport(stageReport(listOf(danger("base"))))
        acc.onDetections(listOf(danger("offline-hit")))
        assertEquals(listOf("base", "offline-hit"), acc.snapshot().map { it.id })
        // A newer streamed form of a base danger wins by id.
        acc.onDetections(listOf(danger("base", DangerSeverity.CRITICAL, "worse")))
        val base = acc.snapshot().first { it.id == "base" }
        assertEquals(DangerSeverity.CRITICAL, base.severity)
        assertEquals(2, acc.snapshot().size)
    }

    @Test
    fun progressOnlyReportsAreIgnored() {
        val acc = LiveDangerAccumulator()
        acc.onDetections(listOf(danger("d1")))
        // Empty progress report (appsScanned = 0) must not wipe the list.
        acc.onStageReport(stageReport(emptyList(), appsScanned = 0))
        assertEquals(listOf("d1"), acc.snapshot().map { it.id })
    }

    @Test
    fun repeatedStageReportIsNoOp() {
        val acc = LiveDangerAccumulator()
        val report = stageReport(listOf(danger("base")))
        acc.onStageReport(report)
        acc.onDetections(listOf(danger("after")))
        // Offline progress re-emits the heuristic report: the
        // streamed detection after it must survive.
        acc.onStageReport(report)
        assertEquals(listOf("base", "after"), acc.snapshot().map { it.id })
    }

    @Test
    fun emptyAccumulatorSnapshotsEmpty() {
        assertTrue(LiveDangerAccumulator().snapshot().isEmpty())
    }
}
