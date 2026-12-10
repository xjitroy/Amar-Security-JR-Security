package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * v2.1.8 Problem 3 (Jit, 22:18 IST): full-scan checkpoint
 * store contract — durable round-trip, 24 h expiry discard,
 * manual-stop clear, and the resumed queue (checked skipped,
 * new apps appended at the end).
 */
class V218CheckpointResumeTest {

    private val nowMs = 1_800_000_000_000L

    private fun store(): Pair<FullScanCheckpointStore, File> {
        val dir = Files.createTempDirectory("v218-checkpoint").toFile()
        val file = File(dir, "full_scan_checkpoint.json")
        return FullScanCheckpointStore(file) to file
    }

    private fun checkpoint(
        updatedAtMs: Long = nowMs,
        heuristicChecked: List<String> = listOf("com.a.one", "com.a.two"),
    ): FullScanCheckpoint = FullScanCheckpoint(
        startedAtMs = nowMs - 60_000,
        updatedAtMs = updatedAtMs,
        queueOrder = listOf("com.a.one", "com.a.two", "com.a.three", "com.a.four"),
        heuristicChecked = heuristicChecked,
        heuristicDangers = listOf(
            Danger(
                id = "excess-notif-com.a.one",
                app = AppRef("com.a.one", "One", 10101, false, 3, "com.android.vending", 0, 0, true),
                kind = DangerKind.EXCESS_NOTIFICATIONS,
                severity = DangerSeverity.MEDIUM,
                title = "Too many notifications",
                reason = "reason",
                evidence = "evidence",
                action = null,
            ),
        ),
        infoNotes = emptyList(),
        heuristicComplete = false,
        offlineChecked = listOf("com.a.one"),
        offlineDangers = emptyList(),
    )

    @Test
    fun checkpointRoundTripsThroughStore() {
        val (store, _) = store()
        store.save(checkpoint())
        val loaded = store.loadResumable(nowMs + 1_000)
        assertNotNull(loaded)
        assertEquals(
            listOf("com.a.one", "com.a.two", "com.a.three", "com.a.four"),
            loaded!!.queueOrder,
        )
        assertEquals(listOf("com.a.one", "com.a.two"), loaded.heuristicChecked)
        assertEquals(1, loaded.heuristicDangers.size)
        assertEquals("excess-notif-com.a.one", loaded.heuristicDangers[0].id)
        assertEquals("com.a.one", loaded.heuristicDangers[0].app?.packageName)
        assertEquals(listOf("com.a.one"), loaded.offlineChecked)
    }

    @Test
    fun checkpointOlderThan24HoursIsDiscarded() {
        val (store, file) = store()
        store.save(checkpoint(updatedAtMs = nowMs))
        // 24 h + 1 ms later: expired, discarded, file gone.
        val later = nowMs + FullScanCheckpoint.RESUME_WINDOW_MS + 1
        assertNull(store.loadResumable(later))
        assertFalse(file.exists())
        // Exactly at the boundary it still resumes.
        store.save(checkpoint(updatedAtMs = nowMs))
        assertNotNull(store.loadResumable(nowMs + FullScanCheckpoint.RESUME_WINDOW_MS))
    }

    @Test
    fun manualStopClearRemovesCheckpoint() {
        val (store, file) = store()
        store.save(checkpoint())
        assertTrue(file.exists())
        store.clear()
        assertFalse(file.exists())
        assertNull(store.loadResumable(nowMs))
    }

    @Test
    fun resumedQueueSkipsCheckedAndAppendsNewApps() {
        val cp = checkpoint()
        val current = listOf(
            "com.a.one", "com.a.two", "com.a.three", "com.a.four", "com.a.new",
        )
        val remaining = FullScanCheckpoint.remainingQueue(
            cp, current, cp.heuristicChecked.toSet(),
        )
        // Checked packages skipped; original order kept; the
        // app installed during the interruption is appended
        // at the END — scanned in the same run, never a
        // queue restart.
        assertEquals(listOf("com.a.three", "com.a.four", "com.a.new"), remaining)
    }

    @Test
    fun resumedQueueDropsUninstalledApps() {
        val cp = checkpoint()
        val current = listOf("com.a.one", "com.a.three", "com.a.four")
        val remaining = FullScanCheckpoint.remainingQueue(
            cp, current, cp.heuristicChecked.toSet(),
        )
        assertEquals(listOf("com.a.three", "com.a.four"), remaining)
    }

    @Test
    fun corruptedCheckpointLoadsAsNull() {
        val (store, file) = store()
        file.writeText("{not json")
        assertNull(store.load())
        assertNull(store.loadResumable(nowMs))
    }
}
