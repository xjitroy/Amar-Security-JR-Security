package com.appcontrol.pro.v2.permanentdelete

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Purpose-proof tests for the Permanent Delete wipe engine (v2.1).
 *
 * A temp-dir harness + scripted free-space probe drive the production
 * engine at kilobyte scale and prove: coverage math (written / usable
 * at pass start), dynamic recheck fills reappearing space, cancel
 * cleans temp files, existing sentinel files are untouched, ENOSPC is
 * treated as "full", the safety margin is never crossed, temp files
 * are deleted between passes, and cleanup-on-launch removes leftovers.
 */
class PermanentDeleteEngineTest {

    // -- Harness ------------------------------------------------------------

    private val testConfig = WipeConfig(
        minMarginBytes = 10_000,
        marginFraction = 0.0,
        maxChunkBytes = 30_000,
        minChunkBytes = 10_000,
        bufferBytes = 1_000,
        recheckThresholdBytes = 5_000,
        recheckDelayMs = 0,
    )

    /**
     * Scripted probe: free = total − baseUsed − bytesOnDisk(workDir)
     * + bonusFree. [bonusFree] simulates other apps freeing space
     * mid-wipe. Records the lowest free space ever observed.
     */
    private class FakeProbe(
        val total: Long,
        val baseUsed: Long,
        val workDir: File,
    ) : FreeSpaceProbe {
        @Volatile var bonusFree: Long = 0
        @Volatile var minFreeObserved: Long = Long.MAX_VALUE

        override fun snapshot(): StorageSnapshot {
            val onDisk = workDir.listFiles().orEmpty().sumOf { it.length() }
            val free = (total - baseUsed - onDisk + bonusFree).coerceAtLeast(0)
            if (free < minFreeObserved) minFreeObserved = free
            return StorageSnapshot(totalBytes = total, freeBytes = free)
        }
    }

    /** Writer that writes half the target then reports ENOSPC (full). */
    private class HalfThenFullWriter : TempFileWriter {
        override fun writeChunk(
            file: File,
            targetBytes: Long,
            shouldContinue: () -> Boolean,
            onBytesWritten: (Long) -> Unit,
        ): WriteOutcome {
            val toWrite = targetBytes / 2
            FileOutputStream(file).use { out ->
                var written = 0L
                val buffer = ByteArray(1_000)
                while (written < toWrite) {
                    val chunk = minOf(buffer.size.toLong(), toWrite - written).toInt()
                    out.write(buffer, 0, chunk)
                    written += chunk
                    onBytesWritten(written)
                }
                out.fd.sync()
            }
            return WriteOutcome(bytesWritten = toWrite, hitNoSpace = true, cancelled = false)
        }
    }

    private fun tempDir(): File = Files.createTempDirectory("pd-wipe-test").toFile()

    private fun tempFilesIn(dir: File): List<File> =
        dir.listFiles { f -> f.name.startsWith(WipeEngine.TEMP_PREFIX) }.orEmpty().toList()

    private fun newEngine(
        dir: File,
        probe: FakeProbe,
        writer: TempFileWriter = SecureRandomTempFileWriter(testConfig),
        sleeper: (Long) -> Unit = {},
        clock: () -> Long = System::currentTimeMillis,
    ): WipeEngine = WipeEngine(
        workDir = dir,
        probe = probe,
        writer = writer,
        config = testConfig,
        clock = clock,
        sleeper = sleeper,
    )

    // -- Mode + margin contract ---------------------------------------------

    @Test
    fun modesAreDeepAndAdvancedOnly() {
        // No 1-pass mode exists (Jit, 7 Dec 2026 21:40 IST).
        assertEquals(2, WipeMode.entries.size)
        assertEquals(2, WipeMode.DEEP.passes)
        assertEquals(5, WipeMode.DEEP.maxRecheckLoops)
        assertEquals(3, WipeMode.ADVANCED.passes)
        assertEquals(10, WipeMode.ADVANCED.maxRecheckLoops)
    }

    @Test
    fun marginIsMaxOf256MiBAndHalfPercent() {
        val config = WipeConfig()
        assertEquals(268_435_456L, config.marginFor(10L * 1024 * 1024 * 1024))
        assertEquals(536_870_912L, config.marginFor(100L * 1024 * 1024 * 1024))
    }

    // -- Coverage proof ------------------------------------------------------

    @Test
    fun fullFillCoversAllUsableSpaceEachPass() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val report = newEngine(dir, probe).run(WipeMode.DEEP, { false }) {}

        // usable = 150_000 free − 10_000 margin = 140_000 per pass.
        assertFalse(report.cancelled)
        assertEquals(2, report.passesCompleted)
        assertEquals(280_000L, report.totalBytesWritten)
        report.passes.forEach { pass ->
            assertEquals(140_000L, pass.usableAtStart)
            assertEquals(140_000L, pass.bytesWritten)
            assertEquals(100.0, pass.coveragePercent, 0.001)
        }
        assertEquals(100.0, report.overallCoveragePercent, 0.001)
        assertTrue(tempFilesIn(dir).isEmpty())
        dir.deleteRecursively()
    }

    @Test
    fun coverageMathUsesWrittenOverUsableAtPassStart() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val report = newEngine(dir, probe, writer = HalfThenFullWriter())
            .run(WipeMode.DEEP, { false }) {}

        // Each fill writes half a 30k chunk (15k) then hits "full";
        // 1 initial fill + 5 bounded recheck refills = 90k per pass.
        val pass = report.passes.first()
        assertEquals(140_000L, pass.usableAtStart)
        assertEquals(90_000L, pass.bytesWritten)
        assertTrue(pass.hitStorageFull)
        assertEquals(90_000.0 / 140_000.0 * 100.0, pass.coveragePercent, 0.001)
        assertTrue(pass.coveragePercent < 100.0)
        assertEquals(5, pass.recheckLoops)
        assertTrue(tempFilesIn(dir).isEmpty())
        dir.deleteRecursively()
    }

    // -- Dynamic recheck -----------------------------------------------------

    @Test
    fun recheckFillsSpaceThatReappearsMidWipe() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val bonusAdded = AtomicBoolean(false)
        val sleeper: (Long) -> Unit = {
            // Another app frees 40k while the engine waits to recheck.
            if (bonusAdded.compareAndSet(false, true)) probe.bonusFree = 40_000
        }
        val report = newEngine(dir, probe, sleeper = sleeper).run(WipeMode.DEEP, { false }) {}

        val pass1 = report.passes[0]
        // Initial fill 140k + recheck refill 40k.
        assertEquals(180_000L, pass1.bytesWritten)
        assertEquals(2, pass1.recheckLoops)
        // Coverage caps at 100 even though reappearing space was refilled.
        assertEquals(100.0, pass1.coveragePercent, 0.001)
        // Pass 2 sees the larger usable space from the start.
        assertEquals(180_000L, report.passes[1].usableAtStart)
        assertTrue(tempFilesIn(dir).isEmpty())
        dir.deleteRecursively()
    }

    // -- Safety: margin, sentinels, cancel, cleanup --------------------------

    @Test
    fun safetyMarginIsNeverCrossed() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        var freeAtFirstRecheck = -1L
        newEngine(dir, probe).run(WipeMode.ADVANCED, { false }) { progress ->
            if (progress.phase == WipePhase.RECHECK && freeAtFirstRecheck < 0) {
                freeAtFirstRecheck = progress.currentFreeBytes
            }
        }
        // The fill stops exactly at the margin, never at 0 bytes free.
        assertEquals(10_000L, freeAtFirstRecheck)
        assertTrue(probe.minFreeObserved >= 10_000L)
        dir.deleteRecursively()
    }

    @Test
    fun existingSentinelFilesAreUntouched() {
        val dir = tempDir()
        val sentinelInWorkDir = File(dir, "keep.txt").apply { writeText("important-data") }
        val parent = dir.parentFile
        val sentinelOutside = File(parent, "pd-sentinel-${System.nanoTime()}.txt")
            .apply { writeText("outside-data") }
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        newEngine(dir, probe).run(WipeMode.DEEP, { false }) {}

        assertTrue(sentinelInWorkDir.exists())
        assertEquals("important-data", sentinelInWorkDir.readText())
        assertEquals("outside-data", sentinelOutside.readText())
        assertTrue(tempFilesIn(dir).isEmpty())
        sentinelOutside.delete()
        dir.deleteRecursively()
    }

    @Test
    fun cancelStopsAndCleansTempFiles() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val cancel = AtomicBoolean(false)
        val report = newEngine(dir, probe).run(
            WipeMode.ADVANCED,
            { cancel.get() },
        ) { progress ->
            if (progress.bytesWrittenTotal >= 30_000) cancel.set(true)
        }

        assertTrue(report.cancelled)
        assertTrue(report.totalBytesWritten >= 30_000)
        assertTrue(report.tempFilesCleaned >= 1)
        assertTrue(tempFilesIn(dir).isEmpty())
        dir.deleteRecursively()
    }

    @Test
    fun tempFilesAreDeletedBetweenPasses() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        var tempBytesAtPass2Start = -1L
        newEngine(dir, probe).run(WipeMode.DEEP, { false }) { progress ->
            if (progress.phase == WipePhase.MULTIPLE_PASSES) {
                tempBytesAtPass2Start = tempFilesIn(dir).sumOf { it.length() }
            }
        }
        // Blocks recycle: pass 2 starts with no pass-1 temp files on disk.
        assertEquals(0L, tempBytesAtPass2Start)
        dir.deleteRecursively()
    }

    @Test
    fun cleanupOnLaunchRemovesOnlyWipeLeftovers() {
        val dir = tempDir()
        File(dir, "${WipeEngine.TEMP_PREFIX}p1_0_123.tmp").writeBytes(ByteArray(100))
        File(dir, "${WipeEngine.TEMP_PREFIX}p2_3_456.tmp").writeBytes(ByteArray(100))
        val keep = File(dir, "keep.txt").apply { writeText("keep") }

        val removed = WipeEngine.cleanupLeftovers(dir)

        assertEquals(2, removed)
        assertTrue(tempFilesIn(dir).isEmpty())
        assertTrue(keep.exists())
        dir.deleteRecursively()
    }

    // -- ENOSPC + report honesty ----------------------------------------------

    @Test
    fun enospcIsTreatedAsFullNotAsCrash() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val report = newEngine(dir, probe, writer = HalfThenFullWriter())
            .run(WipeMode.DEEP, { false }) {}

        assertFalse(report.cancelled)
        assertTrue(report.passes.all { it.hitStorageFull })
        assertTrue(tempFilesIn(dir).isEmpty())
        dir.deleteRecursively()
    }

    @Test
    fun noSpaceDetectionMatchesEnospcMessages() {
        assertTrue(
            SecureRandomTempFileWriter.isNoSpace(
                IOException("No space left on device"),
            ),
        )
        assertTrue(
            SecureRandomTempFileWriter.isNoSpace(
                IOException("write failed", IOException("ENOSPC")),
            ),
        )
        assertFalse(
            SecureRandomTempFileWriter.isNoSpace(IOException("Permission denied")),
        )
    }

    @Test
    fun reportCarriesDurationAndHonestTotals() {
        val dir = tempDir()
        val probe = FakeProbe(total = 200_000, baseUsed = 50_000, workDir = dir)
        val ticks = AtomicLong(1_000_000)
        val report = newEngine(dir, probe, clock = { ticks.addAndGet(250) })
            .run(WipeMode.DEEP, { false }) {}

        assertEquals(200_000L, report.totalStorageBytes)
        assertEquals(150_000L, report.freeAtStartBytes)
        assertEquals(10_000L, report.marginBytes)
        assertTrue(report.durationMs > 0)
        assertEquals(2, report.totalRecheckLoops) // one stable recheck per pass
        assertTrue(report.tempFilesCleaned > 0)
        dir.deleteRecursively()
    }
}
