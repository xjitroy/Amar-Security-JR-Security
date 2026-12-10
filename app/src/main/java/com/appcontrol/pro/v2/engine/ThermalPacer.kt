package com.appcontrol.pro.v2.engine

import android.content.Context
import android.os.Build
import android.os.PowerManager
import kotlinx.coroutines.delay
import kotlinx.coroutines.yield

/**
 * Thermal-aware pacing for scan work (Jit, 9 Dec 2026 19:20 IST:
 * the phone heats up during a full scan).
 *
 * The heavy scan work (APK hashing, YARA batches) is paced by
 * device thermal status:
 *  - COOL (NONE/LIGHT): no added delay, full parallelism.
 *  - WARM (MODERATE): short pauses between batches, serial work.
 *  - HOT (SEVERE): heavy work waits for the device to cool below
 *    SEVERE (polled once a second), capped so the scan still
 *    completes — after the cap it continues slowly instead of
 *    stalling forever.
 *  - CRITICAL (CRITICAL and above): same wait with a longer cap
 *    and slower continuation.
 *
 * Coverage is never skipped: pacing only changes *when* work
 * runs, never *whether* it runs. Status and delay are injectable
 * so the pacing policy is unit-testable without a hot phone.
 */
class ThermalPacer(
    private val statusProvider: () -> Int,
    private val delayFn: suspend (Long) -> Unit = { delay(it) },
    private val yieldFn: suspend () -> Unit = { yield() },
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {

    enum class Level { COOL, WARM, HOT, CRITICAL }

    fun level(): Level = levelFor(statusProvider())

    /** Parallel heavy batches allowed at the current temperature. */
    fun parallelism(): Int = when (level()) {
        Level.COOL -> 2
        Level.WARM, Level.HOT, Level.CRITICAL -> 1
    }

    /**
     * Called before each heavy batch (hashing / engine batch).
     * Waits out heat, then returns so the batch can run.
     */
    suspend fun paceBeforeHeavyWork() {
        when (level()) {
            Level.COOL -> yieldFn()
            Level.WARM -> {
                yieldFn()
                delayFn(WARM_PAUSE_MS)
            }
            Level.HOT -> {
                waitForCooldown(capMs = HOT_WAIT_CAP_MS)
                delayFn(HOT_PAUSE_MS)
            }
            Level.CRITICAL -> {
                waitForCooldown(capMs = CRITICAL_WAIT_CAP_MS)
                delayFn(CRITICAL_PAUSE_MS)
            }
        }
    }

    /**
     * Light pacing for cheap per-app evaluation loops: yields so
     * the UI stays responsive, and adds a short pause only when
     * the device is already warm or hotter.
     */
    suspend fun paceLight() {
        when (level()) {
            Level.COOL -> yieldFn()
            Level.WARM -> {
                yieldFn()
                delayFn(WARM_LIGHT_PAUSE_MS)
            }
            Level.HOT, Level.CRITICAL -> {
                yieldFn()
                delayFn(HOT_LIGHT_PAUSE_MS)
            }
        }
    }

    private suspend fun waitForCooldown(capMs: Long) {
        val started = nowMs()
        while (level() == Level.HOT || level() == Level.CRITICAL) {
            if (nowMs() - started >= capMs) return
            delayFn(POLL_MS)
        }
    }

    companion object {
        // PowerManager thermal status values (API 29+).
        const val STATUS_NONE = 0
        const val STATUS_LIGHT = 1
        const val STATUS_MODERATE = 2
        const val STATUS_SEVERE = 3
        const val STATUS_CRITICAL = 4

        const val WARM_PAUSE_MS = 150L
        const val HOT_PAUSE_MS = 400L
        const val CRITICAL_PAUSE_MS = 800L
        const val WARM_LIGHT_PAUSE_MS = 25L
        const val HOT_LIGHT_PAUSE_MS = 100L
        const val POLL_MS = 1_000L
        const val HOT_WAIT_CAP_MS = 45_000L
        const val CRITICAL_WAIT_CAP_MS = 90_000L

        fun levelFor(status: Int): Level = when {
            status >= STATUS_CRITICAL -> Level.CRITICAL
            status == STATUS_SEVERE -> Level.HOT
            status == STATUS_MODERATE -> Level.WARM
            else -> Level.COOL
        }

        /** Production pacer reading the device thermal status. */
        fun android(context: Context): ThermalPacer {
            val appContext = context.applicationContext
            return ThermalPacer(
                statusProvider = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        runCatching {
                            val pm = appContext.getSystemService(PowerManager::class.java)
                            pm?.currentThermalStatus ?: STATUS_NONE
                        }.getOrDefault(STATUS_NONE)
                    } else {
                        STATUS_NONE
                    }
                },
            )
        }
    }
}
