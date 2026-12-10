package com.appcontrol.pro.v2.permanentdelete

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.StatFs
import java.io.File

/**
 * Android bindings for Permanent Delete: StatFs probe, the dedicated
 * wipe directory, and the low-battery check for the confirmation popup.
 */

/**
 * StatFs-backed probe. [StatFs.getAvailableBytes] already excludes the
 * space Android reserves for the system, so the engine's "usable free
 * space" is exactly what an app may fill — the reserved remainder is
 * honestly reported as unreachable in the UI.
 */
class StatFsFreeSpaceProbe(private val path: File) : FreeSpaceProbe {
    override fun snapshot(): StorageSnapshot {
        val stat = StatFs(path.absolutePath)
        return StorageSnapshot(
            totalBytes = stat.totalBytes,
            freeBytes = stat.availableBytes,
        )
    }
}

object PermanentDeleteDirs {
    const val DIR_NAME: String = "permanent-delete"

    /**
     * Dedicated wipe directory on internal storage:
     * `getExternalFilesDir/permanent-delete`, falling back to
     * `filesDir/permanent-delete` when external files are unavailable.
     * Both live on the internal data partition, so overwriting free
     * space here overwrites the phone's main storage free space.
     */
    fun workDir(context: Context): File {
        val base = context.getExternalFilesDir(null) ?: context.filesDir
        return File(base, DIR_NAME)
    }
}

/** Battery snapshot for the confirmation popup's low-battery warning. */
data class BatterySnapshot(val levelPercent: Int, val charging: Boolean) {
    /** Warn (never block) below 20% while not charging. */
    val lowBatteryWarning: Boolean get() = levelPercent in 0 until 20 && !charging
}

fun readBatterySnapshot(context: Context): BatterySnapshot {
    val intent = runCatching {
        context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
    }.getOrNull() ?: return BatterySnapshot(levelPercent = -1, charging = false)
    val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
    val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
    val percent = if (level >= 0 && scale > 0) level * 100 / scale else -1
    val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
    val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
        status == BatteryManager.BATTERY_STATUS_FULL
    return BatterySnapshot(levelPercent = percent, charging = charging)
}
