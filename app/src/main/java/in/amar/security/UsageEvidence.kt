package `in`.amar.security

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.PowerManager
import android.os.Process
import java.util.Calendar

internal data class UsageEvidence(
    val accessGranted: Boolean,
    val foregroundMs: Map<String, Long>?,
    val lastUsedMs: Map<String, Long>?
)

/** Uses local Android usage history only. An empty or unavailable result is not zero background use. */
internal fun usageAccessGranted(context:Context):Boolean = runCatching {
    context.getSystemService(AppOpsManager::class.java)?.unsafeCheckOpNoThrow(
        AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),context.packageName)==AppOpsManager.MODE_ALLOWED
}.getOrDefault(false)

internal fun readUsageEvidence(context: Context): UsageEvidence {
    if (!usageAccessGranted(context)) return UsageEvidence(false, null, null)
    return runCatching {
        val end = System.currentTimeMillis()
        val start = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, 0); set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0); set(Calendar.MILLISECOND, 0)
        }.timeInMillis
        val manager = context.getSystemService(UsageStatsManager::class.java)
        val usage = manager?.queryAndAggregateUsageStats(start, end)
        if (usage.isNullOrEmpty()) UsageEvidence(true, null, null)
        else UsageEvidence(true, usage.mapValues { it.value.totalTimeInForeground.coerceAtLeast(0L) },
            usage.mapValues { it.value.lastTimeUsed })
    }.getOrElse { UsageEvidence(true, null, null) }
}

internal fun batteryExemption(context: Context, packageName: String): Boolean? = runCatching {
    context.getSystemService(PowerManager::class.java)?.isIgnoringBatteryOptimizations(packageName)
}.getOrNull()

internal fun formatUsage(ms: Long?): String {
    if (ms == null) return "Unavailable"
    val minutes = ms / 60_000L
    return if (minutes < 60L) "$minutes min" else "${minutes / 60L} h ${minutes % 60L} min"
}
