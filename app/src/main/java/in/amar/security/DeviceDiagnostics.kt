package `in`.amar.security

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock

internal data class DeviceDiagnostics(
    val sampledAt: Long,
    val uptimeMs: Long,
    val rxBytes: Long?,
    val txBytes: Long?,
    val mobileRxBytes: Long?,
    val mobileTxBytes: Long?,
    val currentMicroamps: Int?,
    val chargeMicroampHours: Int?,
    val cycleCount: Int?,
    val health: String?,
    val powerSave: Boolean?,
    val thermal: String?,
    val memoryAvailableBytes: Long?,
    val memoryTotalBytes: Long?,
    val securityPatch: String
)

internal fun readDeviceDiagnostics(context: Context): DeviceDiagnostics {
    fun counter(read: () -> Long): Long? = runCatching { read().takeIf { it >= 0L } }.getOrNull()
    val bm = context.getSystemService(BatteryManager::class.java)
    fun property(id: Int): Int? = runCatching {
        bm?.getIntProperty(id)?.takeUnless { it == Int.MIN_VALUE }
    }.getOrNull()
    val battery = runCatching { context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }.getOrNull()
    val health = when(battery?.getIntExtra(BatteryManager.EXTRA_HEALTH, -1)) {
        BatteryManager.BATTERY_HEALTH_GOOD -> "Good (OS reported)"
        BatteryManager.BATTERY_HEALTH_OVERHEAT -> "Overheat"
        BatteryManager.BATTERY_HEALTH_DEAD -> "Dead"
        BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "Overvoltage"
        BatteryManager.BATTERY_HEALTH_UNSPECIFIED_FAILURE -> "Failure"
        BatteryManager.BATTERY_HEALTH_COLD -> "Cold"
        else -> null
    }
    val power = context.getSystemService(PowerManager::class.java)
    val thermal = runCatching {
        when(power?.currentThermalStatus) {
            PowerManager.THERMAL_STATUS_NONE -> "None"
            PowerManager.THERMAL_STATUS_LIGHT -> "Light"
            PowerManager.THERMAL_STATUS_MODERATE -> "Moderate"
            PowerManager.THERMAL_STATUS_SEVERE -> "Severe"
            PowerManager.THERMAL_STATUS_CRITICAL -> "Critical"
            PowerManager.THERMAL_STATUS_EMERGENCY -> "Emergency"
            PowerManager.THERMAL_STATUS_SHUTDOWN -> "Shutdown"
            else -> null
        }
    }.getOrNull()
    val memory = runCatching {
        val manager = context.getSystemService(ActivityManager::class.java)
        manager?.let { ActivityManager.MemoryInfo().also(it::getMemoryInfo) }
    }.getOrNull()
    val cycles = if (Build.VERSION.SDK_INT >= 34)
        battery?.getIntExtra("android.os.extra.CYCLE_COUNT", -1)?.takeIf { it >= 0 } else null
    return DeviceDiagnostics(System.currentTimeMillis(), SystemClock.elapsedRealtime(),
        counter(TrafficStats::getTotalRxBytes), counter(TrafficStats::getTotalTxBytes),
        counter(TrafficStats::getMobileRxBytes), counter(TrafficStats::getMobileTxBytes),
        property(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW),
        property(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)?.takeIf { it >= 0 },
        cycles, health, runCatching { power?.isPowerSaveMode }.getOrNull(), thermal,
        memory?.availMem, memory?.totalMem, Build.VERSION.SECURITY_PATCH.orEmpty())
}
