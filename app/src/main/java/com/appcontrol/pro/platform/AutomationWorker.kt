package com.appcontrol.pro.platform

import android.content.Context
import android.os.PowerManager
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.appcontrol.pro.jni.NativeBridge
import org.json.JSONObject
import java.util.Calendar
import java.util.concurrent.TimeUnit

/**
 * Deferrable WorkManager automation evaluator (F156-F163).
 * Never runs destructive actions; skips privileged actions when Shizuku is disconnected.
 */
class AutomationWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val bat = BatteryMonitorProvider(applicationContext).readBatteryInfo()
        val pm = applicationContext.getSystemService(PowerManager::class.java)
        val screenOff = pm?.isInteractive == false
        val hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY)

        val ctxJson = JSONObject().apply {
            put("now_ms", System.currentTimeMillis())
            put("screen_off", screenOff)
            put("battery_pct", bat.levelPct ?: 50)
            put("is_charging", bat.isCharging)
            if (bat.temperatureTenthsC != null) put("temp_tenths_c", bat.temperatureTenthsC)
            put("current_hour_24", hour)
            put("shizuku_connected", false) // Evaluated safely without holding UI binder; live execution occurs via active Shizuku session
            put("new_app_event", false)
            put("anomaly_event", false)
        }

        runCatching { NativeBridge.nativeEvaluateAutomation(ctxJson.toString()) }
        return Result.success()
    }

    companion object {
        private const val WORK_NAME = "acp_automation_periodic"

        fun schedule(context: Context) {
            val req = PeriodicWorkRequestBuilder<AutomationWorker>(30, TimeUnit.MINUTES).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                req,
            )
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        }
    }
}
