package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.appcontrol.pro.v2.AppGraph
import java.util.concurrent.TimeUnit

/**
 * VPN server-list auto-update (Jit, 8 Dec 00:39): the VPN Gate +
 * Riseup lists refresh twice daily in the background (same cadence
 * as the threat feeds), on app open, and at connect time — stale
 * entries are pruned and new servers appear with no app update and
 * no manual refresh. Per-client throttles keep the sources polite;
 * the last-good cached list serves offline.
 */
class EgressPoolRefreshWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        AppGraph.init(applicationContext)
        runCatching { AppGraph.egress.refreshPool(force = false) }
        return Result.success()
    }

    companion object {
        private const val UNIQUE_NAME = "egress-pool-refresh"

        /**
         * v2.1.7 (Jit, 19:20 IST): the VPN server-list refresh
         * runs in the background only for users who actually
         * use the Global VPN, once daily. Everyone else gets
         * no background work (lists still refresh on screen
         * open / connect). Cancels any legacy schedule.
         */
        fun enqueue(context: Context) {
            val workManager = WorkManager.getInstance(context.applicationContext)
            if (!VpnUsedStore.isUsed(context)) {
                workManager.cancelUniqueWork(UNIQUE_NAME)
                return
            }
            val request = PeriodicWorkRequestBuilder<EgressPoolRefreshWorker>(
                24, TimeUnit.HOURS,
            ).build()
            workManager.enqueueUniquePeriodicWork(
                UNIQUE_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request,
            )
        }

        /** Records first Global VPN use and arms the daily refresh. */
        fun markUsed(context: Context) {
            VpnUsedStore.markUsed(context)
            enqueue(context)
        }
    }
}


/** Whether the user has ever used the Global VPN (v2.1.7). */
object VpnUsedStore {

    private const val PREFS_NAME = "vpn_used_store"
    private const val KEY_USED = "global_vpn_used"

    fun isUsed(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_USED, false)

    fun markUsed(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_USED, true).apply()
    }
}
