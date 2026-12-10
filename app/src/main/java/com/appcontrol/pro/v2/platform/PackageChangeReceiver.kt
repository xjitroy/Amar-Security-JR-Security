package com.appcontrol.pro.v2.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import com.appcontrol.pro.v2.engine.PackageChangeDecision
import com.appcontrol.pro.v2.engine.SmartRunScheduler

/**
 * Runtime PACKAGE_ADDED/REPLACED/REMOVED receiver (feasibility §9).
 *
 * A manifest receiver for PACKAGE_ADDED never fires on targetSdk 36 (not
 * on the implicit-broadcast exception list), so Amar registers this
 * receiver at runtime from long-lived processes: the notification
 * listener's onListenerConnected, Application start (via Smart Run
 * rearm), and the VPN service lifetime. The WorkManager package-diff
 * poll is the reliable fallback for installs made while Amar's process
 * was dead — this receiver only makes the common case instant.
 */
class PackageChangeReceiver(
    private val onPackageChanged: (
        packageName: String,
        kind: com.appcontrol.pro.v2.engine.InstallKind,
    ) -> Unit,
) : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent == null) return
        val pkg = intent.data?.schemeSpecificPart ?: return
        if (!PackageChangeDecision.shouldScan(intent.action, pkg, context.packageName)) return
        // Fresh-install vs update distinction (Worker M): an
        // update fires ADDED with EXTRA_REPLACING and REPLACED;
        // both map to UPDATE so the result notification and
        // history name the check correctly.
        val kind = com.appcontrol.pro.v2.engine.InstallScanLogic.kindForBroadcast(
            intent.action,
            intent.getBooleanExtra(Intent.EXTRA_REPLACING, false),
        )
        onPackageChanged(pkg, kind)
    }
}

/** Idempotent runtime registration helper (safe to call from several lifecycles). */
object PackageChangeRegistration {

    @Volatile
    private var receiver: PackageChangeReceiver? = null

    @Synchronized
    fun register(context: Context) {
        if (receiver != null) return
        val appContext = context.applicationContext
        val newReceiver = PackageChangeReceiver { pkg, kind ->
            SmartRunScheduler.enqueuePackageScan(appContext, pkg, kind)
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appContext.registerReceiver(newReceiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                appContext.registerReceiver(newReceiver, filter)
            }
            receiver = newReceiver
        }
    }

    @Synchronized
    fun unregister(context: Context) {
        val current = receiver ?: return
        runCatching { context.applicationContext.unregisterReceiver(current) }
        receiver = null
    }

    fun isRegistered(): Boolean = receiver != null
}
