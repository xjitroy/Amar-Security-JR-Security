package com.appcontrol.pro.v2.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.appcontrol.pro.v2.AppGraph

/**
 * Re-arms Smart Run after reboot / app update. WorkManager persists periodic
 * work across reboot by itself; re-arming here is a belt-and-braces step
 * (the schedulers KEEP their cadence on steady-state re-arms, v2.1.3) that
 * also re-registers the runtime package receiver. Explicit re-arm matters
 * on OEMs that delay WorkManager's own reschedule: the enqueue calls below
 * run synchronously in onReceive instead of relying only on AppGraph's
 * deferred startup work completing before the boot process is reaped.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            // Some OEMs send QUICKBOOT_POWERON instead of BOOT_COMPLETED.
            "android.intent.action.QUICKBOOT_POWERON",
            -> {
                val appContext = context.applicationContext
                AppGraph.init(appContext)
                // Install catch-up first, synchronously (Worker M):
                // apps installed/updated while the phone was off
                // get their complete check + result notification
                // promptly after boot.
                runCatching {
                    com.appcontrol.pro.v2.engine.SmartRunScheduler
                        .enqueueDiffCatchUpNow(appContext)
                }
                AppGraph.smartRunScheduler.rearm()
                // Behavior collection + threat-feed updates survive reboot.
                runCatching { com.appcontrol.pro.v2.behavior.BehaviorCollectScheduler.arm(appContext) }
                runCatching { com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.arm(appContext) }
                // v2.1.3: offline-DB updates re-arm on boot too (was
                // only armed via AppGraph's deferred startup), plus
                // catch-up checks so an update that fell due while
                // the phone was off runs promptly instead of waiting
                // for the next periodic slot. Both catch-ups are
                // CONNECTED-constrained and internally gated, and
                // neither depends on background monitoring being on.
                runCatching { com.appcontrol.pro.v2.offline.OfflineDbUpdateScheduler.arm(appContext) }
                runCatching { com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.checkOnOpen(appContext) }
                runCatching { com.appcontrol.pro.v2.offline.OfflineDbUpdateScheduler.checkOnOpen(appContext) }
                // Monitoring defaults ON: resume after reboot when the
                // user switch is on and consent is already granted.
                runCatching {
                    if (com.appcontrol.pro.v2.platform.MonitoringPolicy.shouldAutoStart(
                            enabled = MonitoringSettings.isEnabled(appContext),
                            consentGranted = AppGraph.tracking.prepareIntent() == null,
                        )
                    ) {
                        AppGraph.tracking.start()
                    }
                }
            }
        }
    }
}
