package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.network.LocalVpnService
import com.appcontrol.pro.v2.engine.ScanService
import com.appcontrol.pro.v2.permanentdelete.PermanentDeleteService

/**
 * Single early creation point for every notification channel
 * (v2.1.2, Finding 1).
 *
 * Channels are created in Application.onCreate — before the
 * POST_NOTIFICATIONS request — so the system notification settings
 * already list Amar Security's real channels when the user lands
 * there. Each owner keeps its own channel definition (this object
 * only aggregates the calls, never redefines a channel):
 *
 *  - [SmartRunNotifications]: threat_alerts, threat_alerts_low, smart_run,
 *    malware_alerts (extreme MALWARE channel; toggle variants on demand)
 *  - [IslandAlerts]: acp_island_alerts
 *  - [LiveIsland]: acp_live_island (live monitoring line, v2.1.4)
 *  - [ScanService]: acp_scan_progress
 *  - [PermanentDeleteService]: acp_permanent_delete
 *  - [LocalVpnService]: acp_local_vpn, acp_vpn_security
 *
 * Channel creation is idempotent on Android (re-creating an existing
 * channel keeps the user's per-channel settings), and each owner also
 * ensures its channel at post time as before.
 */
object NotificationChannels {

    fun ensureAll(context: Context) {
        val appContext = context.applicationContext
        runCatching { SmartRunNotifications.ensureChannels(appContext) }
        runCatching { IslandAlerts.ensureChannel(appContext) }
        runCatching { LiveIsland.ensureChannel(appContext) }
        runCatching { ScanService.ensureChannel(appContext) }
        runCatching { PermanentDeleteService.ensureChannel(appContext) }
        runCatching { LocalVpnService.ensureChannels(appContext) }
    }
}
