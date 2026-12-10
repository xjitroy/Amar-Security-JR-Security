package com.appcontrol.pro.v2.platform

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.appcontrol.pro.v2.AppGraph
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Live Monitoring Island notification actions (v2.1.4 Worker K).
 *
 * Direct actions (Allow once / Keep blocked) execute through
 * [LiveIsland.performDirectAction] — the same firewall decision
 * store as the in-app actions. Confirmation actions (Always
 * allow, malicious overrides) never execute from a broadcast:
 * they open the panel with a pending confirmation instead.
 * Dismissals feed the island's dismissal semantics.
 */
class LiveIslandActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val appContext = context.applicationContext
        when (intent.action) {
            ACTION_DIRECT -> {
                val action = intent.getStringExtra(EXTRA_ACTION)
                    ?.let { name -> LiveIslandAction.entries.firstOrNull { it.name == name } }
                    ?: return
                // Only no-confirmation actions may run directly.
                if (action != LiveIslandAction.ALLOW_ONCE &&
                    action != LiveIslandAction.KEEP_BLOCKED &&
                    action != LiveIslandAction.BLOCK
                ) {
                    return
                }
                val destKey = intent.getStringExtra(EXTRA_DEST_KEY) ?: return
                val ip = intent.getStringExtra(EXTRA_IP) ?: return
                runCatching { AppGraph.init(appContext) }
                LiveIsland.wire(appContext)
                // goAsync: the firewall write must complete even
                // if this broadcast started the process.
                val pending = goAsync()
                CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                    try {
                        LiveIsland.performDirectActionSuspend(
                            context = appContext,
                            action = action,
                            destKey = destKey,
                            host = intent.getStringExtra(EXTRA_HOST),
                            ip = ip,
                            dangerId = intent.getStringExtra(EXTRA_DANGER_ID),
                        )
                    } finally {
                        pending.finish()
                    }
                }
            }
            ACTION_DISMISSED -> {
                runCatching { AppGraph.init(appContext) }
                LiveIsland.wire(appContext)
                LiveIsland.onUserDismissed(appContext)
            }
            ACTION_TOGGLE_ISLAND -> {
                runCatching { AppGraph.init(appContext) }
                LiveIsland.wire(appContext)
                LiveIsland.toggleIslandOff(appContext)
            }
        }
    }

    companion object {
        const val ACTION_DIRECT = "com.appcontrol.pro.action.LIVE_ISLAND_DIRECT"
        const val ACTION_DISMISSED = "com.appcontrol.pro.action.LIVE_ISLAND_DISMISSED"
        const val ACTION_TOGGLE_ISLAND = "com.appcontrol.pro.action.LIVE_ISLAND_TOGGLE"
        const val EXTRA_ACTION = "action"
        const val EXTRA_DEST_KEY = "dest_key"
        const val EXTRA_HOST = "host"
        const val EXTRA_IP = "ip"
        const val EXTRA_DANGER_ID = "danger_id"
    }
}
