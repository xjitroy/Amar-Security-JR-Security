package com.appcontrol.pro.v2.platform

import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground shell for Danger Mode (Jit, 9 Dec 2026): the run
 * continues in the background while the user leaves the app.
 * Execution lives in [DangerModeRunController]; this service
 * only holds foreground priority and mirrors progress into
 * the single Amar Security notification (same id/channel as
 * the island notification — never a second one).
 */
class DangerModeService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var collectorStarted = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        runCatching { com.appcontrol.pro.v2.AppGraph.init(this) }
        runCatching { LiveIsland.wire(this) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // System restart after a kill (null intent): resume
        // the checkpointed run automatically (Jit, 9 Dec 2026).
        if (intent == null) {
            DangerModeRunController.resumeIfCheckpoint(this)
        }
        runCatching {
            ServiceCompat.startForeground(
                this,
                LiveIsland.NOTIF_ID,
                currentNotification(),
                fgsType(),
            )
        }.onFailure { error ->
            android.util.Log.e(
                TAG,
                "startForeground failed; Danger Mode continues in-process",
                error,
            )
        }
        if (!collectorStarted) {
            collectorStarted = true
            scope.launch {
                DangerModeRunController.state.collect { state ->
                    if (state.busy) {
                        runCatching {
                            androidx.core.app.NotificationManagerCompat
                                .from(this@DangerModeService)
                                .notify(LiveIsland.NOTIF_ID, currentNotification())
                        }
                    }
                }
            }
        }
        // Sticky: Android restarts the service after a kill
        // so the checkpointed run resumes (Jit, 9 Dec 2026).
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Swiping the app from recents must not stop the run:
        // the service and its work continue (Jit, 9 Dec 2026).
        android.util.Log.i(TAG, "task removed; Danger Mode continues")
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun currentNotification(): Notification {
        LiveIsland.buildCurrentUnifiedNotification(this)?.let { return it }
        val state = DangerModeRunController.state.value
        val openIntent = android.app.PendingIntent.getActivity(
            this,
            6418,
            Intent(this, MainActivity::class.java).apply {
                putExtra(LiveIsland.EXTRA_OPEN_DANGER_MODE, true)
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
            },
            android.app.PendingIntent.FLAG_IMMUTABLE or
                android.app.PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val title = when {
            state.preparing -> getString(R.string.v216_dm_island_preparing)
            state.restoring ->
                getString(R.string.v216_dm_island_restoring_fmt, state.percent)
            else -> getString(R.string.v216_dm_island_title_fmt, state.percent)
        }
        val line = state.progress?.currentLabel.orEmpty()
        return NotificationCompat.Builder(this, LiveIsland.CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(line)
            .setProgress(100, state.percent, false)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(LiveIsland.islandToggleAction(this))
            .build()
    }

    private fun fgsType(): Int =
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }

    companion object {
        private const val TAG = "DangerModeService"

        fun start(context: Context) {
            runCatching {
                ContextCompat.startForegroundService(
                    context,
                    Intent(context, DangerModeService::class.java),
                )
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, DangerModeService::class.java))
            }
        }
    }
}
