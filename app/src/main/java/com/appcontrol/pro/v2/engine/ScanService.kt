package com.appcontrol.pro.v2.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** Pure scan-progress notification content (unit-tested). */
data class ScanNotificationContent(
    val checkedCount: Int,
    val totalCount: Int,
    val threatsFound: Int,
    val indeterminate: Boolean,
    /** v2.1.8 Problem 4: percentage complete is the headline. */
    val percent: Int = 0,
    val currentAppLabel: String? = null,
    val resumed: Boolean = false,
) {
    companion object {
        fun from(state: ScanCoordinator.RunState.Running): ScanNotificationContent =
            ScanNotificationContent(
                checkedCount = state.checkedCount,
                totalCount = state.totalCount,
                threatsFound = state.threatsFound,
                indeterminate = state.totalCount <= 0,
                percent = percentOf(state.checkedCount, state.totalCount),
                currentAppLabel = state.currentAppLabel,
                resumed = state.resumed,
            )

        fun percentOf(checked: Int, total: Int): Int =
            if (total <= 0) 0 else (checked * 100 / total).coerceIn(0, 100)
    }
}

/**
 * Foreground-service shell for Smart Scan (Jit 23:42): closing or
 * swiping away the app does not stop the scan. The progress
 * notification shows the live per-app count (50, 51, 52…) with a
 * Cancel action; mid-scan threat detections fire the real-time
 * tiered alerts immediately and the progress line reflects them.
 *
 * Since v2.1.2 the shell owns no execution: [ScanCoordinator] starts
 * the scan synchronously on request, and this service only mirrors
 * its state into the notification. A refused foreground start is
 * logged and the scan continues in-process — it can never swallow a
 * manual tap. The shell stops only once the coordinator is fully
 * inactive, so a queued follow-up scan keeps its notification.
 */
class ScanService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var collectorStarted = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CANCEL -> {
                ScanCoordinator.cancelCurrent()
                return START_NOT_STICKY
            }
        }

        ensureChannel()
        runCatching {
            startForegroundWithNotification(
                ScanNotificationContent(0, 0, 0, indeterminate = true),
            )
        }.onFailure { error ->
            android.util.Log.e(
                TAG,
                "startForeground failed; scan continues in-process",
                error,
            )
        }
        if (!collectorStarted) {
            collectorStarted = true
            scope.launch {
                ScanCoordinator.state.collect { state ->
                    when (state) {
                        is ScanCoordinator.RunState.Running ->
                            updateNotification(ScanNotificationContent.from(state))
                        is ScanCoordinator.RunState.Done -> {
                            // v2.1.8 Problem 4: exactly one
                            // completion summary (Protected /
                            // threats need attention), then the
                            // progress shell goes away.
                            runCatching {
                                com.appcontrol.pro.v2.platform.SmartRunNotifications
                                    .notifyScanComplete(this@ScanService, state.report)
                            }
                            stopWhenCoordinatorInactive()
                        }
                        is ScanCoordinator.RunState.Failed ->
                            stopWhenCoordinatorInactive()
                        ScanCoordinator.RunState.Idle -> Unit
                    }
                }
            }
        }
        // v2.1.8: a null intent means the system restarted
        // this shell after killing the process mid-scan.
        // Re-requesting a scan resumes the interrupted run
        // from its checkpoint (24 h window); with no
        // checkpoint the automatic gate suppresses it.
        if (intent == null) {
            ScanCoordinator.requestScan(ScanCoordinator.Trigger.APP_OPEN)
        }
        return START_STICKY
    }

    /**
     * Terminal state reached: a queued follow-up may still be
     * draining inside the coordinator, so wait for full inactivity
     * before dropping the foreground shell. (The pre-v2.1.2 shell
     * stopped on the stale Done replayed by StateFlow and killed
     * itself before the new scan's first progress emission.)
     */
    private fun stopWhenCoordinatorInactive() {
        scope.launch {
            // Event-driven (Worker M): joins the scan job
            // instead of waking every 200 ms to poll isActive.
            ScanCoordinator.awaitInactive()
            if (!ScanCoordinator.isActive()) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun startForegroundWithNotification(content: ScanNotificationContent) {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(content), fgsType)
    }

    private fun updateNotification(content: ScanNotificationContent) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIF_ID, buildNotification(content))
        }
    }

    private fun ensureChannel() = ensureChannel(this)

    private fun buildNotification(content: ScanNotificationContent): Notification {
        // v2.1.8 (Jit, 22:17 IST): SINGLE_TOP (with the
        // manifest singleTop launchMode) makes a notification
        // tap deliver onNewIntent to the SAME MainActivity.
        // CLEAR_TOP alone under the old standard launchMode
        // destroyed and recreated the activity on every tap —
        // ViewModels cleared and the running scan looked
        // stopped/restarted. A tap must only open the app;
        // the explicit Cancel action below stays the only
        // stop path.
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val cancelIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScanService::class.java).setAction(ACTION_CANCEL),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val text = buildString {
            if (content.indeterminate) {
                append(getString(R.string.v211_scan_notif_starting))
            } else if (content.resumed) {
                append(
                    getString(
                        R.string.v218_scan_notif_resumed_fmt,
                        content.percent, content.checkedCount, content.totalCount,
                    ),
                )
            } else {
                // v2.1.8 Problem 4 (Jit, 22:32 IST): ONE
                // progress notification, percentage first —
                // never per-app Safe cards during a full scan.
                append(
                    getString(
                        R.string.v218_scan_notif_progress_fmt,
                        content.percent, content.checkedCount, content.totalCount,
                    ),
                )
            }
            if (!content.indeterminate && !content.currentAppLabel.isNullOrBlank()) {
                append(" · ")
                append(content.currentAppLabel)
            }
            if (content.threatsFound > 0) {
                append(" · ")
                append(
                    resources.getQuantityString(
                        R.plurals.v211_scan_notif_threats,
                        content.threatsFound, content.threatsFound,
                    ),
                )
            }
        }
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.v211_scan_notif_title))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.v211_scan_cancel), cancelIntent)
        if (content.indeterminate) {
            builder.setProgress(0, 0, true)
        } else {
            builder.setProgress(content.totalCount, content.checkedCount, false)
        }
        return builder.build()
    }

    companion object {
        const val ACTION_START = "com.appcontrol.pro.SCAN_START"
        const val ACTION_CANCEL = "com.appcontrol.pro.SCAN_CANCEL"
        const val EXTRA_TRIGGER = "scan_trigger"
        const val EXTRA_RUN_ID = "scan_run_id"
        private const val CHANNEL_ID = "acp_scan_progress"
        private const val NOTIF_ID = 4301
        private const val TAG = "ScanService"

        /**
         * Creates the scan-progress channel. Also called early by
         * NotificationChannels.ensureAll so the channel exists in
         * system settings before the notification-permission request.
         */
        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.v211_scan_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
        }

        fun start(context: Context, trigger: ScanCoordinator.Trigger, runId: Long = 0L) {
            val intent = Intent(context, ScanService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_TRIGGER, trigger.name)
                .putExtra(EXTRA_RUN_ID, runId)
            androidx.core.content.ContextCompat.startForegroundService(context, intent)
        }
    }
}
