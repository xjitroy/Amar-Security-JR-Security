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
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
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
    val runId: Long = 0L,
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
                runId = state.runId,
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
    private var latestStartId = 0
    private var recoveryJob: Job? = null
    private var stopJob: Job? = null
    private var pendingProgress: ScanNotificationContent? = null
    private var progressJob: Job? = null
    private var lastProgress: ScanNotificationContent? = null
    private var lastUpdateMs = 0L

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        stopJob?.cancel()
        stopJob = null

        if (intent?.action == ACTION_CANCEL) {
            val runId = intent.data?.lastPathSegment?.toLongOrNull()
            if (runId != null) ScanCoordinator.cancelCurrent(expectedRunId = runId)
            if (!collectorStarted) {
                stopSelf(startId)
                return START_NOT_STICKY
            }
            stopWhenCoordinatorInactive()
            return START_STICKY
        }

        val failure = runCatching {
            ensureChannel()
            val current = ScanCoordinator.state.value as? ScanCoordinator.RunState.Running
            startForegroundWithNotification(
                current?.let { ScanNotificationContent.from(it) }
                    ?: ScanNotificationContent(0, 0, 0, indeterminate = true),
            )
        }.exceptionOrNull()
        if (failure != null) {
            android.util.Log.e(TAG, "startForeground failed; scan continues in-process", failure)
            // Do not leave a service started by startForegroundService alive
            // but never promoted. Android may otherwise enforce its deadline
            // with a fatal exception in the shared application process.
            stopSelf(startId)
            return START_NOT_STICKY
        }

        if (intent == null) {
            // Restore on IO after foreground promotion. A sticky service
            // restart must not schedule fresh work when no checkpoint is left.
            recoveryJob = scope.launch {
                withContext(Dispatchers.IO) { ScanCoordinator.resumeFromServiceRestart() }
                stopWhenCoordinatorInactive()
            }
        }

        if (!collectorStarted) {
            collectorStarted = true
            scope.launch {
                ScanCoordinator.state.collect { state ->
                    when (state) {
                        is ScanCoordinator.RunState.Running -> publishProgress(
                            ScanNotificationContent.from(state),
                        )
                        is ScanCoordinator.RunState.Done -> {
                            clearPendingProgress()
                            if (claimCompletion(state.runId)) {
                                runCatching {
                                    com.appcontrol.pro.v2.platform.SmartRunNotifications
                                        .notifyScanComplete(this@ScanService, state.report)
                                }
                            }
                            stopWhenCoordinatorInactive()
                        }
                        is ScanCoordinator.RunState.Failed,
                        ScanCoordinator.RunState.Idle -> {
                            clearPendingProgress()
                            stopWhenCoordinatorInactive()
                        }
                    }
                }
            }
        }

        // Collectors only receive changes. A repeated start may see the
        // same terminal state and still needs to release its new start id.
        if (ScanCoordinator.state.value !is ScanCoordinator.RunState.Running) {
            stopWhenCoordinatorInactive()
        }
        return START_STICKY
    }

    private fun stopWhenCoordinatorInactive() {
        if (stopJob?.isActive == true) return
        val startId = latestStartId
        stopJob = scope.launch {
            recoveryJob?.join()
            ScanCoordinator.awaitInactive()
            if (latestStartId == startId && !ScanCoordinator.isActive()) {
                // Never remove the notification if Android already has a
                // newer start queued for a fresh run.
                if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE)
            }
        }
    }

    private fun publishProgress(content: ScanNotificationContent) {
        val elapsed = android.os.SystemClock.elapsedRealtime() - lastUpdateMs
        val previous = lastProgress
        if (previous == null || previous.runId != content.runId ||
            previous.indeterminate != content.indeterminate ||
            previous.threatsFound != content.threatsFound ||
            elapsed >= PROGRESS_UPDATE_MS ||
            (!content.indeterminate && content.checkedCount >= content.totalCount)
        ) {
            clearPendingProgress()
            updateNotification(content)
        } else {
            // Per-app emissions arrive in bursts. Coalesce UI-thread Binder
            // calls while keeping a trailing update and immediate new threats.
            pendingProgress = content
            if (progressJob?.isActive != true) {
                progressJob = scope.launch {
                    delay((PROGRESS_UPDATE_MS - elapsed).coerceAtLeast(1))
                    val latest = pendingProgress
                    pendingProgress = null
                    if (latest != null) updateNotification(latest)
                }
            }
        }
    }

    private fun clearPendingProgress() {
        progressJob?.cancel()
        progressJob = null
        pendingProgress = null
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
        lastProgress = content
        lastUpdateMs = android.os.SystemClock.elapsedRealtime()
        runCatching {
            getSystemService(NotificationManager::class.java)
                ?.notify(NOTIF_ID, buildNotification(content))
        }
    }

    private fun ensureChannel() = ensureChannel(this)

    private fun buildNotification(content: ScanNotificationContent): Notification {
        val openIntent = progressOpenIntent(this)
        val cancelIntent = if (content.runId > 0) PendingIntent.getService(
            this,
            CANCEL_REQUEST_CODE,
            Intent(this, ScanService::class.java)
                .setAction(ACTION_CANCEL)
                // Unlike an extra, data is part of PendingIntent identity.
                .setData(android.net.Uri.parse("amar-scan://cancel/${content.runId}")),
            PendingIntent.FLAG_IMMUTABLE,
        ) else null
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
        if (cancelIntent != null) {
            builder.addAction(0, getString(R.string.v211_scan_cancel), cancelIntent)
        }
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
        const val ACTION_OPEN_PROGRESS = "com.appcontrol.pro.SCAN_OPEN_PROGRESS"
        private const val OPEN_REQUEST_CODE = 4301
        private const val CANCEL_REQUEST_CODE = 4302
        private const val PROGRESS_UPDATE_MS = 250L
        // Android may recreate the foreground shell while the process-wide
        // StateFlow still replays Done. Post each completion at most once.
        private var completedRunId = 0L

        private fun claimCompletion(runId: Long): Boolean {
            if (runId <= completedRunId) return false
            completedRunId = runId
            return true
        }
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

        internal fun progressOpenIntent(context: Context): PendingIntent =
            // Intent extras don't participate in PendingIntent identity.
            // The separate action and code keep VPN progress taps isolated.
            PendingIntent.getActivity(
                context,
                OPEN_REQUEST_CODE,
                Intent(context, MainActivity::class.java)
                    .setAction(ACTION_OPEN_PROGRESS)
                    .addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
                    ),
                PendingIntent.FLAG_IMMUTABLE,
            )

        fun start(context: Context, trigger: ScanCoordinator.Trigger, runId: Long = 0L) {
            val intent = Intent(context, ScanService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_TRIGGER, trigger.name)
                .putExtra(EXTRA_RUN_ID, runId)
            androidx.core.content.ContextCompat.startForegroundService(context, intent)
        }
    }
}
