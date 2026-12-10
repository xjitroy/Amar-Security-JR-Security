package com.appcontrol.pro.v2.permanentdelete

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.appcontrol.pro.MainActivity
import com.appcontrol.pro.R
import com.appcontrol.pro.v2.AppGraph
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Foreground service running the Permanent Delete wipe (v2.1).
 *
 * - specialUse foreground type (declared in the manifest with its
 *   subtype property): a user-initiated, long-running storage operation.
 * - Progress notification: GB written, pass x of y, Cancel action;
 *   tapping it opens the Permanent Delete screen.
 * - A partial WakeLock keeps the wipe running with the screen off;
 *   the engine itself is cooperative-cancellable and always cleans up
 *   its temp files, including on cancel and on service destruction.
 * - On completion a result notification summarizes the coverage proof.
 */
class PermanentDeleteService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val cancelRequested = AtomicBoolean(false)
    private val lastNotifMs = AtomicLong(0L)

    @Volatile
    private var wipeJob: Job? = null

    @Volatile
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CANCEL -> {
                cancelRequested.set(true)
                // A cancel delivered to a fresh instance (no wipe running)
                // must not leave a lingering service behind.
                if (wipeJob?.isActive != true) stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                if (wipeJob?.isActive == true) return START_NOT_STICKY
                val mode = runCatching {
                    WipeMode.valueOf(intent.getStringExtra(EXTRA_MODE) ?: WipeMode.DEEP.name)
                }.getOrDefault(WipeMode.DEEP)
                startWipe(mode)
                return START_NOT_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        cancelRequested.set(true)
        wipeJob?.cancel()
        releaseWakeLock()
        super.onDestroy()
    }

    private fun startWipe(mode: WipeMode) {
        cancelRequested.set(false)
        val foregroundStarted = runCatching {
            ensureChannel()
            startForegroundWith(progressNotification(null))
        }
        if (foregroundStarted.isFailure) {
            // Never leave the controller stuck in Running: report the
            // failure honestly and stop.
            android.util.Log.w(
                "PermanentDelete", "Wipe foreground start failed",
                foregroundStarted.exceptionOrNull(),
            )
            runCatching { AppGraph.permanentDelete }.getOrNull()?.onServiceFailed(
                getString(R.string.v214g_pd_error_start_plain),
            )
            stopSelf()
            return
        }
        acquireWakeLock()
        wipeJob = scope.launch {
            val controller = runCatching { AppGraph.permanentDelete }.getOrNull()
            try {
                val workDir = PermanentDeleteDirs.workDir(applicationContext)
                val engine = WipeEngine(
                    workDir = workDir,
                    probe = StatFsFreeSpaceProbe(workDir),
                    writer = SecureRandomTempFileWriter(),
                )
                val report = engine.run(
                    mode = mode,
                    isCancelled = { cancelRequested.get() },
                    onProgress = { progress ->
                        controller?.onServiceProgress(progress)
                        maybeUpdateNotification(progress)
                    },
                )
                controller?.onServiceFinished(report)
                postCompletionNotification(report)
            } catch (e: Exception) {
                // The engine already cleans up in its finally block; this
                // guard covers failures outside it (e.g. dir creation).
                runCatching {
                    WipeEngine.cleanupLeftovers(PermanentDeleteDirs.workDir(applicationContext))
                }
                android.util.Log.w("PermanentDelete", "Wipe run failed", e)
                controller?.onServiceFailed(
                    getString(R.string.v214g_pd_error_run_plain),
                )
            } finally {
                releaseWakeLock()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    // -- Notification -------------------------------------------------------

    private fun ensureChannel() = ensureChannel(this)

    private fun startForegroundWith(notification: Notification) {
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID, notification, type)
    }

    private fun maybeUpdateNotification(progress: WipeProgress) {
        val now = System.currentTimeMillis()
        val last = lastNotifMs.get()
        // Throttle: at most one notification update per second, except
        // phase changes which the progress text reflects anyway.
        if (now - last < 1_000L) return
        if (!lastNotifMs.compareAndSet(last, now)) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID, progressNotification(progress))
    }

    private fun progressNotification(progress: WipeProgress?): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                putExtra(MainActivity.EXTRA_OPEN_ROUTE, MainActivity.ROUTE_PERMANENT_DELETE)
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val cancelIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, PermanentDeleteService::class.java).setAction(ACTION_CANCEL),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = if (progress == null) {
            getString(R.string.pd_notif_starting)
        } else {
            getString(
                R.string.pd_notif_text_fmt,
                formatGb(progress.bytesWrittenTotal),
                progress.pass,
                progress.totalPasses,
            )
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.pd_notif_title))
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.pd_notif_cancel), cancelIntent)
            .build()
    }

    private fun postCompletionNotification(report: SanitizationReport) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val openIntent = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java).apply {
                putExtra(MainActivity.EXTRA_OPEN_ROUTE, MainActivity.ROUTE_PERMANENT_DELETE)
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val text = if (report.cancelled) {
            getString(R.string.pd_notif_cancelled_text_fmt, formatGb(report.totalBytesWritten))
        } else {
            getString(
                R.string.pd_notif_done_text_fmt,
                formatGb(report.totalBytesWritten),
                report.overallCoveragePercent.toInt(),
            )
        }
        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(
                getString(
                    if (report.cancelled) R.string.pd_notif_cancelled_title
                    else R.string.pd_notif_done_title,
                ),
            )
            .setContentText(text)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        nm.notify(DONE_NOTIF_ID, notification)
    }

    // -- WakeLock -----------------------------------------------------------

    private fun acquireWakeLock() {
        val pm = getSystemService(PowerManager::class.java) ?: return
        val lock = pm.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "AmarSecurity:PermanentDelete",
        )
        lock.setReferenceCounted(false)
        // Safety cap: even a huge Advanced wipe finishes far sooner; the
        // cap only guards against a wedged run holding the CPU forever.
        runCatching { lock.acquire(WAKELOCK_TIMEOUT_MS) }
        wakeLock = lock
    }

    private fun releaseWakeLock() {
        val lock = wakeLock ?: return
        wakeLock = null
        runCatching { if (lock.isHeld) lock.release() }
    }

    companion object {
        const val ACTION_START: String = "com.appcontrol.pro.PERMANENT_DELETE_START"
        const val ACTION_CANCEL: String = "com.appcontrol.pro.PERMANENT_DELETE_CANCEL"
        const val EXTRA_MODE: String = "pd_mode"
        private const val CHANNEL_ID: String = "acp_permanent_delete"
        private const val NOTIF_ID: Int = 4301
        private const val DONE_NOTIF_ID: Int = 4302
        private const val WAKELOCK_TIMEOUT_MS: Long = 12L * 60 * 60 * 1000

        /**
         * Creates the Permanent Delete channel. Also called early by
         * NotificationChannels.ensureAll so the channel exists in
         * system settings before the notification-permission request.
         */
        fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.pd_notif_channel),
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(channel)
        }

        /** "12.4 GB" / "640 MB" style label shared by notifications. */
        fun formatGb(bytes: Long): String = when {
            bytes >= 1_000_000_000L -> "%.1f GB".format(bytes / 1e9)
            bytes >= 1_000_000L -> "%.0f MB".format(bytes / 1e6)
            bytes >= 1_000L -> "%.0f KB".format(bytes / 1e3)
            else -> "$bytes B"
        }
    }
}
