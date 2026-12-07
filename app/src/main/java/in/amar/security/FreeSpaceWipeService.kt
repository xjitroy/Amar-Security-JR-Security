package `in`.amar.security

import android.Manifest
import android.app.*
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.*
import java.io.File
import java.io.FileOutputStream
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class WipeSnapshot(
    val active: Boolean = false, val paused: Boolean = false,
    val pass: Int = 0, val passes: Int = 2, val written: Long = 0,
    val target: Long = 0, val bytesPerSecond: Long = 0, val outcome: String = "idle"
)

class FreeSpaceWipeService : Service() {
    companion object {
        private const val CHANNEL = "free_space_wipe"
        private const val ID = 7412
        private const val START = "wipe.start"
        private const val PAUSE = "wipe.pause"
        private const val STOP = "wipe.stop"
        private val lock = Any()
        private val mutable = MutableStateFlow(WipeSnapshot())
        internal val state = mutable.asStateFlow()
        private fun temp(c: Context) = File(File(c.noBackupFilesDir, "free_space_wipe_v1"), "owned-random-data.bin")
        internal fun recover(c: Context): Boolean = synchronized(lock) {
            if (mutable.value.active) return@synchronized false
            val f = temp(c)
            if (!f.exists()) true else f.isFile && f.delete()
        }
        internal fun start(c: Context, passes: Int) {
            require(passes in 2..3)
            c.startForegroundService(Intent(c, FreeSpaceWipeService::class.java).setAction(START).putExtra("passes", passes))
        }
        internal fun control(c: Context, pause: Boolean) {
            c.startService(Intent(c, FreeSpaceWipeService::class.java).setAction(if(pause) PAUSE else STOP))
        }
        internal fun notificationReady(c: Context): Boolean {
            val n = c.getSystemService(NotificationManager::class.java)
            return n.areNotificationsEnabled() &&
                (Build.VERSION.SDK_INT < 33 || c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
                (n.getNotificationChannel(CHANNEL)?.importance ?: NotificationManager.IMPORTANCE_NONE) != NotificationManager.IMPORTANCE_NONE
        }
        internal fun prepareChannel(c: Context) {
            val n = c.getSystemService(NotificationManager::class.java)
            n.createNotificationChannel(NotificationChannel(CHANNEL, "Permanent Delete", NotificationManager.IMPORTANCE_LOW))
        }
    }
    private val stopped = AtomicBoolean(false)
    private val paused = AtomicBoolean(false)
    private var worker: Thread? = null
    private var wake: PowerManager.WakeLock? = null
    private val nm get() = getSystemService(NotificationManager::class.java)
    private fun tr(en: String, bn: String) = if (ExperiencePreferences.language(this) == "bn") bn else en
    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when(intent?.action) {
            PAUSE -> if (mutable.value.active && !stopped.get()) {
                paused.set(!paused.get())
                publish(mutable.value.copy(paused = paused.get()))
            } else if (worker == null) stopSelf()
            STOP -> { stopped.set(true); worker?.interrupt(); if (worker == null) stopSelf() }
            START -> {
                val passes = intent?.getIntExtra("passes", 0) ?: 0
                synchronized(lock) {
                    if (mutable.value.active) return START_NOT_STICKY
                    prepareChannel(this)
                    if (passes !in 2..3 || !notificationReady(this)) { stopSelf(); return START_NOT_STICKY }
                    stopped.set(false); paused.set(false)
                    mutable.value = WipeSnapshot(active = true, passes = passes, outcome = "running")
                }
                try {
                    startForeground(ID, notification(mutable.value))
                    wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "AmarSecurity:FreeSpaceWipe").apply {
                        setReferenceCounted(false); acquire(6L * 60 * 60 * 1000)
                    }
                    worker = Thread({ runWipe(passes) }, "free-space-wipe").apply { start() }
                } catch (_: Exception) {
                    finish(mutable.value.copy(active = false, outcome = "failed"))
                }
            }
            else -> if (worker == null) stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun notification(s: WipeSnapshot): Notification {
        fun action(code: Int, value: String) = PendingIntent.getService(this, code,
            Intent(this, FreeSpaceWipeService::class.java).setAction(value),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val open = PendingIntent.getActivity(this, 7413, Intent(this, MainActivity::class.java)
            .putExtra("open_free_space_wipe", true).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val percent = FreeSpaceWipePolicy.progress(s.written, s.target).let { if(s.active) it.coerceAtMost(99) else it }
        val title = if (s.active) tr("Permanent Delete in progress", "পার্মানেন্ট ডিলিট চলছে") else tr("Permanent Delete report", "পার্মানেন্ট ডিলিট রিপোর্ট")
        val detail = if (s.active) tr("Pass", "ধাপ") + " ${s.pass}/${s.passes} · $percent% · " + formatWipeBytes(s.written) +
            if (s.paused) tr(" · Paused", " · বিরতি") else " · ${formatWipeRate(s.bytesPerSecond)}"
        else outcomeText(s.outcome, ExperiencePreferences.language(this) == "bn") + " · " + formatWipeBytes(s.written)
        return Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(title).setContentText(detail).setStyle(Notification.BigTextStyle().bigText(detail)).setContentIntent(open).setOnlyAlertOnce(true)
            .setOngoing(s.active).setAutoCancel(!s.active).apply {
                if (s.active) {
                    setProgress(100, percent, s.target == 0L)
                    addAction(Notification.Action.Builder(null, if(s.paused) tr("Resume","চালু করুন") else tr("Pause","বিরতি"), action(7414, PAUSE)).build())
                    addAction(Notification.Action.Builder(null, tr("Stop","বন্ধ করুন"), action(7415, STOP)).build())
                }
            }.build()
    }
    private fun publish(s: WipeSnapshot) {
        val current = s.copy(paused = paused.get())
        mutable.value = current
        if (notificationReady(this)) nm.notify(ID, notification(current))
    }
    private fun powerSafe(): Boolean {
        val b = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return false
        val level = b.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = b.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val temp = b.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1)
        val plugged = b.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0
        return scale > 0 && level >= 0 && temp in 0..420 &&
            (plugged || level.toLong() * 100 / scale >= 20) &&
            getSystemService(PowerManager::class.java).currentThermalStatus < PowerManager.THERMAL_STATUS_SEVERE
    }

    private fun runWipe(passes: Int) {
        val f = temp(this)
        var written = 0L
        var outcome = "failed"
        var target = 0L
        var pass = 0
        try {
            // The only file this worker can remove is its private, dedicated temp file.
            check(!f.exists() || (f.isFile && f.delete()))
            check(f.parentFile!!.isDirectory || f.parentFile!!.mkdirs())
            val total = StatFs(f.parentFile!!.path).totalBytes
            val available = StatFs(f.parentFile!!.path).availableBytes
            android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND)
            val perPass = NativeCore.wipeBudget(total,available) ?: error("Native storage policy unavailable")
            check(perPass == FreeSpaceWipePolicy.budget(total,available))
            target = Math.multiplyExact(perPass, passes.toLong())
            if (perPass == 0L) { outcome = "no_space"; return }
            val random = SecureRandom()
            val buffer = ByteArray(FreeSpaceWipePolicy.CHUNK)
            var lastTime = SystemClock.elapsedRealtime()
            var lastBytes = 0L
            var limited = false
            var nextSafetyCheck = 0L
            for (p in 1..passes) {
                pass = p
                if (stopped.get()) { outcome = "stopped"; return }
                if(!powerSafe()) { outcome = "power"; return }
                check(f.createNewFile())
                var inPass = 0L
                var rechecks = 0
                FileOutputStream(f).use { stream ->
                    while(inPass < perPass) {
                        if(stopped.get()) { outcome = "stopped"; return }
                        val tick = SystemClock.elapsedRealtime()
                        if(tick >= nextSafetyCheck) {
                            if(!powerSafe()) { outcome = "power"; return }
                            if(!notificationReady(this)) { outcome = "notification"; return }
                            nextSafetyCheck = tick + 1000
                        }
                        if(paused.get()) { Thread.sleep(300); lastTime=SystemClock.elapsedRealtime();lastBytes=written;continue }
                        val availableNow = StatFs(f.parentFile!!.path).availableBytes
                        val nativeSize = NativeCore.wipeChunk(total,availableNow,perPass-inPass) ?: error("Native storage policy unavailable")
                        val size = FreeSpaceWipePolicy.nextWrite(total,availableNow,perPass-inPass)
                        check(nativeSize == size)
                        if(size == 0) {
                            if(rechecks++ < 2) { Thread.sleep(1500); continue }
                            limited = true; break
                        }
                        random.nextBytes(buffer)
                        stream.write(buffer, 0, size)
                        inPass += size; written += size
                        if (inPass % (64 * FreeSpaceWipePolicy.MIB) == 0L) { stream.fd.sync(); Thread.yield() }
                        val now = SystemClock.elapsedRealtime()
                        if(now - lastTime >= 1000) {
                            publish(WipeSnapshot(true, paused.get(), p, passes, written, target,
                                (written-lastBytes)*1000/(now-lastTime), "running"))
                            lastBytes = written; lastTime = now
                        }
                    }
                    stream.fd.sync()
                }
                check(f.delete())
                publish(WipeSnapshot(true,paused.get(),p,passes,written,target,0,"running"))
            }
            outcome = if (limited || written < target) "limited" else "complete"
        } catch (_: InterruptedException) {
            outcome = "stopped"
        } catch (_: Exception) {
            outcome = if (stopped.get()) "stopped" else "failed"
        } finally {
            if (f.exists() && (!f.isFile || !f.delete())) outcome = "cleanup"
            val final = WipeSnapshot(false, false, pass, passes, written, target, 0, outcome)
            Handler(Looper.getMainLooper()).post { finish(final) }
        }
    }
    private fun finish(s: WipeSnapshot) {
        synchronized(lock) { mutable.value = s }
        worker = null
        wake?.let { if(it.isHeld) it.release() }; wake = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        if(notificationReady(this)) nm.notify(ID, notification(s))
        stopSelf()
    }
    override fun onTimeout(startId: Int, fgsType: Int) {
        stopped.set(true); worker?.interrupt(); stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
    }
    override fun onDestroy() {
        stopped.set(true); worker?.interrupt()
        wake?.let { if(it.isHeld) it.release() }; wake = null
        super.onDestroy()
    }
}
internal fun formatWipeBytes(b: Long): String = java.lang.String.format(java.util.Locale.getDefault(), "%.2f GB", b / (1024.0*1024*1024))
internal fun formatWipeRate(b: Long): String = java.lang.String.format(java.util.Locale.getDefault(), "%.1f MB/s", b / (1024.0*1024))
internal fun outcomeText(value: String, bn: Boolean): String = when(value) {
    "complete" -> if(bn) "পরিকল্পিত লেখা সম্পন্ন; ফিজিক্যাল ইরেজ যাচাই হয়নি" else "Planned writes complete; physical erasure unverified"
    "limited" -> if(bn) "নিরাপদ সীমায় আংশিক সম্পন্ন" else "Partially completed at safe storage limit"
    "stopped" -> if(bn) "বন্ধ করা হয়েছে" else "Stopped"
    "power" -> if(bn) "ব্যাটারি বা তাপমাত্রার জন্য বন্ধ" else "Stopped for battery or thermal safety"
    "notification" -> if(bn) "নোটিফিকেশন বন্ধ থাকায় থামানো হয়েছে" else "Stopped: notifications disabled"
    "no_space" -> if(bn) "নিরাপদ খালি জায়গা নেই" else "No safely writable free space"
    "cleanup" -> if(bn) "অস্থায়ী ফাইল পরিষ্কার করা বাকি; পেজ আবার খুলুন" else "Temporary cleanup pending; reopen page"
    "failed" -> if(bn) "লেখা ব্যর্থ; ফল যাচাই হয়নি" else "Write failed; result unverified"
    else -> ""
}
