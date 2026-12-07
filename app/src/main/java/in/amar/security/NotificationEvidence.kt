package `in`.amar.security

import android.content.ComponentName
import android.content.Context
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.time.LocalDate

/**
 * Optional, local count of posted events since connection during the current day.
 * Re-posts/updates may count as events; no titles, text, extras, content or endpoints stored.
 * In-memory only, reset at midnight/process restart. Not a delivery guarantee.
 */
class NotificationEvidenceService : NotificationListenerService() {
    override fun onListenerConnected() {
        super.onListenerConnected()
        NotificationEvidence.connected(true)
    }
    override fun onListenerDisconnected() {
        NotificationEvidence.connected(false)
        super.onListenerDisconnected()
    }
    override fun onDestroy() {
        NotificationEvidence.connected(false)
        super.onDestroy()
    }
    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null || sbn.user != android.os.Process.myUserHandle()) return
        val pkg = sbn.packageName
        if (pkg != packageName) {
            NotificationEvidence.posted(pkg,sbn.notification.channelId)
            if(NotificationEvidence.anomalyPulse(pkg))SmartScanEvents.notificationAnomaly(applicationContext,pkg)
        }
        else SelfNotificationTest.observe(sbn.id,sbn.tag)
    }
}

internal object NotificationEvidence {
    private const val MAX_PACKAGES = 4096
    private val lock = Any()
    private var date = LocalDate.now()
    private var active = false
    private var beganAt: Long? = null
    private val counts = HashMap<String, Long>()
    private val channels=HashMap<String,MutableSet<String>>()
    private var channelCount=0
    private fun resetIfNeeded() {
        val today = LocalDate.now()
        if (today != date) {
            date = today
            counts.clear();channels.clear();channelCount=0
            beganAt = if(active) System.currentTimeMillis() else null
        }
    }
    fun connected(value: Boolean) = synchronized(lock) {
        resetIfNeeded()
        active = value
        counts.clear();channels.clear();channelCount=0
        beganAt = if(value) System.currentTimeMillis() else null
    }
    fun posted(pkg: String, channelId:String?) = synchronized(lock) {
        resetIfNeeded()
        if(active && pkg.length in 1..255 && (pkg in counts || counts.size < MAX_PACKAGES)) {
            counts[pkg] = ((counts[pkg] ?: 0L) + 1L).coerceAtMost(1_000_000_000L)
            if(channelId!=null&&channelId.length in 1..128&&channelId.none{it.isISOControl()}&&channelCount<512){
                val set=channels.getOrPut(pkg){linkedSetOf()}
                if(set.size<16&&set.add(channelId))channelCount++
            }
        }
    }
    fun anomalyPulse(pkg:String):Boolean=synchronized(lock){
        resetIfNeeded()
        val count=counts[pkg]?:0L
        val elapsed=beganAt?.let{System.currentTimeMillis()-it}?:0L
        active&&count>=20&&count%20==0L&&excessiveNotifications(count,elapsed)
    }
    fun channelsFor(pkg:String):List<String> = synchronized(lock){
        resetIfNeeded()
        if(active)channels[pkg]?.toList().orEmpty() else emptyList()
    }
    data class Snapshot(val active: Boolean, val beganAt: Long?, val counts: Map<String,Long>)
    fun snapshot(): Snapshot = synchronized(lock) {
        resetIfNeeded()
        Snapshot(active,beganAt,counts.toMap())
    }
    fun accessGranted(context: Context): Boolean = runCatching {
        val manager = context.getSystemService(android.app.NotificationManager::class.java)
        manager?.isNotificationListenerAccessGranted(ComponentName(context,NotificationEvidenceService::class.java)) == true
    }.getOrDefault(false)
}
