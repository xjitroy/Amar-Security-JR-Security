package `in`.amar.security

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.os.PowerManager
import android.os.Process

/** Conservative approximation, not a continuous foreground/process detector.
 * No package activity history is retained. No screen content is inspected. */
internal fun recentForegroundEvidence(c:Context,target:String):Boolean=runCatching{
    val ops=c.getSystemService(AppOpsManager::class.java) ?: return@runCatching false
    if(ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),c.packageName)!=AppOpsManager.MODE_ALLOWED)return@runCatching false
    if(c.getSystemService(PowerManager::class.java)?.isInteractive!=true||
        c.getSystemService(KeyguardManager::class.java)?.isKeyguardLocked!=false)return@runCatching false
    val now=System.currentTimeMillis()
    val events=c.getSystemService(UsageStatsManager::class.java)?.queryEvents(now-120000L,now) ?: return@runCatching false
    val event=UsageEvents.Event()
    var scanned=0
    var lastResume=0L
    var foreground=false
    while(events.hasNextEvent()){
        if(++scanned>4096||!events.getNextEvent(event))return@runCatching false
        if(event.timeStamp !in (now-120000L)..now)return@runCatching false
        when(event.eventType){
            UsageEvents.Event.ACTIVITY_RESUMED->{
                if(event.timeStamp<lastResume)return@runCatching false
                lastResume=event.timeStamp
                foreground=event.packageName==target
            }
            UsageEvents.Event.ACTIVITY_PAUSED,UsageEvents.Event.ACTIVITY_STOPPED->{
                if(event.packageName==target&&event.timeStamp>=lastResume)foreground=false
            }
        }
    }
    foreground&&lastResume>0
}.getOrDefault(false)
