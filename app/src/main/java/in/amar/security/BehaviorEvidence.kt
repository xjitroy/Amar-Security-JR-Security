package `in`.amar.security

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ensureActive

/** Completed observed foreground-service sessions only, not total background process uptime.
 * Overlapping sessions of different services are unioned instead of double counted.
 * Missing start/stop events are not inferred. No event names or history are persisted. */
internal class ServiceIntervals(private val start:Long,private val end:Long){
    private val open=HashMap<Pair<String,String>,Long>()
    private val closed=HashMap<String,MutableList<Pair<Long,Long>>>()
    fun event(pkg:String,cls:String,t:Long,starts:Boolean){
        if(pkg.isBlank()||cls.isBlank()||t !in start..end)return
        val key=pkg to cls
        if(starts){open[key]=t}
        else{
            val from=open.remove(key)?:return
            if(t>from)closed.getOrPut(pkg){mutableListOf()}.add(from to t)
        }
    }
    fun totals():Map<String,Long> = closed.mapValues{(_,ranges)->
        var sum=0L;var left=-1L;var right=-1L
        for((a,b) in ranges.sortedBy{it.first}){
            if(left<0){left=a;right=b}
            else if(a<=right)right=maxOf(right,b)
            else{sum+=right-left;left=a;right=b}
        }
        if(left>=0)sum+=right-left
        sum
    }
}
internal suspend fun readServiceActivity(c:Context,apps:List<AppEntry>,now:Long):Map<String,Long>?{
    val start=now-86400000L
    val eligible=apps.filter{it.signatureSha256!=null&&currentUser(it.uid)&&it.lastUpdated<=start}.map{it.packageName}.toSet()
    val manager=c.getSystemService(UsageStatsManager::class.java)?:return null
    return try{
        val events=manager.queryEvents(start,now)?:return null
        val ledger=ServiceIntervals(start,now);val event=UsageEvents.Event()
        var count=0
        while(events.hasNextEvent()){
            kotlin.coroutines.coroutineContext.ensureActive()
            if(++count>100000||!events.getNextEvent(event))return null
            val pkg=event.packageName?:continue
            val cls=event.className?:continue
            if(pkg !in eligible)continue
            when(event.eventType){
                UsageEvents.Event.FOREGROUND_SERVICE_START->ledger.event(pkg,cls,event.timeStamp,true)
                UsageEvents.Event.FOREGROUND_SERVICE_STOP->ledger.event(pkg,cls,event.timeStamp,false)
            }
        }
        ledger.totals()
    }catch(e:CancellationException){throw e}catch(_:Exception){null}
}
