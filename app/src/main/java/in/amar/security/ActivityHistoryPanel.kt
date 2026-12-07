package `in`.amar.security

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Debug
import android.os.Process
import android.net.TrafficStats
import android.text.format.Formatter
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext

private data class TimelineRow(val time:Long,val label:String)
private data class History(val rows:List<TimelineRow>,val note:String)
@Suppress("DEPRECATION")
private suspend fun readTimeline(context:Context,app:AppEntry):History {
    val access=runCatching{
        context.getSystemService(AppOpsManager::class.java)?.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),context.packageName)==AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)
    if(!access)return History(emptyList(),"Usage Access required")
    val identity=runCatching{
        val p=context.packageManager.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        currentUser(app.uid)&&app.signatureSha256!=null&&p.applicationInfo?.uid==app.uid&&
            p.lastUpdateTime==app.lastUpdated&&signingDigest(p)==app.signatureSha256
    }.getOrDefault(false)
    if(!identity)return History(emptyList(),"Installed identity changed or unavailable")
    return try{
        val manager=context.getSystemService(UsageStatsManager::class.java)
            ?: return History(emptyList(),"Usage history unavailable")
        val now=System.currentTimeMillis()
        val events=manager.queryEvents(maxOf(now-24*60*60*1000L,app.lastUpdated),now)
            ?: return History(emptyList(),"Usage history unavailable")
        val event=UsageEvents.Event()
        val recent=ArrayDeque<TimelineRow>()
        var scanned=0
        while(events.hasNextEvent()&&scanned<100000){
            coroutineContext.ensureActive()
            if(!events.getNextEvent(event))break
            scanned++
            if(event.packageName!=app.packageName)continue
            val label=when(event.eventType){
                UsageEvents.Event.ACTIVITY_RESUMED->"Activity resumed"
                UsageEvents.Event.ACTIVITY_PAUSED->"Activity paused"
                UsageEvents.Event.ACTIVITY_STOPPED->"Activity stopped"
                UsageEvents.Event.FOREGROUND_SERVICE_START->"Foreground service start"
                UsageEvents.Event.FOREGROUND_SERVICE_STOP->"Foreground service stop"
                else->null
            } ?: continue
            if(recent.size==100)recent.removeFirst()
            recent.addLast(TimelineRow(event.timeStamp,label))
        }
        History(recent.reversed(),if(events.hasNextEvent())"Scan limit reached; incomplete history." else "Up to 100 visible events from the last 24 hours, after last update. Not a measurement of background duration.")
    }catch(e:kotlinx.coroutines.CancellationException){throw e}
    catch(_:Exception){History(emptyList(),"Usage history unavailable")}
}

@Composable
internal fun ActivityHistoryPanel(app:AppEntry){
    val context=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var busy by remember{mutableStateOf(false)}
    var result by remember{mutableStateOf<History?>(null)}
    LaunchedEffect(revision){
        if(revision==0)return@LaunchedEffect
        busy=true;result=null
        try{result=withContext(Dispatchers.IO){readTimeline(context,app)}}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)){
        Text("Activity timeline",style=MaterialTheme.typography.titleMedium)
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Read recent activity")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        result?.let{r->
            Text(r.note,style=MaterialTheme.typography.bodySmall)
            if(r.rows.isEmpty())Text("No visible events")
            val format=remember{java.text.DateFormat.getDateTimeInstance()}
            for(row in r.rows)Text(format.format(java.util.Date(row.time))+" · "+row.label,style=MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
internal fun SelfDiagnosticsPanel(){
    val context=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var rows by remember{mutableStateOf<List<String>>(emptyList())}
    LaunchedEffect(revision){
        rows=withContext(Dispatchers.IO){
            fun size(n:Long)=if(n<0)"Unavailable" else Formatter.formatFileSize(context,n)
            val standby=runCatching{context.getSystemService(UsageStatsManager::class.java)?.appStandbyBucket}.getOrNull()
            val label=when(standby){
                UsageStatsManager.STANDBY_BUCKET_ACTIVE->"Active"
                UsageStatsManager.STANDBY_BUCKET_WORKING_SET->"Working set"
                UsageStatsManager.STANDBY_BUCKET_FREQUENT->"Frequent"
                UsageStatsManager.STANDBY_BUCKET_RARE->"Rare"
                UsageStatsManager.STANDBY_BUCKET_RESTRICTED->"Restricted"
                else->"Unavailable / other"
            }
            listOf("Process PSS memory: "+size(Debug.getPss()*1024L),
                "Process CPU time: "+Process.getElapsedCpuTime()+" ms (cumulative)",
                "Own UID received: "+size(TrafficStats.getUidRxBytes(Process.myUid())),
                "Own UID sent: "+size(TrafficStats.getUidTxBytes(Process.myUid())),
                "Own standby bucket: "+label)
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(4.dp)){
        Text("Amar Security self diagnostics",style=MaterialTheme.typography.titleMedium)
        Text("On-demand samples only; CPU time and network bytes are cumulative, not battery estimates.",style=MaterialTheme.typography.bodySmall)
        TextButton(onClick={revision++}){Text("Refresh self diagnostics")}
        rows.forEach{Text(it,style=MaterialTheme.typography.bodySmall)}
    }
}
