package `in`.amar.security

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.*

private const val SMART_JOB=62041
private const val EVENT_JOB=62042
private const val SMART_CHANNEL="smart_security_review"
internal object SimpleSchedule{
    private fun prefs(c:Context)=c.getSharedPreferences("smart-scan-v1",Context.MODE_PRIVATE)
    fun mode(c:Context)=prefs(c).getString("mode","off") ?: "off"
    fun last(c:Context)=prefs(c).getLong("last",0L)
    @Synchronized fun ensureDefault(c:Context):Boolean{
        if(!prefs(c).contains("mode"))return set(c,"auto")
        val mode=mode(c)
        if(mode=="off")return true
        val js=c.getSystemService(JobScheduler::class.java)?:return false
        return js.getPendingJob(SMART_JOB)!=null||set(c,mode)
    }
    @Synchronized fun requestEvent(c:Context,install:Boolean=false):Boolean{
        if(mode(c)!="auto")return false
        val js=c.getSystemService(JobScheduler::class.java)?:return false
        if(js.getPendingJob(EVENT_JOB)!=null)return true
        val now=System.currentTimeMillis()
        val last=prefs(c).getLong("last_event",0L)
        if(!install&&(last>now||now-last<900000L))return false
        val job=JobInfo.Builder(EVENT_JOB,ComponentName(c,SimpleSecurityJob::class.java))
            .setMinimumLatency(if(install)5000L else 30000L).setPersisted(true).setRequiresBatteryNotLow(true).setRequiresStorageNotLow(true).build()
        val ok=runCatching{js.schedule(job)}.getOrNull()==JobScheduler.RESULT_SUCCESS
        if(ok&&!install)prefs(c).edit().putLong("last_event",now).apply()
        return ok
    }
    @Synchronized fun set(c:Context,mode:String):Boolean{
        val js=c.getSystemService(JobScheduler::class.java) ?: return false
        if(mode=="off"){if(!prefs(c).edit().putString("mode","off").commit())return false;js.cancel(SMART_JOB);js.cancel(EVENT_JOB);return true}
        val hours=when(mode){"auto"->6L;"day"->24L;"week"->168L;"month"->720L;else->return false}
        val info=JobInfo.Builder(SMART_JOB,ComponentName(c,SimpleSecurityJob::class.java))
            .setPeriodic(hours*3600000L).setPersisted(true).setRequiresBatteryNotLow(true).setRequiresStorageNotLow(true).build()
        if(runCatching{js.schedule(info)}.getOrNull()!=JobScheduler.RESULT_SUCCESS)return false
        if(!prefs(c).edit().putString("mode",mode).commit()){js.cancel(SMART_JOB);return false}
        if(mode!="auto")js.cancel(EVENT_JOB)
        return true
    }
    fun cancelSummary(c:Context){runCatching{c.getSystemService(NotificationManager::class.java)?.cancel(SMART_JOB)}}
    fun finish(c:Context,r:SimpleScanResult){
        val visible=r.findings.filterNot{TrustedFindings.suppresses(c,it)}
        prefs(c).edit().putLong("last",System.currentTimeMillis()).putInt("findings",visible.size).apply()
        if(visible.isEmpty()){cancelSummary(c);return}
        if(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)return
        val nm=c.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(SMART_CHANNEL,"Smart Security alerts",NotificationManager.IMPORTANCE_DEFAULT))
        val open=PendingIntent.getActivity(c,0,Intent(c,MainActivity::class.java),PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val threats=visible.filter{it.key.endsWith(":offline-ioc")||it.key.endsWith(":yara-ioc")}
        val names=threats.mapNotNull{it.app?.label}.distinct().take(3).map{it.filterNot(Char::isISOControl).take(60)}
        val bn=ExperiencePreferences.language(c)=="bn"
        val title=if(threats.isNotEmpty()){if(bn)"Amar Security: ঝুঁকির ইঙ্গিত" else "Amar Security: threat indicators"}else{if(bn)"Amar Security: যাচাই প্রয়োজন" else "Amar Security: review suggested"}
        val summary=if(bn)"${visible.size}টি সতর্কতা; যাচাই করতে অ্যাপ খুলুন।" else "${visible.size} observed findings; open to review."
        val detail=if(names.isEmpty())summary else summary+" "+names.joinToString(", ")
        val public=Notification.Builder(c,SMART_CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Amar Security").setContentText(if(bn)"সিকিউরিটি সতর্কতা" else "Security alert").build()
        val notification=Notification.Builder(c,SMART_CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title).setContentText(summary).setStyle(Notification.BigTextStyle().bigText(detail))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(public)
            .setContentIntent(open).setAutoCancel(true).setOnlyAlertOnce(true).build()
        runCatching{nm.notify(SMART_JOB,notification)}
    }
}
class SimpleSecurityJob:JobService(){
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private val active=mutableMapOf<Int,Job>()
    override fun onStartJob(params:JobParameters):Boolean{
        val mode=SimpleSchedule.mode(this)
        if(mode=="off"||params.jobId==EVENT_JOB&&mode!="auto")return false
        if(active.containsKey(params.jobId))return false
        val job=scope.launch(start=CoroutineStart.LAZY){
            try{
                SmartScanEvents.register(applicationContext)
                val apps=withContext(Dispatchers.IO){val ctx=kotlin.coroutines.coroutineContext;inventory(applicationContext){ctx.ensureActive()}.sortedByDescending{it.lastUpdated}}
                if(apps.isNotEmpty()){
                    val result=scanSimple(applicationContext,apps,false){}
                    val current=SimpleSchedule.mode(applicationContext)
                    if(current!="off"&&(params.jobId!=EVENT_JOB||current=="auto"))SimpleSchedule.finish(applicationContext,result)
                }
            }catch(e:CancellationException){throw e}catch(_:Exception){}
            finally{
                if(active[params.jobId]===coroutineContext[Job]){
                    active.remove(params.jobId)
                    if(isActive)jobFinished(params,false)
                }
            }
        }
        active[params.jobId]=job;job.start()
        return true
    }
    override fun onStopJob(params:JobParameters):Boolean{active.remove(params.jobId)?.cancel();return false}
    override fun onDestroy(){scope.cancel();super.onDestroy()}
}
@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun SimpleScanSchedule(refresh:Int){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var permissionRevision by remember{mutableIntStateOf(0)}
    val access=rememberAccessState(refresh+permissionRevision)
    val scope=rememberCoroutineScope()
    var saving by remember{mutableStateOf(false)}
    var mode by remember{mutableStateOf(SimpleSchedule.mode(c))}
    LaunchedEffect(Unit){mode=withContext(Dispatchers.IO){SimpleSchedule.ensureDefault(c);SimpleSchedule.mode(c)}}
    var message by remember{mutableStateOf("")}
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){granted->
        permissionRevision++
        message=if(!granted)tr("Alerts require notification permission.","সতর্কবার্তার জন্য নোটিফিকেশন অনুমতি প্রয়োজন।") else ""
    }
    OutlinedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
            Text(tr("Smart Run","স্মার্ট রান"),style=MaterialTheme.typography.titleMedium)
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for((v,label) in listOf("off" to "Off","auto" to tr("Automatic","অটোমেটিক"),"day" to tr("Daily","দৈনিক"),"week" to tr("Weekly","সাপ্তাহিক"),"month" to tr("Monthly","মাসিক"))){
                    MotionChip(selected=mode==v,onClick={
                        if(!saving){
                            saving=true
                            scope.launch{
                                try{
                                    if(withContext(Dispatchers.IO){SimpleSchedule.set(c,v)}){
                                        mode=v;message=""
                                        if(v!="off"&&Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)permission.launch(Manifest.permission.POST_NOTIFICATIONS)
                                    }else message=tr("Schedule unavailable","সময়সূচি পাওয়া যায়নি")
                                }finally{saving=false}
                            }
                        }
                    },label={Text(label)},modifier=Modifier.heightIn(min=48.dp))
                }
            }
            Text(tr("Automatic: roughly every six hours. Monthly: every 30 days. Android may defer runs; scheduled checks are read-only, with alerts for observed findings.","অটোমেটিক: প্রায় ছয় ঘণ্টা অন্তর। মাসিক: ৩০ দিন অন্তর। Android দেরি করতে পারে; স্ক্যান শুধু তথ্য দেখে ও সতর্ক করে।"),style=MaterialTheme.typography.bodySmall)
            Text(tr("Automatic requests a background scan for observed install/update events without the notification-spike cooldown. Android may defer jobs or miss broadcasts when the process is stopped.","অটোমেটিক মোডে ইনস্টল/আপডেট শনাক্ত হলে কুলডাউন ছাড়া ব্যাকগ্রাউন্ড স্ক্যান অনুরোধ হয়। Android দেরি করতে পারে; প্রসেস বন্ধ থাকলে পরের স্ক্যানে ধরা পড়তে পারে।"),style=MaterialTheme.typography.bodySmall)
            if(mode!="off"&&access?.alerts==false)MotionTextButton(onClick={permission.launch(Manifest.permission.POST_NOTIFICATIONS)}){Text(tr("Allow security alerts","সিকিউরিটি সতর্কতা চালু করুন"))}
            val last=SimpleSchedule.last(c)
            if(last>0)Text(tr("Last scheduled scan: ","শেষ নির্ধারিত স্ক্যান: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(last)),style=MaterialTheme.typography.bodySmall)
            Text(tr("Automatic uninstall is unavailable: findings require review and Android confirmation. No app is silently deleted.","স্বয়ংক্রিয় uninstall নেই: সন্দেহজনক ফলাফল যাচাই ও Android নিশ্চিতকরণ প্রয়োজন। চুপিসারে অ্যাপ মুছবে না।"),style=MaterialTheme.typography.bodySmall)
            if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error)
        }
    }
}
