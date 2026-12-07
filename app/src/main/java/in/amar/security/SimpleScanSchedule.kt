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
    private const val DAY=86400000L
    private const val CHECK=12*60*60*1000L
    private fun prefs(c:Context)=c.getSharedPreferences("smart-scan-v1",Context.MODE_PRIVATE)
    internal fun normalizeMode(raw:String?):String=when(raw){
        "off"->"off";"day"->"1";"week"->"7";"month"->"30";"auto",null->"14"
        else->raw.toIntOrNull()?.takeIf{it in 1..365}?.toString()?:"14"
    }
    fun mode(c:Context)=normalizeMode(prefs(c).getString("mode",null))
    fun last(c:Context)=maxOf(prefs(c).getLong("last",0L),FullScanReport.state.value?.time?:0L)
    fun attempted(c:Context)=prefs(c).getLong("full_attempt",0L)
    internal fun due(now:Long,last:Long,attempt:Long,days:Int):Boolean{
        if(days !in 1..365||now<=0)return false
        if(last>0&&(now<last||now-last<days*DAY))return false
        if(attempt>0&&(now<attempt||now-attempt<CHECK))return false
        return true
    }
    fun first(c:Context)=mode(c)!="off"&&last(c)==0L&&attempted(c)==0L
    fun fullDue(c:Context)=mode(c).toIntOrNull()?.let{due(System.currentTimeMillis(),last(c),attempted(c),it)}==true
    fun markAttempt(c:Context)=prefs(c).edit().putLong("full_attempt",System.currentTimeMillis()).commit()
    @Synchronized fun ensureDefault(c:Context):Boolean{
        val p=prefs(c);val js=c.getSystemService(JobScheduler::class.java)?:return false
        if(!p.getBoolean("schedule_v2",false)){
            js.cancel(SMART_JOB);js.cancel(EVENT_JOB)
            if(!p.edit().putString("mode",mode(c)).putBoolean("schedule_v2",true).commit())return false
        }
        // Lightweight metadata/due check twice daily; full scan only when due.
        if(js.getPendingJob(SMART_JOB)!=null)return true
        val info=JobInfo.Builder(SMART_JOB,ComponentName(c,SimpleSecurityJob::class.java))
            .setPeriodic(CHECK).setPersisted(true).setRequiresBatteryNotLow(true).setRequiresStorageNotLow(true).build()
        return runCatching{js.schedule(info)}.getOrNull()==JobScheduler.RESULT_SUCCESS
    }
    @Synchronized fun requestPackage(c:Context,pkg:String,install:Boolean=false):Boolean{
        TargetedScanQueue.enqueue(c,pkg,install)
        return requestPending(c)
    }
    fun requestUid(c:Context,uid:Int){
        if(uid<10000)return
        val pkg=runCatching{c.packageManager.getPackagesForUid(uid)?.singleOrNull()}.getOrNull()?:return
        requestPackage(c,pkg)
    }
    @Synchronized fun requestPending(c:Context):Boolean{
        if(!TargetedScanQueue.hasPending(c))return false
        val js=c.getSystemService(JobScheduler::class.java)?:return false
        if(js.getPendingJob(EVENT_JOB)!=null)return true
        val info=JobInfo.Builder(EVENT_JOB,ComponentName(c,SimpleSecurityJob::class.java))
            .setMinimumLatency(1000L).setPersisted(true).setBackoffCriteria(30000L,JobInfo.BACKOFF_POLICY_EXPONENTIAL).build()
        return runCatching{js.schedule(info)}.getOrNull()==JobScheduler.RESULT_SUCCESS
    }
    @Synchronized fun set(c:Context,mode:String):Boolean{
        if(mode!="off"&&mode.toIntOrNull()?.let{it in 1..365}!=true)return false
        if(!ensureDefault(c))return false
        return prefs(c).edit().putString("mode",mode).commit()
    }
    fun cancelSummary(c:Context){runCatching{c.getSystemService(NotificationManager::class.java)?.cancel(SMART_JOB)}}
    fun finish(c:Context,r:SimpleScanResult):Boolean{
        val visible=r.findings.filterNot{TrustedFindings.suppresses(c,it)}
        val now=System.currentTimeMillis()
        if(!FullScanReport.save(c,r,now))return false
        prefs(c).edit().putLong("last",now).putInt("findings",visible.size).commit()
        if(visible.isEmpty()){cancelSummary(c);return true}
        if(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)return true
        val nm=c.getSystemService(NotificationManager::class.java) ?: return true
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
        return true
    }
}
class SimpleSecurityJob:JobService(){
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private val active=mutableMapOf<Int,Job>()
    override fun onStartJob(params:JobParameters):Boolean{
        if(params.jobId !in setOf(SMART_JOB,EVENT_JOB)||active.containsKey(params.jobId))return false
        val job=scope.launch(start=CoroutineStart.LAZY){
            var retry=false
            try{
                SmartScanEvents.register(applicationContext)
                val c=applicationContext
                if(params.jobId==EVENT_JOB){
                    // Targeted checks never update the full-scan timestamp or report.
                    repeat(3){
                        val key=withContext(Dispatchers.IO){TargetedScanQueue.next(c)}?:return@repeat
                        val pkg=key.substringBefore('|')
                        val app=withContext(Dispatchers.IO){inventorySelected(c,setOf(pkg)).singleOrNull()}
                        if(app==null||app.lastUpdated.toString()!=key.substringAfter('|')){
                            withContext(Dispatchers.IO){TargetedScanQueue.finish(c,key,"App removed or changed; no verdict")}
                        }else{
                            val result=withTimeoutOrNull(180000L){scanSimple(c,listOf(app),false,targeted=true){}}
                            withContext(Dispatchers.IO){
                                val coverage=result?.limits?.filter{it.startsWith("Offline SHA-256:")||it.startsWith("YARA-X:")}?.joinToString(" ")?: "Targeted scan timed out; coverage incomplete"
                                if(result!=null&&result.checked==1&&result.hashComplete==1&&result.patternComplete==1)TargetedScanQueue.finish(c,key,coverage)
                                else if(!TargetedScanQueue.retryPartial(c,key,coverage))TargetedScanQueue.finish(c,key,coverage+" · retry limit; incomplete coverage")
                            }
                        }
                    }
                    retry=withContext(Dispatchers.IO){TargetedScanQueue.hasPending(c)}
                }else{
                    withContext(Dispatchers.IO){
                        FullScanReport.load(c);TargetedScanQueue.reconcile(c);SimpleSchedule.requestPending(c)
                        DownloadScan.register(c)
                    }
                    if(SimpleSchedule.fullDue(c)&&FullScanGate.acquire("scheduled")){
                        try{
                            if(SimpleSchedule.fullDue(c)&&withContext(Dispatchers.IO){SimpleSchedule.markAttempt(c)}){
                                val previous=ForegroundScanState.state.value.result
                                ForegroundScanState.update(ScanSession(running=true,phase="preparing",result=previous,scheduled=true))
                                val result=withTimeoutOrNull(10*60*1000L){
                                    val apps=withContext(Dispatchers.IO){val ctx=kotlin.coroutines.coroutineContext;inventory(c){ctx.ensureActive()}}
                                    check(apps.isNotEmpty())
                                    ForegroundScanState.update(ScanSession(true,0,apps.size,"apps",previous,true))
                                    scanSimple(c,apps,false,onPhase={phase->ForegroundScanState.update(ForegroundScanState.state.value.copy(phase=phase))}){done->ForegroundScanState.update(ForegroundScanState.state.value.copy(done=done))}
                                }
                                if(result!=null){
                                    val saved=withContext(Dispatchers.IO){SimpleSchedule.finish(c,result)}
                                    ForegroundScanState.update(ForegroundScanState.state.value.copy(running=false,phase=if(!saved)"failed" else if(result.fullyCovered)"complete" else "partial",result=if(saved)result else previous,scheduled=false))
                                }else ForegroundScanState.update(ForegroundScanState.state.value.copy(running=false,phase="failed",scheduled=false))
                            }
                        }finally{
                            if(ForegroundScanState.state.value.scheduled)ForegroundScanState.update(ForegroundScanState.state.value.copy(running=false,phase="failed",scheduled=false))
                            FullScanGate.release("scheduled")
                        }
                    }
                    withContext(Dispatchers.IO){DownloadScan.checkWatched(c)}
                }
            }catch(e:CancellationException){throw e}catch(_:Exception){retry=params.jobId==EVENT_JOB}
            finally{
                if(active[params.jobId]===coroutineContext[Job]){
                    active.remove(params.jobId)
                    if(isActive)jobFinished(params,retry)
                }
            }
        }
        active[params.jobId]=job;job.start();return true
    }
    override fun onStopJob(params:JobParameters):Boolean{active.remove(params.jobId)?.cancel();return params.jobId==EVENT_JOB}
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
    var custom by remember{mutableStateOf("")}
    val report by FullScanReport.state.collectAsState()
    LaunchedEffect(Unit){mode=withContext(Dispatchers.IO){SimpleSchedule.ensureDefault(c);SimpleSchedule.mode(c)}}
    var message by remember{mutableStateOf("")}
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){granted->
        permissionRevision++
        message=if(!granted)tr("Alerts require notification permission.","সতর্কবার্তার জন্য নোটিফিকেশন অনুমতি প্রয়োজন।") else ""
    }
    OutlinedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
            Text(tr("Full scan schedule","ফুল স্ক্যান সময়সূচি"),style=MaterialTheme.typography.titleMedium)
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for((v,label) in listOf("off" to tr("Manual only","শুধু ম্যানুয়াল"),"1" to tr("Daily","প্রতিদিন"),"7" to tr("7 days","৭ দিন"),"14" to tr("14 days","১৪ দিন"),"15" to tr("15 days","১৫ দিন"),"30" to tr("30 days","৩০ দিন"))){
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
            OutlinedTextField(value=custom,onValueChange={custom=it.filter(Char::isDigit).take(3)},singleLine=true,modifier=Modifier.fillMaxWidth(),label={Text(tr("Custom interval (1–365 days)","নিজের সময় (১–৩৬৫ দিন)"))})
            MotionOutlinedButton(enabled=!saving&&custom.toIntOrNull()?.let{it in 1..365}==true,onClick={
                saving=true
                scope.launch{
                    try{val v=custom.toInt().toString();if(withContext(Dispatchers.IO){SimpleSchedule.set(c,v)}){mode=v;custom="";message=""}else message=tr("Schedule unavailable","সময়সূচি অনুপলব্ধ")}
                    finally{saving=false}
                }
            }){Text(tr("Save interval","সময় সংরক্ষণ করুন"))}
            Text(tr("Default: 14 days after the last full scan. Opening the app, database updates, and new downloads do not trigger full scans. Manual scan is always available; Android may defer automatic jobs.","ডিফল্ট: শেষ ফুল স্ক্যানের ১৪ দিন পরে। অ্যাপ খোলা, ডেটাবেস আপডেট বা নতুন ডাউনলোডে ফুল স্ক্যান নয়। ম্যানুয়াল স্ক্যান সবসময় করা যাবে; Android স্বয়ংক্রিয় কাজ পিছিয়ে দিতে পারে।"),style=MaterialTheme.typography.bodySmall)
            Text(tr("New/updated apps are queued separately; known network threat matches can request a targeted app scan. Android may defer or miss events while the process is stopped; metadata reconciliation catches visible changes later.","নতুন/আপডেট হওয়া অ্যাপ আলাদা queue-তে যায়; পরিচিত নেটওয়ার্ক থ্রেটে নির্দিষ্ট অ্যাপ স্ক্যান হতে পারে। প্রসেস বন্ধ থাকলে Android দেরি করতে বা event বাদ দিতে পারে; পরে দৃশ্যমান পরিবর্তন মিলিয়ে নেওয়া হয়।"),style=MaterialTheme.typography.bodySmall)
            if(mode!="off"&&access?.alerts==false)MotionTextButton(onClick={permission.launch(Manifest.permission.POST_NOTIFICATIONS)}){Text(tr("Allow security alerts","সিকিউরিটি সতর্কতা চালু করুন"))}
            val last=report?.time?:SimpleSchedule.last(c)
            if(last>0)Text(tr("Last full scan: ","শেষ ফুল স্ক্যান: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(last)),style=MaterialTheme.typography.bodySmall)
            Text(tr("Automatic uninstall is unavailable: findings require review and Android confirmation. No app is silently deleted.","স্বয়ংক্রিয় uninstall নেই: সন্দেহজনক ফলাফল যাচাই ও Android নিশ্চিতকরণ প্রয়োজন। চুপিসারে অ্যাপ মুছবে না।"),style=MaterialTheme.typography.bodySmall)
            if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error)
        }
    }
}
