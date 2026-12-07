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
private const val SMART_CHANNEL="smart_security_review"
internal object SimpleSchedule{
    private fun prefs(c:Context)=c.getSharedPreferences("smart-scan-v1",Context.MODE_PRIVATE)
    fun mode(c:Context)=prefs(c).getString("mode","off") ?: "off"
    fun last(c:Context)=prefs(c).getLong("last",0L)
    fun set(c:Context,mode:String):Boolean{
        val js=c.getSystemService(JobScheduler::class.java) ?: return false
        if(mode=="off"){js.cancel(SMART_JOB);return prefs(c).edit().putString("mode","off").commit()}
        val hours=when(mode){"auto"->6L;"day"->24L;"week"->168L;"month"->720L;else->return false}
        val info=JobInfo.Builder(SMART_JOB,ComponentName(c,SimpleSecurityJob::class.java))
            .setPeriodic(hours*3600000L).setPersisted(true).setRequiresBatteryNotLow(true).setRequiresStorageNotLow(true).build()
        if(runCatching{js.schedule(info)}.getOrNull()!=JobScheduler.RESULT_SUCCESS)return false
        if(!prefs(c).edit().putString("mode",mode).commit()){js.cancel(SMART_JOB);return false}
        return true
    }
    fun finish(c:Context,r:SimpleScanResult){
        prefs(c).edit().putLong("last",System.currentTimeMillis()).putInt("findings",r.findings.size).apply()
        if(r.findings.isEmpty())return
        if(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)return
        val nm=c.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(SMART_CHANNEL,"Smart Security alerts",NotificationManager.IMPORTANCE_DEFAULT))
        val open=PendingIntent.getActivity(c,0,Intent(c,MainActivity::class.java),PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val notification=Notification.Builder(c,SMART_CHANNEL).setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Amar Security: review suggested").setContentText("${r.findings.size} observed findings; open the app to review.")
            .setContentIntent(open).setAutoCancel(true).build()
        runCatching{nm.notify(SMART_JOB,notification)}
    }
}
class SimpleSecurityJob:JobService(){
    private val scope=CoroutineScope(SupervisorJob()+Dispatchers.Main.immediate)
    private var active:Job?=null
    override fun onStartJob(params:JobParameters):Boolean{
        if(SimpleSchedule.mode(this)=="off")return false
        active?.cancel()
        active=scope.launch{
            try{
                val apps=withContext(Dispatchers.IO){val ctx=kotlin.coroutines.coroutineContext;inventory(applicationContext){ctx.ensureActive()}}
                val result=scanSimple(applicationContext,apps,false){}
                if(SimpleSchedule.mode(applicationContext)!="off")SimpleSchedule.finish(applicationContext,result)
            }catch(e:CancellationException){throw e}catch(_:Exception){}
            finally{if(isActive)jobFinished(params,false)}
        }
        return true
    }
    override fun onStopJob(params:JobParameters):Boolean{active?.cancel();return false}
    override fun onDestroy(){scope.cancel();super.onDestroy()}
}
@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun SimpleScanSchedule(){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var mode by remember{mutableStateOf(SimpleSchedule.mode(c))}
    var message by remember{mutableStateOf("")}
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){granted->
        if(!granted)message=tr("Alerts require notification permission.","সতর্কবার্তার জন্য নোটিফিকেশন অনুমতি প্রয়োজন।")
    }
    OutlinedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
            Text(tr("Smart Run","স্মার্ট রান"),style=MaterialTheme.typography.titleMedium)
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for((v,label) in listOf("off" to "Off","auto" to tr("Automatic","অটোমেটিক"),"day" to tr("Daily","দৈনিক"),"week" to tr("Weekly","সাপ্তাহিক"),"month" to tr("Monthly","মাসিক"))){
                    FilterChip(selected=mode==v,onClick={
                        if(SimpleSchedule.set(c,v)){mode=v;message="";if(v!="off"&&Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)permission.launch(Manifest.permission.POST_NOTIFICATIONS)}
                        else message=tr("Schedule unavailable","সময়সূচি পাওয়া যায়নি")
                    },label={Text(label)},modifier=Modifier.heightIn(min=48.dp))
                }
            }
            Text(tr("Automatic: roughly every six hours. Monthly: every 30 days. Android may defer runs; scheduled checks are read-only, with alerts for observed findings.","অটোমেটিক: প্রায় ছয় ঘণ্টা অন্তর। মাসিক: ৩০ দিন অন্তর। Android দেরি করতে পারে; স্ক্যান শুধু তথ্য দেখে ও সতর্ক করে।"),style=MaterialTheme.typography.bodySmall)
            val last=SimpleSchedule.last(c)
            if(last>0)Text(tr("Last scheduled scan: ","শেষ নির্ধারিত স্ক্যান: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(last)),style=MaterialTheme.typography.bodySmall)
            Text(tr("Automatic uninstall is unavailable: findings require review and Android confirmation. No app is silently deleted.","স্বয়ংক্রিয় uninstall নেই: সন্দেহজনক ফলাফল যাচাই ও Android নিশ্চিতকরণ প্রয়োজন। চুপিসারে অ্যাপ মুছবে না।"),style=MaterialTheme.typography.bodySmall)
            if(message.isNotBlank())Text(message,color=MaterialTheme.colorScheme.error)
        }
    }
}
