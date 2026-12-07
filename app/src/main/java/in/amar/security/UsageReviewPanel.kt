package `in`.amar.security

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.net.Uri
import android.os.Process
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class UsageReview(val days:Int,val foreground:Long,val service:Long,val last:Long?,val grantedDangerous:Int,val note:String)
@Suppress("DEPRECATION")
private fun reviewUsage(context:Context,app:AppEntry,days:Int):UsageReview?=runCatching{
    if(context.getSystemService(AppOpsManager::class.java)?.unsafeCheckOpNoThrow(
        AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),context.packageName)!=AppOpsManager.MODE_ALLOWED)return@runCatching null
    val pm=context.packageManager
    fun readIdentity()=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_PERMISSIONS)
    fun matches(p:android.content.pm.PackageInfo)=currentUser(app.uid)&&p.applicationInfo?.uid==app.uid&&
        app.signatureSha256!=null&&signingDigest(p)==app.signatureSha256&&p.lastUpdateTime==app.lastUpdated
    val p=readIdentity()
    if(!matches(p))return@runCatching null
    val now=System.currentTimeMillis()
    val start=maxOf(app.lastUpdated,now-days*86400000L)
    if(start>=now)return@runCatching null
    val stats=context.getSystemService(UsageStatsManager::class.java)?.queryAndAggregateUsageStats(start,now)?.get(app.packageName)
        ?:return@runCatching null
    if(stats.firstTimeStamp<app.lastUpdated||stats.lastTimeStamp>now+120000L||stats.totalTimeInForeground<0||
        stats.totalTimeForegroundServiceUsed<0)return@runCatching null
    val last=stats.lastTimeUsed.takeIf{it in start..now}
    val count=p.requestedPermissions.orEmpty().distinct().count{name->
        runCatching{pm.getPermissionInfo(name,0).protection==PermissionInfo.PROTECTION_DANGEROUS&&
            pm.checkPermission(name,app.packageName)==PackageManager.PERMISSION_GRANTED}.getOrDefault(false)
    }
    if(!matches(readIdentity()))return@runCatching null
    val idle=last?.let{(now-it)/86400000L}
    val note=when{
        idle!=null&&idle>=14->"Review infrequently used app and its granted permissions."
        last==null->"Last-use evidence unavailable; do not assume inactivity."
        else->"Recent use reported. Keep current settings unless explicitly reviewed."
    }
    UsageReview(days,stats.totalTimeInForeground,stats.totalTimeForegroundServiceUsed,last,count,note)
}.getOrNull()

@Composable internal fun UsageReviewPanel(app:AppEntry){
    val c=LocalContext.current
    var days by remember{mutableIntStateOf(7)}
    var revision by remember{mutableIntStateOf(0)}
    var busy by remember{mutableStateOf(false)}
    var data by remember{mutableStateOf<UsageReview?>(null)}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(revision,days){
        if(revision==0)return@LaunchedEffect
        busy=true;data=null
        try{data=withContext(Dispatchers.IO){reviewUsage(c,app,days)}}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Usage & unused-app review",style=MaterialTheme.typography.titleMedium)
        Text("Requested observation window; Android may use coarse usage buckets. Foreground-service time is not total background duration. Granted permissions are not evidence of actual permission use.",style=MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            for(d in listOf(7,30))FilterChip(selected=days==d,enabled=!busy,onClick={days=d},label={Text("$d days")})
        }
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Read usage evidence")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(revision>0&&!busy&&data==null)Text("Usage evidence unavailable, not zero use.")
        data?.let{r->
            Text("Activity foreground: "+formatUsage(r.foreground))
            Text("Foreground service: "+formatUsage(r.service))
            Text("Last reported use: "+(r.last?.let{java.text.DateFormat.getDateTimeInstance().format(java.util.Date(it))} ?: "Unavailable"))
            Text("Detected granted dangerous permissions: ${r.grantedDangerous}")
            Text(r.note)
        }
        TextButton(onClick={
            val uri=Uri.fromParts("package",app.packageName,null)
            runCatching{c.startActivity(Intent("android.intent.action.AUTO_REVOKE_PERMISSIONS",uri))}
                .onFailure{if(!openAppSettings(c,app,false))message="Unused-app settings unavailable"}
        }){Text("Review Android unused-app / hibernation settings")}
        if(message.isNotBlank())Text(message)
    }
}
