package `in`.amar.security

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Process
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
import java.util.Calendar
import kotlin.coroutines.coroutineContext

private data class NetworkReading(val wifi:LongArray?,val mobile:LongArray?,val note:String,val backgroundWifi:LongArray?=null,val backgroundMobile:LongArray?=null,val uploadReview:List<String> = emptyList())
@Suppress("DEPRECATION")
private suspend fun readNetwork(context:Context,app:AppEntry,days:Int):NetworkReading {
    val granted=runCatching {
        context.getSystemService(AppOpsManager::class.java)?.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),context.packageName)==AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)
    if(!granted)return NetworkReading(null,null,"Usage Access required")
    val pm=context.packageManager
    fun identityMatches()=runCatching {
        val info=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        currentUser(app.uid)&&app.signatureSha256!=null&&info.applicationInfo?.uid==app.uid&&
            info.lastUpdateTime==app.lastUpdated&&signingDigest(info)==app.signatureSha256&&singlePackageUid(pm,app.uid,app.packageName)
    }.getOrDefault(false)
    if(!identityMatches())return NetworkReading(null,null,"UID shared, changed or unverified; no app attribution")
    val manager=context.getSystemService(NetworkStatsManager::class.java)
        ?: return NetworkReading(null,null,"Network statistics service unavailable")
    val end=System.currentTimeMillis()
    val start=Calendar.getInstance().apply{add(Calendar.DAY_OF_YEAR,-days)}.timeInMillis
    suspend fun query(type:Int,background:Boolean=false,from:Long=start,to:Long=end,strict:Boolean=false):LongArray? {
        return try {
            val data=ArrayList<Long>()
            val stats=(if(background)manager.queryDetailsForUidTagState(type,null,from,to,app.uid,NetworkStats.Bucket.TAG_NONE,NetworkStats.Bucket.STATE_DEFAULT) else manager.queryDetailsForUid(type,null,from,to,app.uid)) ?: return null
            try {
                val bucket=NetworkStats.Bucket()
                while(stats.hasNextBucket()){
                    coroutineContext.ensureActive()
                    if(!stats.getNextBucket(bucket)||bucket.uid!=app.uid||(background&&bucket.state!=NetworkStats.Bucket.STATE_DEFAULT)||data.size>=40000)return null
                    if(strict&&(bucket.startTimeStamp<from||bucket.endTimeStamp>to||bucket.endTimeStamp<=bucket.startTimeStamp))return null
                    data.add(bucket.rxBytes);data.add(bucket.txBytes)
                }
            }finally{stats.close()}
            NativeCore.aggregateNetwork(data.toLongArray())
        }catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){null}
    }
    val wifi=query(ConnectivityManager.TYPE_WIFI)
    val mobile=query(ConnectivityManager.TYPE_MOBILE)
    val backgroundWifi=query(ConnectivityManager.TYPE_WIFI,true)
    val backgroundMobile=query(ConnectivityManager.TYPE_MOBILE,true)
    val review=mutableListOf<String>()
    if(days==7){
        val width=7*86400000L
        val older=end-2*width
        val middle=end-width
        if(older>=app.lastUpdated){
            for((label,type) in listOf("Wi-Fi" to ConnectivityManager.TYPE_WIFI,"Mobile" to ConnectivityManager.TYPE_MOBILE)){
                val prior=query(type,from=older,to=middle,strict=true)?.getOrNull(1)
                val recent=query(type,from=middle,to=end,strict=true)?.getOrNull(1)
                val outcome=if(prior!=null&&recent!=null)NativeCore.compareUpload(prior,recent)else null
                if(outcome!=null&&prior!=null&&recent!=null)review.add("$label: ${Formatter.formatFileSize(context,prior)} → ${Formatter.formatFileSize(context,recent)} · $outcome")
                else review.add("$label: compatible observed upload evidence unavailable")
            }
        }else review.add("14 days of same installed-version history required")
    }
    if(!identityMatches())return NetworkReading(null,null,"Identity changed during query")
    return NetworkReading(wifi,mobile,"OS UID history, requested previous $days day(s); not live traffic or endpoint evidence. Historical UID reuse and coarse buckets can affect attribution.",backgroundWifi,backgroundMobile,review)
}

@Composable
internal fun AppNetworkPanel(app:AppEntry) {
    val context=LocalContext.current
    var days by remember {mutableIntStateOf(1)}
    var revision by remember {mutableIntStateOf(0)}
    var data by remember {mutableStateOf<NetworkReading?>(null)}
    var busy by remember {mutableStateOf(false)}
    LaunchedEffect(revision,days){
        if(revision==0)return@LaunchedEffect
        busy=true;data=null
        try{data=withContext(Dispatchers.IO){readNetwork(context,app,days)}}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){data=NetworkReading(null,null,"Network history unavailable")}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("App network usage",style=MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            listOf(1,7,30).forEach{d->FilterChip(selected=days==d,enabled=!busy,onClick={days=d},label={Text("$d d")})}
        }
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Read network history")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        data?.let{r->
            fun label(name:String,v:LongArray?):String =
                if(v==null||v.size!=2)"$name: Unavailable"
                else "$name · Download ${Formatter.formatFileSize(context,v[0])} · Upload ${Formatter.formatFileSize(context,v[1])}"
            Text(label("Wi-Fi",r.wifi))
            Text(label("Mobile",r.mobile))
            Text(label("Wi-Fi OS default-state",r.backgroundWifi))
            Text(label("Mobile OS default-state",r.backgroundMobile))
            Text("Default-state traffic is an Android accounting category, not direct screen-off or process duration evidence.",style=MaterialTheme.typography.bodySmall)
            Text(r.note,style=MaterialTheme.typography.bodySmall)
            if(r.uploadReview.isNotEmpty()){
                Text("Upload change review",style=MaterialTheme.typography.titleSmall)
                Text("Two equal seven-day requested windows; visible OS buckets only, missing periods unknown. Threshold: at least 10 MiB increase and at least three times the previous total (or an observed zero baseline). Not malware evidence.",style=MaterialTheme.typography.bodySmall)
                r.uploadReview.forEach{Text(it,style=MaterialTheme.typography.bodySmall)}
            }
        }
    }
}
