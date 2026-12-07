package `in`.amar.security

import android.content.pm.PackageManager
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException

private data class DataRow(val app:AppEntry,val bytes:Long)
@Suppress("DEPRECATION")
@Composable internal fun SimpleNetworkReview(apps:List<AppEntry>?,refresh:Int,granted:Boolean){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var retry by remember{mutableIntStateOf(0)}
    var busy by remember{mutableStateOf(false)}
    var rows by remember(apps,refresh,granted,retry){mutableStateOf<List<DataRow>?>(null)}
    var attempted by remember(apps,refresh,granted,retry){mutableStateOf(false)}
    LaunchedEffect(apps,refresh,granted,retry){
        val snapshot=apps?:return@LaunchedEffect
        if(!granted)return@LaunchedEffect
        busy=true;attempted=true
        try{
            rows=withContext(Dispatchers.IO){
                if(!usageAccessGranted(c))return@withContext null
                val observed=dataReview(c,snapshot,System.currentTimeMillis())?:return@withContext null
                val pm=c.packageManager
                snapshot.asSequence().filter{it.uniqueUid&&it.uid in observed&&it.signatureSha256!=null}
                    .sortedByDescending{observed[it.uid]}.take(40).filter{a->
                        runCatching{
                            val p=pm.getPackageInfo(a.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
                            p.applicationInfo?.uid==a.uid&&p.lastUpdateTime==a.lastUpdated&&signingDigest(p)==a.signatureSha256
                        }.getOrDefault(false)
                    }.take(20).map{DataRow(it,observed.getValue(it.uid))}.toList()
            }
        }catch(e:CancellationException){throw e}catch(_:Exception){rows=null}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text(tr("Background network review · 24 h","ব্যাকগ্রাউন্ড নেটওয়ার্ক · ২৪ ঘণ্টা"),style=MaterialTheme.typography.titleMedium)
        Text(tr("Observed Android UID totals; not destination or country evidence.","Android UID ডেটা ব্যবহার; সার্ভার বা দেশ শনাক্তকরণ নয়।"),style=MaterialTheme.typography.bodySmall)
        MotionOutlinedButton(enabled=granted&&!busy&&apps!=null,onClick={retry++},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Refresh usage","ডেটা রিফ্রেশ"))}
        if(busy&&granted)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(attempted&&!busy&&rows==null)Text(tr("Usage statistics unavailable","ডেটা ব্যবহারের তথ্য পাওয়া যায়নি"))
        rows?.let{list->
            if(list.isEmpty())Text(tr("No compatible records","সামঞ্জস্যপূর্ণ তথ্য নেই"))
            val maximum=list.firstOrNull()?.bytes?.coerceAtLeast(1L)?:1L
            for(r in list){
                OutlinedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(5.dp)){
                        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                            Text(r.app.label,modifier=Modifier.weight(1f),style=MaterialTheme.typography.bodyMedium)
                            Text(android.text.format.Formatter.formatFileSize(c,r.bytes),style=MaterialTheme.typography.labelLarge)
                        }
                        LinearProgressIndicator(progress={(r.bytes.toDouble()/maximum).toFloat().coerceIn(0f,1f)},modifier=Modifier.fillMaxWidth())
                    }
                }
            }
        }
    }
}
