package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.json.JSONObject

@Composable internal fun BatteryEvidencePanel(app:AppEntry,ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var result by remember{mutableStateOf<JSONObject?>(null)}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(ready,app.lastUpdated){result=null}
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Battery, wake lock & job evidence",style=MaterialTheme.typography.titleMedium)
        Text("Reads supported Android charged-period UID statistics. Historical power is an OS estimate; wake-lock and job rows are not current locks or pending schedules. No raw system dump is stored or displayed.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=ready&&!busy&&app.signatureSha256!=null,onClick={
            val signature=app.signatureSha256 ?: return@OutlinedButton
            busy=true;result=null
            scope.launch{
                try{
                    val raw=withBackgroundService(c){it.readBatteryEvidence(app.packageName,app.uid,signature,app.lastUpdated)}
                    result=raw?.let{JSONObject(it)}?.takeIf{it.optLong("observation_start_ms") in app.lastUpdated..System.currentTimeMillis()}
                    message=if(result==null)"No compatible UID observation available" else "Supported rows read"
                }catch(e:kotlinx.coroutines.CancellationException){throw e}
                catch(_:Exception){message="Battery evidence unavailable"}
                finally{busy=false}
            }
        }){Text("Read battery evidence")}
        if(!ready)Text("ADB Shizuku authorization required.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        result?.let{r->
            Text("Observation start: "+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(r.getLong("observation_start_ms"))))
            Text("Estimated UID power: "+if(r.isNull("estimated_mah"))"Unavailable" else "${r.optDouble("estimated_mah")} mAh")
            Text("Wake-lock rows: "+r.optInt("wake_lock_rows").let{if(it>0)"$it reported"else "None reported; activity unknown"})
            Text("Job rows: "+r.optInt("job_rows").let{if(it>0)"$it reported"else "None reported; activity unknown"})
            if(!r.isNull("reported_job_runs"))Text("Reported job runs: ${r.optLong("reported_job_runs")}")
            Text("APK wakeup/service rows: "+r.optInt("apk_wakeup_rows").let{if(it>0)"$it reported"else "None reported; activity unknown"})
        }
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
}
