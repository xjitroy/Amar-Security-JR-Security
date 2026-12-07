package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun PowerHistoryPanel(onBack:()->Unit){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var rows by remember{mutableStateOf<List<JSONObject>>(emptyList())}
    var analysis by remember{mutableStateOf<JSONObject?>(null)}
    var enabled by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(true)}
    var message by remember{mutableStateOf("")}
    var confirm by remember{mutableStateOf<String?>(null)}
    suspend fun refresh(){
        val result=withContext(Dispatchers.IO){
            val history=PowerHistory.read(context)
            val last=history.lastOrNull()
            val prior=history.getOrNull(history.lastIndex-1)
            val report=last?.let{NativeCore.analyzePower(it.toString(),prior?.toString())}?.let{JSONObject(it)}
            Triple(history,report,PowerHistory.enabled(context))
        }
        rows=result.first;analysis=result.second;enabled=result.third
    }
    fun action(work:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{work();refresh()}
            catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){message="Power evidence unavailable; existing history not overwritten"}
            finally{busy=false}
        }
    }
    LaunchedEffect(Unit){
        try{refresh()}catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){message="History unavailable"}finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text("Power history & automation",style=MaterialTheme.typography.titleLarge)
        TextButton(onClick=onBack){Text("Back")}
        Text("Local battery sampling and Rust advisory rules. No automatic app restriction, system setting changes or estimated savings.")
        ElevatedCard(Modifier.fillMaxWidth()){
            Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                Text("Scheduled power checks",style=MaterialTheme.typography.titleMedium)
                Text(if(enabled)"Scheduled" else "Not scheduled")
                Text("Optional periodic sampling, nominally every 30 minutes; Android may delay jobs. Re-enable after reboot if no job remains. History capped at 336 samples and seven days on capture.",style=MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                    Button(enabled=!busy&&!enabled,onClick={confirm="Enable"}){Text("Enable")}
                    OutlinedButton(enabled=!busy&&enabled,onClick={action{
                        val ok=withContext(Dispatchers.IO){PowerHistory.setEnabled(context,false)}
                        message=if(ok)"Scheduled checks disabled" else "Unable to disable"
                    }}){Text("Disable")}
                }
            }
        }
        AutomationPanel()
        Button(enabled=!busy,onClick={action{message=withContext(Dispatchers.IO){PowerHistory.capture(context)}}}){Text("Capture battery sample")}
        OutlinedButton(enabled=!busy,onClick={action{message="Refreshed"}}){Text("Refresh history")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        Text("${rows.size} retained samples")
        analysis?.let{a->
            val advice=a.optJSONArray("advice")
            Text("Latest contextual suggestions",style=MaterialTheme.typography.titleMedium)
            for(i in 0 until (advice?.length() ?: 0))Text(advice?.optString(i).orEmpty(),style=MaterialTheme.typography.bodySmall)
            val t=a.optJSONObject("trend")
            if(t!=null){
                fun number(k:String)=java.text.NumberFormat.getNumberInstance().apply{maximumFractionDigits=1}.format(t.optDouble(k))
                Text("Observed ${number("minutes")} min interval · ${t.optString("mode")}")
                Text("${number("percentage_points_per_hour")} percentage points/hour")
                if(!t.isNull("charge_mah_per_hour"))Text("${number("charge_mah_per_hour")} mAh/hour (charge-counter change)")
                Text(t.optString("endpoints")+". Conditions between samples are unknown; this is not continuous idle/screen-on drain.",style=MaterialTheme.typography.bodySmall)
                if(!t.isNull("conditional_hours_to_empty"))Text("Conditional remaining time: ~"+number("conditional_hours_to_empty")+" h if the observed rate continues. Not a guaranteed forecast.",style=MaterialTheme.typography.bodySmall)
            }else Text("Trend unavailable until compatible samples exist.")
        }
        TextButton(onClick={runCatching{context.startActivity(Intent(Settings.ACTION_BATTERY_SAVER_SETTINGS))}.onFailure{message="Battery saver settings unavailable"}}){Text("Open Android Battery Saver")}
        Text("Recent samples",style=MaterialTheme.typography.titleMedium)
        val format=remember{java.text.DateFormat.getDateTimeInstance()}
        for(row in rows.takeLast(20).asReversed()){
            val time=format.format(java.util.Date(row.optLong("wall_ms")))
            Text("$time · ${row.optInt("level")}% · "+if(row.optBoolean("charging"))"Charging" else if(row.optBoolean("plugged"))"Plugged" else "Unplugged",style=MaterialTheme.typography.bodySmall)
        }
        TextButton(enabled=!busy&&rows.isNotEmpty(),onClick={confirm="Clear"}){Text("Delete retained samples")}
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirm?.let{kind->
        AlertDialog(onDismissRequest={confirm=null},
            title={Text(if(kind=="Enable")"Enable periodic battery checks?" else "Delete battery history?")},
            text={Text(if(kind=="Enable")"Store local battery metadata only. Android schedules approximate 30-minute checks when storage is available. No notifications, private app data or unattended setting changes." else "Delete stored samples without modifying Android settings. Disable scheduling separately if you do not want new samples.")},
            confirmButton={TextButton(onClick={
                confirm=null
                action{
                    message=withContext(Dispatchers.IO){
                        if(kind=="Enable"){if(PowerHistory.setEnabled(context,true))"Scheduled battery checks enabled" else "Scheduling unavailable"}
                        else{PowerHistory.clear(context);"Battery history deleted"}
                    }
                }
            }){Text(kind)}},
            dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
