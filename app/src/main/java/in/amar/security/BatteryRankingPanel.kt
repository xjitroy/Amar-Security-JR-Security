package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.json.JSONObject

private data class RankedBattery(val app:AppEntry,val start:Long,val mah:Double)
@Composable internal fun BatteryRankingPanel(apps:List<AppEntry>,ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var query by remember{mutableStateOf("")}
    var selected by remember{mutableStateOf<Set<String>>(emptySet())}
    var results by remember{mutableStateOf<List<RankedBattery>>(emptyList())}
    var unavailable by remember{mutableIntStateOf(0)}
    var processed by remember{mutableIntStateOf(0)}
    var total by remember{mutableIntStateOf(0)}
    var job by remember{mutableStateOf<Job?>(null)}
    var message by remember{mutableStateOf("")}
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Battery drain ranking",style=MaterialTheme.typography.titleMedium)
        Text("Compare up to 12 selected unique-UID apps using Android-reported estimated mAh. Rank only compatible observation periods. Missing statistics stay unavailable. This is not a live whole-device ranking.",style=MaterialTheme.typography.bodySmall)
        OutlinedTextField(value=query,onValueChange={query=it},enabled=job==null,singleLine=true,label={Text("Find apps to compare")})
        val visible=apps.filter{it.uniqueUid&&it.signatureSha256!=null&&it.uid in 10000..99999&&
            (it.label.contains(query,true)||it.packageName.contains(query,true))}.take(12)
        for(app in visible){
            Row{
                Checkbox(checked=app.packageName in selected,enabled=job==null&&(app.packageName in selected||selected.size<12),
                    onCheckedChange={checked->selected=if(checked)selected+app.packageName else selected-app.packageName})
                Text(app.label,modifier=Modifier.padding(top=12.dp))
            }
        }
        Text("${selected.size} selected")
        TextButton(enabled=job==null&&selected.isNotEmpty(),onClick={selected=emptySet();results=emptyList()}){Text("Clear selection")}
        Button(enabled=ready&&job==null&&selected.isNotEmpty(),onClick={
            val targets=apps.filter{it.packageName in selected}.take(12)
            results=emptyList();unavailable=0;processed=0;total=targets.size;message=""
            job=scope.launch{
                try{
                    for(app in targets){
                        val sig=app.signatureSha256
                        val raw=if(sig==null)null else withBackgroundService(c){it.readBatteryEvidence(app.packageName,app.uid,sig,app.lastUpdated)}
                        val reading=runCatching{
                            val obj=JSONObject(raw ?: error("Unavailable"))
                            val start=obj.getLong("observation_start_ms")
                            val mah=obj.getDouble("estimated_mah")
                            check(start in app.lastUpdated..System.currentTimeMillis()&&mah.isFinite()&&mah>=0.0)
                            RankedBattery(app,start,mah)
                        }.getOrNull()
                        if(reading==null)unavailable++ else results=results+reading
                        processed++
                    }
                    message="Comparison completed"
                }catch(e:kotlinx.coroutines.CancellationException){message="Canceled; partial results below";throw e}
                catch(_:Exception){message="Comparison interrupted; partial results below"}
                finally{job=null}
            }
        }){Text("Compare selected battery estimates")}
        if(job!=null){LinearProgressIndicator(Modifier.fillMaxWidth());TextButton(onClick={job?.cancel()}){Text("Cancel")}}
        if(total>0)Text("Reviewed $processed/$total · unavailable $unavailable")
        for((start,group) in results.groupBy{it.start}.toSortedMap(compareByDescending{it})){
            Text("Period starting "+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(start)),style=MaterialTheme.typography.titleSmall)
            group.sortedByDescending{it.mah}.forEachIndexed{i,row->
                Text("${i+1}. ${row.app.label} · "+java.text.NumberFormat.getNumberInstance().apply{maximumFractionDigits=2}.format(row.mah)+" mAh")
            }
        }
        if(results.map{it.start}.distinct().size>1)Text("Different periods shown separately; no cross-period ranking.")
        if(message.isNotBlank())Text(message)
    }
}
