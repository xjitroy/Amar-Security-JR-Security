package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class BatchEntry(val app:AppEntry,val before:String?,val desired:String?,val detail:String) {
    val ready:Boolean get()=before!=null && desired!=null && before!=desired
}

@Composable
internal fun BulkBackgroundPanel(targets:List<AppEntry>, shizukuReady:Boolean, onBack:()->Unit) {
    val context=LocalContext.current
    val store=remember(context){BackgroundChangeStore(context)}
    val scope=rememberCoroutineScope()
    var desired by remember {mutableStateOf("ignore")}
    var rows by remember {mutableStateOf<List<BatchEntry>>(emptyList())}
    var results by remember {mutableStateOf<Map<String,String>>(emptyMap())}
    var job by remember {mutableStateOf<Job?>(null)}
    var phase by remember {mutableStateOf("")}
    var confirmed by remember {mutableStateOf(false)}
    val limited=remember(targets){targets.distinctBy{it.packageName}.take(20)}
    fun launchWork(block:suspend ()->Unit) {
        if(job!=null)return
        job=scope.launch {
            try{block()}
            catch(e:kotlinx.coroutines.CancellationException){phase="Canceled. Completed writes retain their individual undo records.";throw e}
            catch(_:Exception){phase="Batch stopped; review saved per-app recovery records."}
            finally{job=null}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text("Bulk background control",style=MaterialTheme.typography.titleLarge)
        Text("Selected: ${targets.size}. Up to 20 apps per batch. System apps and unverified targets are excluded. Each write uses its own saved undo record.")
        TextButton(enabled=job==null,onClick=onBack){Text("Back")}
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            FilterChip(selected=desired=="allow",enabled=job==null,onClick={desired="allow";rows=emptyList();results=emptyMap()},label={Text("Allow")})
            FilterChip(selected=desired=="ignore",enabled=job==null,onClick={desired="ignore";rows=emptyList();results=emptyMap()},label={Text("Restrict")})
        }
        Button(enabled=job==null&&shizukuReady&&limited.isNotEmpty()&&targets.size<=20,onClick={
            val requested=desired
            rows=emptyList();results=emptyMap()
            launchWork{
                phase="Reading actual modes…"
                for(app in limited){
                    val row=try {
                        val eligible=withContext(Dispatchers.IO){firewallEligible(context,app)}
                        if(!eligible)BatchEntry(app,null,null,"Protected or not eligible")
                        else if(store.read(app)!=null)BatchEntry(app,null,null,"Previous recovery record exists")
                        else{
                            val mode=store.currentMode(app)
                            when{
                                mode==null->BatchEntry(app,null,null,"Mode unavailable or ambiguous")
                                mode==requested->BatchEntry(app,null,null,"Already requested mode")
                                else->BatchEntry(app,mode,requested,"Ready for confirmation")
                            }
                        }
                    }catch(e:kotlinx.coroutines.CancellationException){throw e}
                    catch(_:Exception){BatchEntry(app,null,null,"Read failed")}
                    rows=rows+row
                }
                phase="Preview complete"
            }
        }){Text("Read and preview")}
        if(targets.size>20)Text("Select 20 or fewer apps to avoid unbounded privileged operations.")
        if(!shizukuReady)Text("Authorize ADB Shizuku first.")
        val ready=rows.filter{it.ready}
        Text("Reviewed ${rows.size}/${limited.size} · Eligible changes: ${ready.size}")
        OutlinedButton(enabled=job==null&&shizukuReady&&rows.size==limited.size&&ready.isNotEmpty()&&results.isEmpty(),onClick={confirmed=true}){Text("Review and apply")}
        if(job!=null){
            LinearProgressIndicator(Modifier.fillMaxWidth())
            TextButton(onClick={job?.cancel()}){Text("Cancel remaining work")}
        }
        if(phase.isNotBlank())Text(phase)
        for(row in rows){
            HorizontalDivider()
            Text(row.app.label,style=MaterialTheme.typography.titleSmall)
            Text(row.app.packageName,style=MaterialTheme.typography.bodySmall)
            Text(results[row.app.packageName] ?: if(row.ready)"${row.before} → ${row.desired}" else row.detail,style=MaterialTheme.typography.bodySmall)
        }
    }
    if(confirmed)AlertDialog(onDismissRequest={confirmed=false},title={Text("Apply ${rows.count{it.ready}} changes?")},
        text={Text("Each eligible target is checked again immediately before writing. Restriction may delay sync or messages. Processing stops if an outcome is uncertain. To recover, use the individual app's Undo control. This does not change notifications or OEM power modes.")},
        confirmButton={TextButton(onClick={
            confirmed=false
            val plan=rows.filter{it.ready}
            launchWork{
                phase="Applying confirmed changes…"
                for(row in plan){
                    val before=row.before ?: break
                    val after=row.desired ?: break
                    val result=store.change(row.app,before,after)
                    results=results+(row.app.packageName to result)
                    // Any non-verified outcome halts the batch. No subsequent target is touched.
                    if(result!="AOSP AppOps mode changed and read back; undo record saved"){
                        phase="Stopped at ${row.app.label}. Inspect its recovery record.";return@launchWork
                    }
                }
                phase="All confirmed writes reported successful readback. Individual undo records retained."
            }
        }){Text("Confirm changes")}},
        dismissButton={TextButton(onClick={confirmed=false}){Text("Cancel")}})
}
