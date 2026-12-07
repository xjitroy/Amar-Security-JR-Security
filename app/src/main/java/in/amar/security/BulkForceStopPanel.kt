package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch

internal enum class StopOutcome {
    VERIFIED, ALREADY, REJECTED, RECOVERY, UNCERTAIN;
    val canContinue:Boolean get()=this==VERIFIED||this==ALREADY
    companion object {
        fun fromService(raw:String?):StopOutcome=when(raw){
            "STOPPED_FLAG_VERIFIED"->VERIFIED
            "ALREADY_STOPPED"->ALREADY
            "REJECTED"->REJECTED
            else->UNCERTAIN
        }
    }
}
private enum class StopPreview { READY, ALREADY, PROTECTED, RECOVERY, UNKNOWN }
private data class StopRow(val app:AppEntry,val state:StopPreview)
private fun StopPreview.label():Int=when(this){
    StopPreview.READY->R.string.bulk_stop_ready
    StopPreview.ALREADY->R.string.bulk_stop_already
    StopPreview.PROTECTED->R.string.bulk_stop_protected
    StopPreview.RECOVERY->R.string.bulk_stop_recovery
    StopPreview.UNKNOWN->R.string.bulk_stop_unknown
}
private fun StopOutcome.label():Int=when(this){
    StopOutcome.VERIFIED->R.string.bulk_stop_verified
    StopOutcome.ALREADY->R.string.bulk_stop_already
    StopOutcome.REJECTED->R.string.bulk_stop_protected
    StopOutcome.RECOVERY->R.string.bulk_stop_recovery
    StopOutcome.UNCERTAIN->R.string.bulk_stop_unknown
}
@Composable internal fun BulkForceStopPanel(targets:List<AppEntry>,ready:Boolean,onBack:()->Unit){
    val c=LocalContext.current
    val store=remember(c){FreezeStore(c)}
    val scope=rememberCoroutineScope()
    val selected=remember(targets){targets.distinctBy{it.packageName}}
    var rows by remember(selected,ready){mutableStateOf<List<StopRow>>(emptyList())}
    var results by remember(selected,ready){mutableStateOf<Map<String,StopOutcome>>(emptyMap())}
    var job by remember{mutableStateOf<Job?>(null)}
    var confirm by remember(selected,ready){mutableStateOf(false)}
    var phase by remember(selected,ready){mutableStateOf<Int?>(null)}
    val eligible=rows.filter{it.state==StopPreview.READY}
    val bounded=selected.size in 1..20
    LaunchedEffect(ready,selected){job?.cancel()}
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        TextButton(onClick={job?.cancel();onBack()},modifier=Modifier.heightIn(min=48.dp)){Text(stringResource(R.string.exp_back))}
        Text(stringResource(R.string.bulk_stop_title),style=MaterialTheme.typography.titleLarge)
        Text(stringResource(R.string.bulk_stop_notice),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.bulk_stop_count,selected.size))
        if(!ready)Text(stringResource(R.string.bulk_stop_auth))
        if(!bounded)Text(stringResource(R.string.bulk_stop_limit))
        OutlinedButton(enabled=ready&&bounded&&job==null,onClick={
            rows=emptyList();results=emptyMap();phase=null
            job=scope.launch{
                try{
                    for(app in selected){
                        ensureActive()
                        val state=try{
                            when{
                                app.system||app.signatureSha256==null||!app.uniqueUid->StopPreview.PROTECTED
                                store.record(app)!=null->StopPreview.RECOVERY
                                else->{
                                    val actual=store.current(app)
                                    when{
                                        actual==null->StopPreview.UNKNOWN
                                        actual.enabledSetting !in setOf(0,1)->StopPreview.PROTECTED
                                        actual.stopped->StopPreview.ALREADY
                                        else->StopPreview.READY
                                    }
                                }
                            }
                        }catch(e:CancellationException){throw e}catch(_:Exception){StopPreview.UNKNOWN}
                        rows=rows+StopRow(app,state)
                    }
                }finally{job=null}
            }
        },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(stringResource(R.string.bulk_stop_preview))}
        OutlinedButton(enabled=ready&&bounded&&job==null&&rows.size==selected.size&&eligible.isNotEmpty()&&results.isEmpty(),onClick={confirm=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
            Text(stringResource(R.string.bulk_stop_apply,eligible.size))
        }
        if(job!=null){
            LinearProgressIndicator(Modifier.fillMaxWidth())
            TextButton(onClick={job?.cancel();phase=R.string.bulk_stop_cancelled}){Text(stringResource(R.string.bulk_stop_cancel))}
        }
        phase?.let{Text(stringResource(it))}
        for(row in rows){
            HorizontalDivider()
            Text(row.app.label,style=MaterialTheme.typography.titleSmall)
            Text(row.app.packageName,style=MaterialTheme.typography.bodySmall)
            Text(stringResource(results[row.app.packageName]?.label() ?: row.state.label()),style=MaterialTheme.typography.bodySmall)
        }
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(stringResource(R.string.bulk_stop_apply,eligible.size))},
        text={Text(stringResource(R.string.bulk_stop_confirm))},
        confirmButton={TextButton(onClick={
            confirm=false
            val plan=eligible.toList()
            job=scope.launch{
                try{
                    for(row in plan){
                        ensureActive()
                        val result=try{store.forceStopOutcome(row.app)}catch(e:CancellationException){throw e}catch(_:Exception){StopOutcome.UNCERTAIN}
                        results=results+(row.app.packageName to result)
                        if(!result.canContinue){phase=R.string.bulk_stop_halted;return@launch}
                    }
                    phase=R.string.bulk_stop_done
                }finally{job=null}
            }
        }){Text(stringResource(R.string.bulk_stop_confirm_button))}},
        dismissButton={TextButton(onClick={confirm=false}){Text(stringResource(android.R.string.cancel))}})
}
