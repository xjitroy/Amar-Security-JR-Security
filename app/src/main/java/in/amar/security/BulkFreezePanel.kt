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

internal enum class FreezeAction { FREEZE, TEMPORARY, RESTORE }
internal fun canPreviewFreeze(action:FreezeAction,state:Int?,hasRecord:Boolean,recordMatches:Boolean):Boolean =
    when(action){
        FreezeAction.FREEZE,FreezeAction.TEMPORARY->state in setOf(0,1)&&!hasRecord
        FreezeAction.RESTORE->hasRecord&&recordMatches&&state in setOf(0,1,3)
    }
private data class FreezeRow(val app:AppEntry,val state:Int?,val record:String?,val eligible:Boolean)
private fun FreezeStatus.label():Int=when(this){
    FreezeStatus.VERIFIED->R.string.bulk_freeze_verified
    FreezeStatus.ALREADY->R.string.bulk_freeze_already
    FreezeStatus.REJECTED->R.string.bulk_stop_protected
    FreezeStatus.STALE->R.string.bulk_freeze_stale
    FreezeStatus.RECOVERY->R.string.bulk_stop_recovery
    FreezeStatus.UNCHANGED->R.string.bulk_freeze_unchanged
    FreezeStatus.UNCERTAIN->R.string.bulk_stop_unknown
}
@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun BulkFreezePanel(targets:List<AppEntry>,ready:Boolean,onBack:()->Unit){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val store=remember(c){FreezeStore(c)}
    val selected=remember(targets){targets.distinctBy{it.packageName}}
    var action by remember(selected){mutableStateOf(FreezeAction.FREEZE)}
    var duration by remember(selected){mutableIntStateOf(30)}
    var rows by remember(selected,ready,action,duration){mutableStateOf<List<FreezeRow>>(emptyList())}
    var results by remember(selected,ready,action,duration){mutableStateOf<Map<String,FreezeStatus>>(emptyMap())}
    var phase by remember(selected,ready,action,duration){mutableStateOf<Int?>(null)}
    var job by remember{mutableStateOf<Job?>(null)}
    var confirm by remember(selected,ready,action,duration){mutableStateOf(false)}
    val bounded=selected.size in 1..20
    val eligible=rows.filter{it.eligible}
    LaunchedEffect(ready,selected){job?.cancel()}
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        TextButton(onClick={job?.cancel();onBack()},modifier=Modifier.heightIn(min=48.dp)){Text(stringResource(R.string.exp_back))}
        Text(stringResource(R.string.bulk_freeze_title),style=MaterialTheme.typography.titleLarge)
        Text(stringResource(R.string.bulk_freeze_notice),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.bulk_stop_count,selected.size))
        FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            for((value,label) in listOf(FreezeAction.FREEZE to R.string.bulk_freeze_now,FreezeAction.TEMPORARY to R.string.bulk_freeze_timed,FreezeAction.RESTORE to R.string.bulk_freeze_restore)){
                FilterChip(selected=action==value,enabled=job==null,onClick={action=value},label={Text(stringResource(label))},modifier=Modifier.heightIn(min=48.dp))
            }
        }
        if(action==FreezeAction.TEMPORARY){
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                for(n in listOf(30,60,120))FilterChip(selected=duration==n,enabled=job==null,onClick={duration=n},label={Text(stringResource(R.string.bulk_freeze_minutes,n))},modifier=Modifier.heightIn(min=48.dp))
            }
            Text(stringResource(R.string.bulk_freeze_timed_notice),style=MaterialTheme.typography.bodySmall)
        }
        if(!ready)Text(stringResource(R.string.bulk_stop_auth))
        if(!bounded)Text(stringResource(R.string.bulk_stop_limit))
        OutlinedButton(enabled=ready&&bounded&&job==null,onClick={
            rows=emptyList();results=emptyMap();phase=null
            val requested=action
            job=scope.launch{
                try{
                    for(app in selected){
                        ensureActive()
                        val row=try{
                            if(app.system||app.signatureSha256==null||!app.uniqueUid)FreezeRow(app,null,null,false)
                            else{
                                val record=store.record(app)
                                val actual=store.current(app)?.enabledSetting
                                val matches=record?.matches(app)==true
                                val valid=canPreviewFreeze(requested,actual,record!=null,matches)&&
                                    (requested!=FreezeAction.RESTORE||actual==3||actual==record?.original)
                                FreezeRow(app,actual,record?.json()?.toString(),valid)
                            }
                        }catch(e:CancellationException){throw e}catch(_:Exception){FreezeRow(app,null,null,false)}
                        rows=rows+row
                    }
                }finally{job=null}
            }
        },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(stringResource(R.string.bulk_stop_preview))}
        OutlinedButton(enabled=ready&&bounded&&job==null&&rows.size==selected.size&&eligible.isNotEmpty()&&results.isEmpty(),onClick={confirm=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
            Text(stringResource(R.string.bulk_freeze_apply,eligible.size))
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
            Text(stringResource(results[row.app.packageName]?.label() ?: if(row.eligible)R.string.bulk_stop_ready else R.string.bulk_freeze_excluded),style=MaterialTheme.typography.bodySmall)
        }
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(stringResource(R.string.bulk_freeze_apply,eligible.size))},
        text={Text(stringResource(if(action==FreezeAction.RESTORE)R.string.bulk_freeze_confirm_restore else R.string.bulk_freeze_confirm_disable))},
        confirmButton={TextButton(onClick={
            confirm=false
            val plan=eligible.toList()
            val requested=action
            val minutes=if(requested==FreezeAction.TEMPORARY)duration else null
            job=scope.launch{
                try{
                    for(row in plan){
                        ensureActive()
                        val outcome=try{
                            if(requested==FreezeAction.RESTORE){
                                val record=row.record ?: error("Missing recovery snapshot")
                                store.undoOutcome(row.app,record)
                            }else{
                                val before=row.state ?: error("Missing preview state")
                                store.freezeOutcome(row.app,before,minutes)
                            }
                        }catch(e:CancellationException){throw e}catch(_:Exception){FreezeOutcome(FreezeStatus.UNCERTAIN,"Unavailable")}
                        results=results+(row.app.packageName to outcome.status)
                        if(!outcome.status.canContinue){phase=R.string.bulk_stop_halted;return@launch}
                    }
                    phase=R.string.bulk_freeze_done
                }finally{job=null}
            }
        }){Text(stringResource(R.string.bulk_freeze_confirm))}},
        dismissButton={TextButton(onClick={confirm=false}){Text(stringResource(android.R.string.cancel))}})
}
