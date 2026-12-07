package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

private data class NotificationPreview(val app:AppEntry,val before:String?,val detail:String)

@Composable
internal fun BulkNotificationPanel(targets:List<AppEntry>,ready:Boolean,onBack:()->Unit){
    val context=LocalContext.current
    val store=remember(context){NotificationChangeStore(context)}
    val scope=rememberCoroutineScope()
    var enable by remember{mutableStateOf(true)}
    var rows by remember{mutableStateOf<List<NotificationPreview>>(emptyList())}
    var results by remember{mutableStateOf<Map<String,String>>(emptyMap())}
    var task by remember{mutableStateOf<Job?>(null)}
    var message by remember{mutableStateOf("")}
    var confirmation by remember{mutableStateOf(false)}
    val selected=remember(targets){targets.distinctBy{it.packageName}}
    fun work(action:suspend ()->Unit){
        if(task!=null)return
        task=scope.launch{
            try{action()}
            catch(e:kotlinx.coroutines.CancellationException){message="Canceled. Previous writes retain individual undo records.";throw e}
            catch(_:Exception){message="Stopped; review individual recovery records."}
            finally{task=null}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(7.dp)){
        Text("Bulk notification control",style=MaterialTheme.typography.titleLarge)
        Text("Explicit Android 13+ notification runtime permission changes only. Unknown flags, protected targets, system apps and unsupported devices are excluded.")
        TextButton(enabled=task==null,onClick=onBack){Text("Back")}
        Text("${selected.size} apps selected; up to 20 per batch.")
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            FilterChip(selected=enable,enabled=task==null,onClick={enable=true;rows=emptyList();results=emptyMap()},label={Text("On")})
            FilterChip(selected=!enable,enabled=task==null,onClick={enable=false;rows=emptyList();results=emptyMap()},label={Text("Off")})
        }
        Button(enabled=ready&&task==null&&selected.size in 1..20,onClick={
            val goal=enable
            rows=emptyList();results=emptyMap()
            work{
                message="Reading permissions and flags…"
                for(app in selected){
                    val row=try{
                        if(!store.canChange(app))NotificationPreview(app,null,"Protected or unsupported")
                        else if(store.read(app)!=null)NotificationPreview(app,null,"Existing recovery record")
                        else{
                            val actual=store.current(app)
                            when{
                                actual==null->NotificationPreview(app,null,"State or flags unavailable / fixed")
                                actual.startsWith(if(goal)"on|" else "off|")->NotificationPreview(app,null,"Already requested state")
                                else->NotificationPreview(app,actual,"Ready for confirmation")
                            }
                        }
                    }catch(e:kotlinx.coroutines.CancellationException){throw e}
                    catch(_:Exception){NotificationPreview(app,null,"Read failed")}
                    rows=rows+row
                }
                message="Preview complete"
            }
        }){Text("Read and preview")}
        val candidates=rows.filter{it.before!=null}
        Text("Reviewed ${rows.size}/${selected.size} · Eligible changes: ${candidates.size}")
        OutlinedButton(enabled=ready&&task==null&&rows.size==selected.size&&candidates.isNotEmpty()&&results.isEmpty(),onClick={confirmation=true}){Text("Review and apply")}
        if(task!=null){LinearProgressIndicator(Modifier.fillMaxWidth());TextButton(onClick={task?.cancel()}){Text("Cancel remaining work")}}
        for(row in rows){
            HorizontalDivider()
            Text(row.app.label,style=MaterialTheme.typography.titleSmall)
            Text(results[row.app.packageName] ?: if(row.before==null)row.detail else "${row.before.substringBefore('|')} → ${if(enable)"on" else "off"}")
        }
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    if(confirmation)AlertDialog(onDismissRequest={confirmation=false},title={Text("Confirm ${rows.count{it.before!=null}} notification changes?")},
        text={Text("Each app is rechecked; every change saves its original grant and flags. Revoking may restart apps or interrupt messages. The batch stops at the first non-verified result; individual undo remains available.")},
        confirmButton={TextButton(onClick={
            confirmation=false
            val plan=rows.filter{it.before!=null}
            val goal=enable
            work{
                for(row in plan){
                    val original=row.before ?: break
                    val result=store.change(row.app,original,goal)
                    results=results+(row.app.packageName to result.message)
                    if(result!=NotificationOutcome.VERIFIED){message="Stopped at ${row.app.label}; inspect recovery evidence.";return@work}
                }
                message="All confirmed writes reported verified grant and flags."
            }
        }){Text("Confirm")}},
        dismissButton={TextButton(onClick={confirmation=false}){Text("Cancel")}})
}
