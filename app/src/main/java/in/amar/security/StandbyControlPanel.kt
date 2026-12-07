package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable internal fun StandbyControlPanel(app:AppEntry,ready:Boolean){
    val context=LocalContext.current
    val store=remember(context){StandbyStore(context)}
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var current by remember{mutableStateOf<Int?>(null)}
    var record by remember{mutableStateOf<StandbyRecord?>(null)}
    var known by remember{mutableStateOf(false)}
    var confirm by remember{mutableStateOf<String?>(null)}
    var message by remember{mutableStateOf("")}
    suspend fun reload(){known=false;record=store.record(app);known=true;current=if(ready)store.current(app)else null}
    fun action(work:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{work()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){current=null;known=false;message="State or journal unavailable"}
            finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated,ready){
        busy=true
        try{known=false;record=store.record(app);known=true;current=null}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){known=false}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Restricted standby bucket",style=MaterialTheme.typography.titleMedium)
        Text("Android 12+ AOSP standby restriction, not OEM Deep Sleep. This uses Android's shell test/control interface. Only ordinary non-exempt apps already in Frequent or Rare are eligible. The OS may reclassify apps. Restoring the number does not restore the original assignment reason or usage history.",style=MaterialTheme.typography.bodySmall)
        Text("Reported bucket: "+when(current){10->"Active";20->"Working set";30->"Frequent";40->"Rare";45->"Restricted";else->"Unavailable / not read"})
        OutlinedButton(enabled=ready&&!busy,onClick={action{reload();message=if(current==null)"Unsupported or ineligible"else "Bucket read"}}){Text("Read standby bucket")}
        OutlinedButton(enabled=ready&&!busy&&known&&record==null&&current in setOf(30,40),onClick={confirm="restrict"}){Text("Set restricted bucket")}
        record?.let{r->
            Text("Recovery: previous bucket ${r.before} · ${r.phase}")
            OutlinedButton(enabled=ready&&!busy&&r.matches(app),onClick={confirm="undo"}){Text("Restore previous bucket")}
            TextButton(enabled=!busy,onClick={confirm="forget"}){Text("Discard recovery evidence")}
        }
        if(!ready)Text("ADB Shizuku authorization required.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirm?.let{kind->
        val before=current
        AlertDialog(onDismissRequest={confirm=null},title={Text(when(kind){"restrict"->"Restrict standby bucket?";"undo"->"Restore saved bucket?";else->"Discard recovery?"})},
            text={Text(when(kind){
                "restrict"->"Android may limit jobs and background work for ${app.label}. The observed numeric bucket is saved first. Notifications or sync may be delayed. This is not an OEM deep-sleep mode."
                "undo"->"Restore the saved numeric bucket only when the installed identity and current bucket still match the record."
                else->"Remove the local journal without modifying Android. Automatic restoration may no longer be possible."
            })},
            confirmButton={TextButton(onClick={
                confirm=null
                action{
                    message=when(kind){
                        "restrict"->if(before!=null)store.restrict(app,before)else "Read bucket first"
                        "undo"->store.undo(app)
                        else->{store.forget(app);"Recovery record discarded"}
                    }
                    reload()
                }
            }){Text("Confirm")}},dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
