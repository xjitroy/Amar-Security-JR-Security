package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun FreezePanel(app:AppEntry,ready:Boolean){
    val c=LocalContext.current
    val store=remember(c){FreezeStore(c)}
    val scope=rememberCoroutineScope()
    var actual by remember{mutableStateOf<LifecycleState?>(null)}
    var record by remember{mutableStateOf<FreezeRecord?>(null)}
    var known by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(true)}
    var message by remember{mutableStateOf("")}
    var confirm by remember{mutableStateOf<String?>(null)}
    var duration by remember{mutableIntStateOf(30)}
    suspend fun refresh(){
        known=false;record=store.record(app);known=true
        actual=if(ready)store.current(app) else null
    }
    fun action(work:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{work()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){known=false;actual=null;message="State or recovery evidence unavailable"}
            finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated,ready){
        busy=true
        try{refresh()}catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){known=false;actual=null}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Force stop & freeze",style=MaterialTheme.typography.titleMedium)
        Text("Primary-user ordinary apps only. Freeze means disabled-user package state, not temporary process suspension. Undo restores the original enabled setting, not running tasks or app data.",style=MaterialTheme.typography.bodySmall)
        if(!ready)Text("ADB Shizuku authorization required.")
        Text("Enabled setting: "+when(actual?.enabledSetting){0->"Default / enabled";1->"Explicitly enabled";3->"Disabled by user";else->"Unavailable / protected"})
        Text("Android stopped flag: "+(actual?.stopped?.toString() ?: "Unavailable"))
        OutlinedButton(enabled=!busy&&ready,onClick={action{refresh()}}){Text("Refresh actual state")}
        val changeable=ready&&known&&!busy&&record==null&&actual?.enabledSetting in setOf(0,1)
        FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            OutlinedButton(enabled=changeable&&actual?.stopped==false,onClick={confirm="stop"}){Text("Force stop")}
            OutlinedButton(enabled=changeable,onClick={confirm="freeze"}){Text("Freeze")}
        }
        FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            for(n in listOf(30,60,120))FilterChip(selected=duration==n,enabled=changeable,onClick={duration=n},label={Text("$n min")})
        }
        OutlinedButton(enabled=changeable,onClick={confirm="temporary"}){Text("Temporary freeze")}
        Text("Timed restore is best-effort. Android may defer jobs, and Shizuku must be available. Manual Undo remains available.",style=MaterialTheme.typography.bodySmall)
        record?.let{r->
            Text("Freeze recovery: ${r.phase} · previous state ${r.original}")
            if(r.expiresElapsed!=null)Text("Timed restore scheduled; exact restoration time is not guaranteed.")
            OutlinedButton(enabled=!busy&&ready&&r.matches(app),onClick={confirm="undo"}){Text("Unfreeze / undo")}
            TextButton(enabled=!busy,onClick={confirm="discard"}){Text("Discard recovery record")}
        }
        if(actual?.enabledSetting==3&&record==null)Text("Externally disabled: use Android settings; no guessed restore.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirm?.let{kind->
        val before=actual?.enabledSetting
        AlertDialog(onDismissRequest={confirm=null},title={Text(when(kind){"stop"->"Force stop app?";"freeze"->"Disable app?";"temporary"->"Temporarily disable app?";"undo"->"Restore enabled setting?";else->"Discard recovery?"})},
            text={Text(when(kind){
                "stop"->"${app.label}: Android may stop running work and prevent background activity until the app is used again. Unsaved work may be lost; this is not reversible."
                "freeze"->"${app.label}: the app will be disabled, unavailable in launcher, and notifications may stop. The exact prior enabled setting is saved. No data deletion is requested."
                "temporary"->"Disable ${app.label} for about $duration minutes. Restore only when identity and current state still match. Android may delay jobs or Shizuku may be unavailable; the app can remain disabled until manual Undo. Notifications and work may stop."
                "undo"->"Restore only if current identity and enabled state match saved evidence."
                else->"Delete the local record without changing Android settings. Exact automatic restore may no longer be possible."
            })},
            confirmButton={TextButton(onClick={
                confirm=null
                action{
                    message=when(kind){
                        "stop"->store.forceStop(app)
                        "freeze"->if(before!=null)store.freeze(app,before)else "Read state first"
                        "temporary"->if(before!=null)store.freeze(app,before,duration)else "Read state first"
                        "undo"->store.undo(app)
                        else->{store.discard(app);"Recovery record discarded"}
                    }
                    refresh()
                }
            }){Text("Confirm")}},
            dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
