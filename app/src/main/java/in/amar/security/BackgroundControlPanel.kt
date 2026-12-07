package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun BackgroundControlPanel(app:AppEntry,shizukuReady:Boolean) {
    val context=LocalContext.current
    val store=remember(context){BackgroundChangeStore(context)}
    val scope=rememberCoroutineScope()
    var busy by remember { mutableStateOf(true) }
    var eligible by remember { mutableStateOf(false) }
    var recordKnown by remember { mutableStateOf(false) }
    var record by remember { mutableStateOf<BackgroundRecord?>(null) }
    var mode by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf<String?>(null) }
    fun action(work:suspend ()->Unit) {
        if(busy)return
        busy=true
        scope.launch {
            try{work()}
            catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){status="Operation failed; review any saved recovery record";mode=null;recordKnown=false}
            finally{busy=false}
        }
    }
    suspend fun refreshRecord(){
        recordKnown=false
        record=store.read(app)
        recordKnown=true
    }
    LaunchedEffect(app.packageName,app.lastUpdated,shizukuReady){
        busy=true;mode=null
        try{
            eligible=withContext(Dispatchers.IO){firewallEligible(context,app)}
            refreshRecord()
        }catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){recordKnown=false;status="Recovery record unreadable"}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Background activity control",style=MaterialTheme.typography.titleMedium)
        Text("AOSP RUN_ANY_IN_BACKGROUND only. Not equivalent to OEM battery modes; actual behavior depends on Android. Notifications and sync may be delayed.",style=MaterialTheme.typography.bodySmall)
        if(!eligible)Text("Target not eligible for direct changes. Use native app settings.")
        if(!shizukuReady)Text("Start and authorize ADB Shizuku to read or change the mode.")
        Text("Readback: "+(mode ?: "Not verified"))
        OutlinedButton(enabled=shizukuReady&&!busy,onClick={action{
            refreshRecord()
            mode=store.currentMode(app)
            status=if(mode==null)"Unsupported, ambiguous or unavailable mode" else "AOSP mode read"
        }}){Text("Read current AOSP mode")}
        val canWrite=shizukuReady&&eligible&&!busy&&recordKnown&&record==null&&mode!=null
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            OutlinedButton(enabled=canWrite&&mode=="ignore",onClick={confirm="allow"}){Text("Allow")}
            OutlinedButton(enabled=canWrite&&mode=="allow",onClick={confirm="ignore"}){Text("Restrict")}
        }
        record?.let{r->
            Text("Saved recovery: ${r.before} → ${r.after} · ${r.phase}")
            if(!r.matches(app))Text("Installed identity changed; undo blocked.")
            OutlinedButton(enabled=!busy&&shizukuReady&&r.matches(app),onClick={confirm="undo"}){Text("Undo recorded change")}
            TextButton(enabled=!busy,onClick={confirm="forget"}){Text("Keep current setting / discard record")}
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(status.isNotBlank())Text(status,style=MaterialTheme.typography.bodySmall)
    }
    confirm?.let{target->
        val before=mode
        AlertDialog(onDismissRequest={confirm=null},
            title={Text(when(target){"undo"->"Restore recorded mode?";"forget"->"Discard undo evidence?";else->"Change background AppOps?"})},
            text={Text(when(target){
                "undo"->"Only restore if the installed identity and current AOSP mode match the saved record. Do not overwrite an external change."
                "forget"->"Remove the local recovery record without changing Android settings. The original mode may no longer be recoverable."
                else->"${app.label}: $before → $target. Save the original mode before writing. Restricting may delay background work or messages."
            })},
            confirmButton={TextButton(onClick={
                confirm=null
                action{
                    status=when(target){
                        "undo"->store.undo(app)
                        "forget"->{store.forget(app);"Undo record discarded; no system setting changed"}
                        else->if(before!=null)store.change(app,before,target).message else "Read mode first"
                    }
                    refreshRecord()
                    mode=if(shizukuReady)store.currentMode(app) else null
                }
            }){Text("Confirm")}},
            dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
