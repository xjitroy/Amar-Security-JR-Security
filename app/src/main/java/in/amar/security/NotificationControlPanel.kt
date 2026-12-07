package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
internal fun NotificationControlPanel(app:AppEntry,shizukuReady:Boolean){
    val context=LocalContext.current
    val store=remember(context){NotificationChangeStore(context)}
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(true)}
    var eligible by remember{mutableStateOf(false)}
    var known by remember{mutableStateOf(false)}
    var record by remember{mutableStateOf<NotificationRecord?>(null)}
    var state by remember{mutableStateOf<String?>(null)}
    var message by remember{mutableStateOf("")}
    var confirmation by remember{mutableStateOf<String?>(null)}
    var duration by remember{mutableIntStateOf(30)}
    suspend fun reload(){known=false;record=store.read(app);known=true}
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action()}
            catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){known=false;state=null;message="Operation failed; review saved recovery evidence"}
            finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated,shizukuReady){
        busy=true;state=null
        try{eligible=store.canChange(app);reload()}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){known=false;message="Recovery record unavailable"}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Direct notification control",style=MaterialTheme.typography.titleMedium)
        Text("Android 13+ runtime permission for eligible apps targeting API 33+. Does not override channels, DND or exemptions. No permission flags are cleared or overridden.",style=MaterialTheme.typography.bodySmall)
        if(!eligible)Text("Use Android notification settings: direct control is not eligible.")
        if(!shizukuReady)Text("ADB Shizuku authorization required.")
        Text("Verified permission: "+(state?.substringBefore('|') ?: "Not read"))
        state?.let{Text("Observed flags: "+it.substringAfter('|').ifBlank{"None"},style=MaterialTheme.typography.bodySmall)}
        OutlinedButton(enabled=!busy&&eligible&&shizukuReady,onClick={work{
            reload();state=store.current(app)
            message=if(state==null)"Permission state unsupported, fixed or ambiguous" else "Grant and supported flags read"
        }}){Text("Read permission and flags")}
        val canWrite=!busy&&eligible&&shizukuReady&&known&&record==null&&state!=null
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            OutlinedButton(enabled=canWrite&&state?.startsWith("off|")==true,onClick={confirmation="on"}){Text("On")}
            OutlinedButton(enabled=canWrite&&state?.startsWith("on|")==true,onClick={confirmation="off"}){Text("Off")}
        }
        Row(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            for(n in listOf(30,60,120))FilterChip(selected=duration==n,enabled=canWrite,onClick={duration=n},label={Text("$n min")})
        }
        OutlinedButton(enabled=canWrite&&state?.startsWith("on|")==true,onClick={confirmation="temporary"}){Text("Temporarily disable notifications")}
        Text("Timed restore is best-effort; Android scheduling or loss of Shizuku can delay it. Manual Undo remains available.",style=MaterialTheme.typography.bodySmall)
        record?.let{r->
            Text("Recovery: ${r.before.substringBefore('|')} → ${r.after.substringBefore('|')} · ${r.phase}")
            if(r.expiresElapsed!=null)Text("Timed recovery record; restore requires matching identity and flags.")
            OutlinedButton(enabled=!busy&&eligible&&shizukuReady&&r.matches(app),onClick={confirmation="undo"}){Text("Undo notification change")}
            TextButton(enabled=!busy,onClick={confirmation="forget"}){Text("Discard notification undo record")}
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirmation?.let{kind->
        val original=state
        AlertDialog(onDismissRequest={confirmation=null},title={Text(when(kind){"undo"->"Restore saved notification grant?";"forget"->"Discard notification recovery evidence?";else->"Change notification permission?"})},
            text={Text(when(kind){
                "undo"->"Restore only if the installed identity, grant and flags match the saved evidence."
                "forget"->"Discard the saved local record; Android settings will not change."
                "temporary"->"Disable the notification grant for ${app.label} for about $duration minutes, then attempt to restore the exact grant and flags. Messages may be missed; Android scheduling or Shizuku loss may delay restoration."
                else->"${app.label}: ${original?.substringBefore('|')} → $kind. The original grant and flags will be saved. Revoking may restart the target app or interrupt notifications. Channels and DND remain separate."
            })},
            confirmButton={TextButton(onClick={
                confirmation=null
                work{
                    message=when(kind){
                        "undo"->store.undo(app)
                        "forget"->{store.forget(app);"Recovery evidence discarded"}
                        "temporary"->if(original!=null)store.change(app,original,false,duration).message else "Read the state first"
                        else->if(original!=null)store.change(app,original,kind=="on").message else "Read the state first"
                    }
                    reload();state=if(eligible&&shizukuReady)store.current(app) else null
                }
            }){Text("Confirm")}},
            dismissButton={TextButton(onClick={confirmation=null}){Text("Cancel")}})
    }
}
