package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun SensorPermissionPanel(app:AppEntry,ready:Boolean){
    val c=LocalContext.current
    val store=remember(c){SensorPermissionStore(c)}
    val scope=rememberCoroutineScope()
    var sensor by remember{mutableIntStateOf(0)}
    var duration by remember{mutableIntStateOf(30)}
    var state by remember{mutableStateOf<String?>(null)}
    var record by remember{mutableStateOf<SensorRecord?>(null)}
    var known by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    var confirmation by remember{mutableStateOf<String?>(null)}
    fun label(id:Int)=if(id==0)"Camera"else "Microphone"
    suspend fun reload(){
        known=false;record=store.record(app);known=true
        state=if(ready)store.current(app,sensor)else null
    }
    fun action(work:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{work()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){known=false;state=null;message="Permission or recovery evidence unavailable"}
            finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated,ready,sensor){
        busy=true;state=null
        try{known=false;record=store.record(app);known=true}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){known=false}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Temporary sensor permission",style=MaterialTheme.typography.titleMedium)
        Text("Suspends an existing eligible Camera or Microphone grant for a selected interval. No new grant is offered. Restoring the previously granted state requires unchanged flags and installed identity. Android may defer recovery or Shizuku may be unavailable. Use native settings if needed.",style=MaterialTheme.typography.bodySmall)
        FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            for(i in 0..1)FilterChip(selected=sensor==i,enabled=!busy,onClick={sensor=i;state=null},label={Text(label(i))})
        }
        Text("Verified grant: "+(state?.substringBefore('|') ?: "Not read"))
        OutlinedButton(enabled=ready&&!busy,onClick={action{reload();message=if(state==null)"Unsupported, fixed or unavailable permission"else "Grant and flags read"}}){Text("Read actual permission")}
        val canChange=ready&&!busy&&known&&record==null&&state?.startsWith("on|")==true
        FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            for(n in listOf(30,60,120))FilterChip(selected=duration==n,enabled=canChange,onClick={duration=n},label={Text("$n min")})
        }
        OutlinedButton(enabled=canChange,onClick={confirmation="suspend"}){Text("Suspend selected permission")}
        record?.let{r->
            Text("Recovery: "+label(r.sensor)+" · "+r.phase)
            OutlinedButton(enabled=ready&&!busy&&r.matches(app),onClick={confirmation="undo"}){Text("Restore previous grant")}
            TextButton(enabled=!busy,onClick={confirmation="forget"}){Text("Keep current state / discard record")}
        }
        TextButton(onClick={if(!openAppSettings(c,app,false))message="Native settings unavailable"}){Text("Open native app permissions")}
        if(!ready)Text("ADB Shizuku authorization required.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirmation?.let{kind->
        val before=state
        AlertDialog(onDismissRequest={confirmation=null},title={Text(when(kind){"suspend"->"Suspend permission?";"undo"->"Restore previous permission?";else->"Discard recovery record?"})},
            text={Text(when(kind){
                "suspend"->"${app.label}: suspend ${label(sensor)} for about $duration minutes. This may interrupt recording or app work. You authorize best-effort restoration of the same previously granted permission after expiry, only if its recorded state and flags still match. Timing is not guaranteed."
                "undo"->"Restore only the previously granted permission after verifying the recorded suspension and matching state."
                else->"Remove the local recovery record without modifying Android. Any suspended permission will remain as it is."
            })},
            confirmButton={TextButton(onClick={
                confirmation=null
                action{
                    message=when(kind){
                        "suspend"->if(before!=null)store.suspendGrant(app,sensor,before,duration)else "Read permission first"
                        "undo"->store.undo(app)
                        else->{store.forget(app);"Recovery discarded"}
                    }
                    reload()
                }
            }){Text("Confirm")}},dismissButton={TextButton(onClick={confirmation=null}){Text("Cancel")}})
    }
}
