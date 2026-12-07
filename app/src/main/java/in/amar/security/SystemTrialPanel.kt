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

@Composable internal fun SystemTrialPanel(app:AppEntry,ready:Boolean){
    if(!app.system)return
    val c=LocalContext.current
    val store=remember(c){SystemTrialStore(c)}
    if(!store.debugEnabled())return
    val scope=rememberCoroutineScope()
    var record by remember{mutableStateOf<SystemTrialRecord?>(null)}
    var state by remember{mutableStateOf<String?>(null)}
    var approved by remember{mutableStateOf(false)}
    var known by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    var confirm by remember{mutableStateOf(false)}
    var removeConfirm by remember{mutableStateOf(false)}
    var typed by remember{mutableStateOf("")}
    val removal=remember(c){SystemRemovalTrial(c)}
    var removalRecord by remember{mutableStateOf<RemovalTrialRecord?>(null)}
    suspend fun refresh(){
        known=false
        record=store.record()
        removalRecord=removal.record()
        approved=withContext(Dispatchers.IO){SystemReviewStore(c).approved(app)}
        state=if(ready)store.current(app)else null
        known=true
    }
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){known=false;state=null;message="Evidence or operation unavailable; retain recovery"}
            finally{busy=false}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("System background qualification · debug only",style=MaterialTheme.typography.titleMedium)
        Text("Test on a disposable device or reviewed non-essential preinstalled package only. Not OEM battery mode. Updated-system packages are excluded. Restriction may disrupt dependent functions. Restore before other trials.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={work{refresh()}}){Text("Read qualification and recovery")}
        Text("Mode: "+(state ?: "Unavailable / not read"))
        record?.let{r->
            Text("Outstanding trial: "+r.pkg+" · "+r.phase)
            OutlinedButton(enabled=!busy&&ready&&r.matches(app),onClick={work{message=store.restore(app);refresh()}}){Text("Restore original default")}
        }
        OutlinedButton(enabled=ready&&!busy&&known&&approved&&record==null&&removalRecord==null&&state=="default_allow",onClick={confirm=true}){Text("Run individual restriction trial")}
        OutlinedButton(enabled=ready&&!busy&&known&&approved&&record==null&&removalRecord==null&&state=="default_allow",onClick={typed="";removeConfirm=true}){Text("Run current-user removal trial")}
        removalRecord?.let{Text("Outstanding removal: "+it.pkg+" · recover in Recovery Center")}
        if(!approved)Text("Approve this exact package in System App Review, then refresh.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message)
    }
    if(removeConfirm)AlertDialog(onDismissRequest={removeConfirm=false},title={Text("Remove selected preinstall for primary user?")},
        text={Column{Text("Debug qualification only. Use a disposable test device. Android may remove settings or private data despite the keep-data request. The original system APK is not deleted. Type the exact package name; restore from Recovery Center before another trial.")
            OutlinedTextField(value=typed,onValueChange={typed=it},singleLine=true,label={Text(app.packageName)})}},
        confirmButton={TextButton(enabled=typed==app.packageName,onClick={removeConfirm=false;work{message=removal.remove(app);refresh()}}){Text("Confirm removal trial")}},dismissButton={TextButton(onClick={removeConfirm=false}){Text("Cancel")}})
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text("Run system-app qualification trial?")},
        text={Text(app.packageName+" · Save the original default state, then attempt AOSP background restriction. Test dependent functions and restore manually. This is not a verified production control.")},
        confirmButton={TextButton(onClick={confirm=false;work{message=store.restrict(app);refresh()}}){Text("Confirm trial")}},
        dismissButton={TextButton(onClick={confirm=false}){Text("Cancel")}})
}
