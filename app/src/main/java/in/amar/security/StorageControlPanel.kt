package `in`.amar.security

import android.text.format.Formatter
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun StorageControlPanel(app:AppEntry,ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var eligible by remember{mutableStateOf(false)}
    var cacheSupported by remember{mutableStateOf(false)}
    var before by remember{mutableStateOf<AppInspection?>(null)}
    var after by remember{mutableStateOf<AppInspection?>(null)}
    var message by remember{mutableStateOf("")}
    var confirm by remember{mutableStateOf<String?>(null)}
    var typed by remember{mutableStateOf("")}
    suspend fun inspect():AppInspection?=withContext(Dispatchers.IO){
        if(firewallEligible(c,app))inspectApp(c,app.packageName).takeIf{firewallEligible(c,app)}else null
    }
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){message="Operation or readback unavailable"}
            finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated,ready){eligible=false;cacheSupported=false;before=null;after=null}
    fun size(n:Long?)=n?.let{Formatter.formatFileSize(c,it)} ?: "Unavailable"
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Storage controls",style=MaterialTheme.typography.titleMedium)
        Text("Cache and private data are separate operations. Data removal is irreversible. Only explicitly selected eligible ordinary apps are supported; never run through automation.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=ready&&!busy,onClick={work{
            eligible=withContext(Dispatchers.IO){firewallEligible(c,app)}
            cacheSupported=eligible&&(withBackgroundService(c){it.cacheOnlySupported()}==true)
            before=inspect();after=null
            message=if(!eligible)"Protected or unavailable" else if(cacheSupported)"Cache-only command advertised by device" else "Direct cache-only command unavailable"
        }}){Text("Check storage capability")}
        before?.let{Text("Before: data "+size(it.storageDataBytes)+" · cache "+size(it.storageCacheBytes))}
        after?.let{Text("After: data "+size(it.storageDataBytes)+" · cache "+size(it.storageCacheBytes))}
        OutlinedButton(enabled=ready&&!busy&&eligible&&cacheSupported,onClick={confirm="cache"}){Text("Clear cache only")}
        OutlinedButton(enabled=ready&&!busy&&eligible,onClick={typed="";confirm="data"},colors=ButtonDefaults.outlinedButtonColors(contentColor=MaterialTheme.colorScheme.error)){Text("Clear app data")}
        TextButton(onClick={if(!openAppSettings(c,app,false))message="Android settings unavailable"}){Text("Open Android storage settings")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    confirm?.let{kind->
        val isData=kind=="data"
        AlertDialog(onDismissRequest={confirm=null},title={Text(if(isData)"Permanently clear app data?" else "Clear cache only?")},
            text={Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
                Text(if(isData)"This deletes local accounts, settings, files and other private app data for ${app.packageName}. It cannot be undone. Type the full package name to confirm."
                    else "Delete only cache for ${app.label}. If the device does not advertise cache-only support, no clear command will run. Cached downloads may be lost.")
                if(isData)OutlinedTextField(value=typed,onValueChange={typed=it},singleLine=true,label={Text("Package name")})
            }},
            confirmButton={TextButton(enabled=!isData||typed==app.packageName,onClick={
                confirm=null
                work{
                    eligible=withContext(Dispatchers.IO){firewallEligible(c,app)}
                    val sig=app.signatureSha256
                    if(!eligible||sig==null){message="Target identity or eligibility changed";return@work}
                    if(isData&&(BackgroundChangeStore(c).read(app)!=null||NotificationChangeStore(c).read(app)!=null||FreezeStore(c).record(app)!=null||StandbyStore(c).record(app)!=null||SensorPermissionStore(c).record(app)!=null)){
                        message="Resolve existing recovery records before deleting private data";return@work
                    }
                    before=inspect()
                    val outcome=withBackgroundService(c){it.clearSelectedStorage(app.packageName,app.uid,sig,app.lastUpdated,!isData)}
                    after=inspect()
                    message=when(outcome){
                        "OS_REPORTED_SUCCESS"->"Android reported success. Storage sizes may lag or regenerate; zero bytes is not guaranteed."
                        "UNSUPPORTED"->"Cache-only unsupported; no data-clear fallback was run."
                        "REJECTED"->"Protected or changed target; no operation"
                        else->"Outcome uncertain or unavailable. Refresh actual storage; do not retry blindly."
                    }
                }
            }){Text(if(isData)"Permanently clear data" else "Clear cache")}},
            dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
