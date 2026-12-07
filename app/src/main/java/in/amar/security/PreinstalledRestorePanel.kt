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

@Composable internal fun PreinstalledRestorePanel(ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var rows by remember{mutableStateOf<List<RetainedPackage>?>(null)}
    var query by remember{mutableStateOf("")}
    var checked by remember{mutableStateOf<RetainedPackage?>(null)}
    var eligible by remember{mutableStateOf(false)}
    var confirmation by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){eligible=false;message="Package or restoration evidence unavailable"}
            finally{busy=false}
        }
    }
    suspend fun refresh(){
        checked=null;eligible=false
        rows=withContext(Dispatchers.IO){retainedPackages(c)}
    }
    Column(verticalArrangement=Arrangement.spacedBy(7.dp)){
        Text("Restore retained preinstalled apps",style=MaterialTheme.typography.titleLarge)
        Text("Shows system packages visible to Android but not installed for the primary user. Does not retrieve deleted private data or download APKs. Only narrow nonprivileged, non-updated, individually reviewed packages are eligible. Android policy may refuse restoration.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={work{refresh();message="Visible retained package inventory read"}}){Text("Scan retained packages")}
        OutlinedTextField(value=query,onValueChange={query=it},singleLine=true,label={Text("Find retained package")})
        rows?.let{list->
            val visible=list.filter{it.pkg.contains(query,true)||it.label.contains(query,true)}
            Text("${visible.size} matching visible packages · showing up to 50")
            for(r in visible.take(50)){
                HorizontalDivider()
                Text(r.label,style=MaterialTheme.typography.titleSmall)
                Text(r.pkg,style=MaterialTheme.typography.bodySmall)
                OutlinedButton(enabled=!busy&&r.signature!=null,onClick={work{
                    checked=r
                    eligible=withContext(Dispatchers.IO){r.signature?.let{canRestoreRetained(c,r.pkg,r.uid,it,r.updated,r.version)}==true}
                    message=if(eligible)"Local eligibility checks passed; privileged service rechecks before writing."else "Protected, updated, shared UID, missing identity, policy or dependency evidence."
                }}){Text("Review eligibility")}
                if(checked==r){
                    Text(if(eligible)"Candidate for restore"else "Not eligible")
                    OutlinedButton(enabled=ready&&!busy&&eligible,onClick={confirmation=true}){Text("Restore for this user")}
                }
            }
        }
        if(!ready)Text("ADB Shizuku authorization required for restoration.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message)
    }
    if(confirmation)AlertDialog(onDismissRequest={confirmation=false},title={Text("Restore selected preinstalled app?")},
        text={Text("Restore "+(checked?.pkg ?: "")+" for primary user only using the retained system package. No private data recovery is promised. This operation can change app availability and behavior.")},
        confirmButton={TextButton(onClick={
            confirmation=false
            val r=checked ?: return@TextButton
            work{
                val sig=r.signature ?: return@work
                val outcome=withBackgroundService(c){it.restoreRetained(r.pkg,r.uid,sig,r.updated,r.version)}
                val installed=withContext(Dispatchers.IO){retainedIdentity(c,r.pkg,r.uid,sig,r.updated,r.version)}
                message=when{
                    outcome=="VERIFIED"&&installed==true->"Installed identity and current-user installed flag verified."
                    outcome=="REJECTED"->"Rejected by privileged target checks."
                    installed==false&&outcome=="UNCHANGED"->"Package remains uninstalled."
                    else->"Restoration result uncertain; scan again before retrying."
                }
                refresh()
            }
        }){Text("Confirm restore")}},dismissButton={TextButton(onClick={confirmation=false}){Text("Cancel")}})
}
