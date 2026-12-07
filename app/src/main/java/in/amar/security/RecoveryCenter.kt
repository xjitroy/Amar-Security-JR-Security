package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun RecoveryCenter(onOpen:(AppEntry)->Unit,onBack:()->Unit){
    val context=LocalContext.current
    val store=remember(context){BackgroundChangeStore(context)}
    var revision by remember{mutableIntStateOf(0)}
    var listing by remember{mutableStateOf<RecoveryListing?>(null)}
    var apps by remember{mutableStateOf<Map<String,AppEntry>>(emptyMap())}
    var busy by remember{mutableStateOf(true)}
    var error by remember{mutableStateOf(false)}
    LaunchedEffect(revision){
        busy=true;error=false
        try{
            listing=store.listRecovery()
            apps=withContext(Dispatchers.IO){inventory(context).associateBy{it.packageName}}
        }catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){error=true}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text("Background recovery center",style=MaterialTheme.typography.titleLarge)
        Text("Saved before-change records survive process restarts. Only matching installed identities can use individual Undo. Records represent observed AOSP modes, not a full Android or OEM configuration backup.")
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            TextButton(onClick=onBack){Text("Back")}
            OutlinedButton(enabled=!busy,onClick={revision++}){Text("Refresh")}
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(error)Text("Recovery evidence unavailable; no records modified.")
        listing?.let{data->
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            for(record in data.records){
                val app=apps[record.pkg]
                ElevatedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                        Text(app?.label ?: record.pkg,style=MaterialTheme.typography.titleSmall)
                        Text(record.pkg,style=MaterialTheme.typography.bodySmall)
                        Text("${record.before} → ${record.after} · ${record.phase}")
                        Text(if(app!=null&&record.matches(app))"Installed identity matches" else "Missing or changed identity; no automatic restore")
                        OutlinedButton(enabled=!busy&&!error&&app!=null&&record.matches(app),onClick={app?.let(onOpen)}){
                            Text("Open recovery controls")
                        }
                    }
                }
            }
        }
    }
}
