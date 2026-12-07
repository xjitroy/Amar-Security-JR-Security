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
internal fun RecoveryCenter(onOpen:(AppEntry)->Unit,onBack:()->Unit){
    val context=LocalContext.current
    val store=remember(context){BackgroundChangeStore(context)}
    val freezeStore=remember(context){FreezeStore(context)}
    val notificationStore=remember(context){NotificationChangeStore(context)}
    val standbyStore=remember(context){StandbyStore(context)}
    val sensorStore=remember(context){SensorPermissionStore(context)}
    var sensorRecords by remember{mutableStateOf<SensorPermissionStore.Listing?>(null)}
    var standbyRecords by remember{mutableStateOf<StandbyStore.Listing?>(null)}
    var notificationRecords by remember{mutableStateOf<NotificationChangeStore.Listing?>(null)}
    val scope=rememberCoroutineScope()
    var freezes by remember{mutableStateOf<FreezeStore.Listing?>(null)}
    var usage by remember{mutableStateOf<UsageEvidence?>(null)}
    var recoveryMessage by remember{mutableStateOf("")}
    var revision by remember{mutableIntStateOf(0)}
    var listing by remember{mutableStateOf<RecoveryListing?>(null)}
    var apps by remember{mutableStateOf<Map<String,AppEntry>>(emptyMap())}
    var busy by remember{mutableStateOf(true)}
    var error by remember{mutableStateOf(false)}
    LaunchedEffect(revision){
        busy=true;error=false
        try{
            listing=store.listRecovery()
            freezes=freezeStore.listRecovery()
            notificationRecords=notificationStore.listRecovery()
            standbyRecords=standbyStore.listRecovery()
            sensorRecords=sensorStore.listRecovery()
            usage=withContext(Dispatchers.IO){readUsageEvidence(context)}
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
        freezes?.let{data->
            Text("Freeze recovery",style=MaterialTheme.typography.titleMedium)
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            OutlinedButton(enabled=!busy,onClick={
                busy=true
                scope.launch{
                    try{val n=freezeStore.reconcileExpired();recoveryMessage="$n expired records resolved. Other records remain if identity or Shizuku is unavailable."}
                    catch(e:kotlinx.coroutines.CancellationException){throw e}
                    catch(_:Exception){recoveryMessage="Expired recovery unavailable; records retained"}
                    finally{busy=false;revision++}
                }
            }){Text("Restore eligible expired freezes")}
            if(recoveryMessage.isNotBlank())Text(recoveryMessage,style=MaterialTheme.typography.bodySmall)
            for(r in data.records){
                val app=apps[r.pkg]
                ElevatedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(12.dp)){
                        Text(app?.label ?: r.pkg)
                        Text("Previous enabled state: ${r.original} · ${r.phase}")
                        Text(if(r.expiresElapsed!=null)"Timed recovery record" else "Manual recovery record")
                        OutlinedButton(enabled=!busy&&!error&&app!=null&&r.matches(app),onClick={app?.let(onOpen)}){Text("Open freeze recovery")}
                    }
                }
            }
        }
        notificationRecords?.let{data->
            Text("Notification recovery",style=MaterialTheme.typography.titleMedium)
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            OutlinedButton(enabled=!busy,onClick={
                busy=true
                scope.launch{
                    try{val n=notificationStore.reconcileExpired();recoveryMessage="$n expired notification records resolved."}
                    catch(e:kotlinx.coroutines.CancellationException){throw e}
                    catch(_:Exception){recoveryMessage="Notification recovery unavailable; records retained"}
                    finally{busy=false;revision++}
                }
            }){Text("Restore eligible expired notification changes")}
            if(recoveryMessage.isNotBlank())Text(recoveryMessage,style=MaterialTheme.typography.bodySmall)
            for(r in data.records){
                val app=apps[r.pkg]
                Text(app?.label ?: r.pkg)
                Text("${r.before.substringBefore('|')} → ${r.after.substringBefore('|')} · ${r.phase}"+if(r.expiresElapsed!=null)" · timed" else "")
                OutlinedButton(enabled=!busy&&!error&&app!=null&&r.matches(app),onClick={app?.let(onOpen)}){Text("Open notification recovery")}
            }
        }
        sensorRecords?.let{data->
            Text("Sensor permission recovery",style=MaterialTheme.typography.titleMedium)
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            for(r in data.records){
                val app=apps[r.pkg]
                Text((app?.label ?: r.pkg)+" · "+if(r.sensor==0)"Camera"else "Microphone")
                Text(r.phase)
                OutlinedButton(enabled=!busy&&!error&&app!=null&&r.matches(app),onClick={app?.let(onOpen)}){Text("Open sensor recovery")}
            }
        }
        standbyRecords?.let{data->
            Text("Standby recovery",style=MaterialTheme.typography.titleMedium)
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            for(r in data.records){
                val app=apps[r.pkg]
                Text(app?.label ?: r.pkg)
                Text("Previous numeric bucket ${r.before} · ${r.phase}")
                OutlinedButton(enabled=!busy&&!error&&app!=null&&r.matches(app),onClick={app?.let(onOpen)}){Text("Open standby recovery")}
            }
        }
        listing?.let{data->
            Text("${data.records.size} saved · ${data.unreadable} unreadable")
            for(record in data.records){
                val app=apps[record.pkg]
                ElevatedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                        Text(app?.label ?: record.pkg,style=MaterialTheme.typography.titleSmall)
                        Text(record.pkg,style=MaterialTheme.typography.bodySmall)
                        Text("${record.before} → ${record.after} · ${record.phase}")
                        if(app!=null&&record.matches(app)&&record.after=="ignore"&&usage?.lastUsedMs?.get(record.pkg)?.let{it>record.created&&it<=System.currentTimeMillis()}==true)Text("App use reported after restriction; consider reviewing Undo.",style=MaterialTheme.typography.bodySmall)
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
