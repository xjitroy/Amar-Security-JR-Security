package `in`.amar.security

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@Composable
internal fun SnapshotPanel() {
    val context=LocalContext.current
    val store=remember(context){SnapshotStore(context)}
    val scope=rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Checking snapshot…") }
    var saved by remember { mutableStateOf(false) }
    var diff by remember { mutableStateOf<JSONObject?>(null) }
    var confirm by remember { mutableStateOf<String?>(null) }
    fun showSaved(raw:String?) {
        saved=raw!=null
        status=if(raw==null) "No saved snapshot" else {
            val obj=JSONObject(raw)
            val time=java.text.DateFormat.getDateTimeInstance().format(java.util.Date(obj.getLong("captured")))
            "Saved: $time · ${obj.getJSONArray("apps").length()} visible packages"
        }
    }
    fun runAction(work:suspend ()->Unit) {
        if(busy) return
        busy=true
        scope.launch {
            try { work() }
            catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){status="Operation failed or evidence unavailable"}
            finally {busy=false}
        }
    }
    LaunchedEffect(store) {
        busy=true
        try {showSaved(withContext(Dispatchers.IO){store.read()})}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){status="Saved snapshot unreadable";saved=true}
        finally {busy=false}
    }
    val export=rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if(uri!=null) runAction {
            withContext(Dispatchers.IO){store.export(uri)}
            status="Snapshot exported to selected document"
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)) {
        Text("Time Machine",style=MaterialTheme.typography.titleLarge)
        Text("Save a local inventory and compare verified configuration fields. Only one snapshot is retained. No automatic system restore.")
        Text(status,style=MaterialTheme.typography.bodyMedium)
        if(busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        Button(enabled=!busy,onClick={confirm="Save"}) { Text(if(saved) "Replace snapshot" else "Capture snapshot") }
        OutlinedButton(enabled=saved&&!busy,onClick={
            runAction {
                val result=withContext(Dispatchers.IO){
                    val old=store.read() ?: error("No snapshot")
                    val fresh=store.capture()
                    NativeCore.compareSnapshots(old,fresh) ?: error("Comparison unavailable")
                }
                diff=JSONObject(result)
                status="Comparison completed"
            }
        }) { Text("Compare current configuration") }
        OutlinedButton(enabled=saved&&!busy,onClick={confirm="Export"}) {Text("Export JSON")}
        TextButton(enabled=saved&&!busy,onClick={confirm="Delete"}) {Text("Delete saved snapshot")}
        diff?.let { d->
            Text("Newly visible: ${d.optInt("added")} · No longer visible: ${d.optInt("missing")} · Changed: ${d.optInt("changed")}")
            Text("Visibility changes do not necessarily mean installation or removal.",style=MaterialTheme.typography.bodySmall)
            val changes=d.optJSONArray("changes")
            val count=changes?.length() ?: 0
            for(i in 0 until minOf(count,40)) {
                val row=changes?.optJSONObject(i) ?: continue
                val fields=row.optJSONArray("fields")
                val labels=(0 until (fields?.length() ?: 0)).map { fields?.optString(it).orEmpty() }
                Text(row.optString("package")+": "+labels.joinToString(", "),style=MaterialTheme.typography.bodySmall)
            }
            if(count>40 || d.optBoolean("truncated")) Text("Preview limited; additional changes are included in the counts.")
        }
    }
    confirm?.let { action->
        AlertDialog(onDismissRequest={confirm=null},
            title={Text(when(action){"Save"->"Capture configuration?";"Delete"->"Delete snapshot?";else->"Export private inventory?"})},
            text={Text(when(action){"Save"->"Save visible package names, signing evidence and permissions locally. This replaces any earlier snapshot.";"Delete"->"Remove the local snapshot. No Android app settings will change.";else->"The JSON contains installed app identities and permission evidence. Only export to a trusted destination."})},
            confirmButton={TextButton(onClick={
                confirm=null
                when(action) {
                    "Save"->runAction {
                        val raw=withContext(Dispatchers.IO){store.capture().also{store.save(it)}}
                        diff=null;showSaved(raw)
                    }
                    "Delete"->runAction {withContext(Dispatchers.IO){store.delete()};diff=null;showSaved(null)}
                    "Export"->export.launch("amar-security-snapshot.json")
                }
            }){Text(action)}},
            dismissButton={TextButton(onClick={confirm=null}){Text("Cancel")}})
    }
}
