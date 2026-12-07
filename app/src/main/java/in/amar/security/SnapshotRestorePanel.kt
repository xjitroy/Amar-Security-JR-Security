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
import org.json.JSONObject

private data class RestoreCandidate(val app:AppEntry,val field:String,val recordKey:String,val description:String)
@Composable internal fun SnapshotRestorePanel(ready:Boolean){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val snapshots=remember(c){SnapshotStore(c)}
    val freezes=remember(c){FreezeStore(c)}
    val notifications=remember(c){NotificationChangeStore(c)}
    var rows by remember{mutableStateOf<List<RestoreCandidate>>(emptyList())}
    var selected by remember{mutableStateOf<RestoreCandidate?>(null)}
    var source by remember{mutableStateOf<String?>(null)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action()}catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){message="Snapshot recovery evidence unavailable";rows=emptyList()}
            finally{busy=false}
        }
    }
    suspend fun preview(){
        rows=emptyList();source=null
        val raw=withContext(Dispatchers.IO){snapshots.read()} ?: run{message="Capture a snapshot first";return}
        val snapshot=JSONObject(raw)
        val captured=snapshot.getLong("captured")
        val saved=snapshot.getJSONArray("apps")
        val apps=withContext(Dispatchers.IO){inventory(c).associateBy{it.packageName}}
        val candidates=mutableListOf<RestoreCandidate>()
        for(i in 0 until saved.length()){
            val old=saved.getJSONObject(i)
            val app=apps[old.getString("package")] ?: continue
            if(app.system||app.signatureSha256==null||old.isNull("signature")||old.getString("signature")!=app.signatureSha256||
                old.getInt("uid")!=app.uid||old.getLong("updated")!=app.lastUpdated)continue
            val freeze=freezes.record(app)
            if(freeze!=null&&freeze.matches(app)&&freeze.phase=="VERIFIED"&&old.getBoolean("enabled")&&!app.enabled){
                candidates.add(RestoreCandidate(app,"freeze",freeze.json().toString(),"Restore saved enabled state"))
            }
            val note=notifications.read(app)
            if(note!=null&&note.matches(app)&&note.phase=="VERIFIED"&&note.created>=captured){
                val granted=old.getJSONArray("granted")
                val wasGranted=(0 until granted.length()).any{granted.getString(it)=="android.permission.POST_NOTIFICATIONS"}
                val expected=note.before.startsWith("on|")
                val current=app.granted.contains("android.permission.POST_NOTIFICATIONS")
                if(wasGranted==expected&&current!=expected)candidates.add(RestoreCandidate(app,"notification",note.json().toString(),"Restore saved notification grant and flags"))
            }
        }
        rows=candidates.take(100)
        source=raw
        message="${candidates.size} matching recovery candidates; up to 100 shown. Other snapshot differences are read-only."
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Restore supported snapshot fields",style=MaterialTheme.typography.titleMedium)
        Text("Only changes recorded by Amar Security with matching installed identity and exact recovery journal are eligible. No guessed enabled setting, arbitrary permission restore or data recovery.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=ready&&!busy,onClick={work{preview()}}){Text("Preview recoverable changes")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        for(row in rows){
            HorizontalDivider()
            Text(row.app.label)
            OutlinedButton(enabled=ready&&!busy,onClick={selected=row}){Text(row.description)}
        }
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    selected?.let{row->
        AlertDialog(onDismissRequest={selected=null},title={Text("Restore recorded field?")},text={Text(row.app.packageName+" · "+row.description+". The original state must still match the recovery evidence. Other fields stay unchanged.")},
            confirmButton={TextButton(onClick={
                selected=null
                work{
                    if(withContext(Dispatchers.IO){snapshots.read()}!=source){message="Snapshot changed; preview again";rows=emptyList();return@work}
                    val result=if(row.field=="freeze"){
                        if(freezes.record(row.app)?.json()?.toString()!=row.recordKey)"Recovery record changed; preview again" else freezes.undo(row.app)
                    }else{
                        if(notifications.read(row.app)?.json()?.toString()!=row.recordKey)"Recovery record changed; preview again" else notifications.undo(row.app)
                    }
                    rows=emptyList();message=result
                }
            }){Text("Restore selected field")}},dismissButton={TextButton(onClick={selected=null}){Text("Cancel")}})
    }
}
