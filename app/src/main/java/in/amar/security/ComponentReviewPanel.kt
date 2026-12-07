package `in`.amar.security

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class ComponentState(val component:ComponentEvidence,val setting:Int?)
@Suppress("DEPRECATION")
private fun componentStates(c:Context,app:AppEntry):List<ComponentState>?=runCatching{
    val pm=c.packageManager
    fun matches():Boolean{
        val p=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        return currentUser(app.uid)&&app.signatureSha256!=null&&p.applicationInfo?.uid==app.uid&&
            p.lastUpdateTime==app.lastUpdated&&signingDigest(p)==app.signatureSha256
    }
    if(!matches())return@runCatching null
    val components=inspectApp(c,app.packageName).components ?: return@runCatching null
    val rows=components.take(1000).map{row->
        ComponentState(row,runCatching{pm.getComponentEnabledSetting(ComponentName(app.packageName,row.name))}.getOrNull())
    }
    if(!matches())null else rows
}.getOrNull()

@OptIn(ExperimentalLayoutApi::class)
@Composable internal fun ComponentReviewPanel(app:AppEntry){
    val c=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var busy by remember{mutableStateOf(false)}
    var data by remember{mutableStateOf<List<ComponentState>?>(null)}
    var filter by remember{mutableStateOf("Activity")}
    LaunchedEffect(revision){
        if(revision==0)return@LaunchedEffect
        busy=true;data=null
        try{data=withContext(Dispatchers.IO){componentStates(c,app)}}finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Component state review",style=MaterialTheme.typography.titleMedium)
        Text("Actual enabled-setting readback where Android permits it. Manifest enabled and explicit override are different. Direct component mutation is not yet supported; disabling components can break dependencies.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Read component states")}
        FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)){
            for(kind in listOf("Activity","Service","Receiver","Provider"))FilterChip(selected=filter==kind,onClick={filter=kind},label={Text(kind)})
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(revision>0&&!busy&&data==null)Text("Component evidence unavailable")
        data?.let{rows->
            val visible=rows.filter{it.component.kind==filter}
            Text("${visible.size} matching visible components · up to 1000 scanned")
            for(row in visible.take(100)){
                Text(row.component.name,style=MaterialTheme.typography.bodySmall)
                val state=when(row.setting){0->"Default";1->"Explicit enabled";2->"Explicit disabled";3->"Disabled by user";4->"Disabled until used";else->"Unavailable"}
                Text("Setting: $state · manifest enabled: ${row.component.enabled} · exported: ${row.component.exported}",style=MaterialTheme.typography.labelSmall)
            }
            if(visible.size>100)Text("Preview limited to 100 components.")
        }
    }
}
