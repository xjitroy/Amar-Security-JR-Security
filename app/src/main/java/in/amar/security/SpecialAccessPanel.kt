package `in`.amar.security

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable internal fun SpecialAccessPanel(app:AppEntry,ready:Boolean){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var results by remember{mutableStateOf<List<Pair<String,String>>>(emptyList())}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(ready,app.lastUpdated){results=emptyList()}
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Sensor, picture-in-picture & clipboard evidence",style=MaterialTheme.typography.titleMedium)
        Text("Read only: Android AppOps modes are not proof of actual sensor access, recent recording or active picture-in-picture. Clipboard modes do not prove access to copied text. No clipboard content or clipboard history is read. Unsupported modes stay unavailable.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=ready&&!busy&&app.signatureSha256!=null,onClick={
            val sig=app.signatureSha256 ?: return@OutlinedButton
            busy=true
            scope.launch{
                try{
                    results=withBackgroundService(context){service->
                        listOf("Camera","Microphone","Picture-in-picture","Clipboard read mode","Clipboard write mode").mapIndexed{i,label->
                            label to (service.readSpecialAccess(app.packageName,app.uid,sig,app.lastUpdated,i) ?: "Unavailable")
                        }
                    } ?: emptyList()
                    message=if(results.isEmpty())"Shizuku evidence unavailable" else ""
                }finally{busy=false}
            }
        }){Text("Read AppOps modes")}
        if(!ready)Text("Authorize ADB Shizuku for readback.")
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        for((label,value) in results){Text(label,style=MaterialTheme.typography.labelLarge);Text(value,style=MaterialTheme.typography.bodySmall)}
        TextButton(onClick={
            runCatching{context.startActivity(Intent("android.settings.PICTURE_IN_PICTURE_SETTINGS",Uri.fromParts("package",app.packageName,null)))}
                .onFailure{message="Picture-in-picture settings unavailable; use app settings"}
        }){Text("Review picture-in-picture settings")}
        if(message.isNotBlank())Text(message)
    }
}
