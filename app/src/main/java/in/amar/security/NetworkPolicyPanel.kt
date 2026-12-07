package `in`.amar.security

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable internal fun NetworkPolicyPanel(app:AppEntry,ready:Boolean){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(false)}
    var report by remember{mutableStateOf<String?>(null)}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(ready,app.lastUpdated){report=null}
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("Metered network policy",style=MaterialTheme.typography.titleMedium)
        Text("Reads Android's reported Data Saver and UID allow/deny lists. List membership is not full effective policy or Wi-Fi/mobile firewall state. No direct policy writes enabled.",style=MaterialTheme.typography.bodySmall)
        if(!ready)Text("Authorize ADB Shizuku to read supported policy evidence.")
        OutlinedButton(enabled=ready&&!busy&&app.signatureSha256!=null,onClick={
            val signature=app.signatureSha256 ?: return@OutlinedButton
            scope.launch{
                busy=true;report=null
                try{
                    report=withBackgroundService(context){it.readNetworkPolicy(app.packageName,app.uid,signature,app.lastUpdated)}
                        ?: "Policy unavailable, protected or unsupported"
                }finally{busy=false}
            }
        }){Text("Read actual policy")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        report?.let{Text(it)}
        TextButton(onClick={runCatching{context.startActivity(Intent(Settings.ACTION_DATA_USAGE_SETTINGS))}.onFailure{message="Data Saver settings unavailable"}}){Text("Android Data Saver settings")}
        TextButton(onClick={runCatching{context.startActivity(Intent(Settings.ACTION_IGNORE_BACKGROUND_DATA_RESTRICTIONS_SETTINGS,android.net.Uri.fromParts("package",app.packageName,null)))}.onFailure{message="Per-app data settings unavailable"}}){Text("Review per-app metered data exemption")}
        if(message.isNotEmpty())Text(message)
    }
}
