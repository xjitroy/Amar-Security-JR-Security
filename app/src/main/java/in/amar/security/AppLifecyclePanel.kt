package `in`.amar.security

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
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

@Composable internal fun AppLifecyclePanel(app:AppEntry){
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember{mutableStateOf(true)}
    var eligible by remember{mutableStateOf(false)}
    var confirm by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val uninstaller=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        scope.launch{
            busy=true
            try{
                val result=withContext(Dispatchers.IO){
                    try{
                        @Suppress("DEPRECATION")
                        val p=context.packageManager.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
                        if(p.applicationInfo?.uid==app.uid&&signingDigest(p)==app.signatureSha256)"Selected package remains visible"
                        else "Installed identity changed; refresh the app list"
                    }catch(_:PackageManager.NameNotFoundException){"Selected package no longer visible; refresh the app list"}
                    catch(_:Exception){"Removal status unavailable"}
                }
                message=result
                eligible=withContext(Dispatchers.IO){firewallEligible(context,app)}
            }finally{busy=false}
        }
    }
    LaunchedEffect(app.packageName,app.lastUpdated){
        eligible=withContext(Dispatchers.IO){firewallEligible(context,app)}
        busy=false
    }
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("App Manager",style=MaterialTheme.typography.titleMedium)
        Text("Manual removal uses Android's own confirmation. Protected/system/unknown targets are excluded. No silent uninstall or private app data restore.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy&&eligible,onClick={confirm=true}){Text("Request uninstall")}
        TextButton(onClick={if(!openAppSettings(context,app,false))message="App settings unavailable"}){Text("Open app storage / cache settings")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text("Request uninstall of "+app.label+"?")},
        text={Text("Android will ask for confirmation. Removing an app can delete its private data. APK export does not back up that data. Protected and system apps cannot be removed through this control.")},
        confirmButton={TextButton(onClick={
            confirm=false;busy=true
            scope.launch{
                try{
                    if(!withContext(Dispatchers.IO){firewallEligible(context,app)})message="App identity or eligibility changed"
                    else runCatching{
                        uninstaller.launch(Intent(Intent.ACTION_DELETE,Uri.fromParts("package",app.packageName,null)).putExtra(Intent.EXTRA_RETURN_RESULT,true))
                    }.onFailure{message="Android uninstall request unavailable"}
                }finally{busy=false}
            }
        }){Text("Continue to Android")}},
        dismissButton={TextButton(onClick={confirm=false}){Text("Cancel")}})
}
