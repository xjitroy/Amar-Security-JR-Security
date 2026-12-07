package `in`.amar.security

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Suppress("DEPRECATION")
private fun nativeOemReview(c:Context,app:AppEntry,details:Boolean):Intent?=runCatching{
    val pm=c.packageManager
    val info=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    if(!currentUser(app.uid)||app.signatureSha256==null||info.applicationInfo?.uid!=app.uid||
        info.lastUpdateTime!=app.lastUpdated||signingDigest(info)!=app.signatureSha256)return@runCatching null
    val request=if(details)Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
        else Intent(Settings.ACTION_SETTINGS)
    val activity=pm.resolveActivity(request,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo ?: return@runCatching null
    if(!activity.exported||activity.applicationInfo.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)==0)return@runCatching null
    request.setComponent(ComponentName(activity.packageName,activity.name))
}.getOrNull()

@Composable internal fun OemAccessPanel(app:AppEntry){
    val c=LocalContext.current
    var message by remember(app.packageName,app.lastUpdated){mutableStateOf("")}
    var busy by remember(app.packageName,app.lastUpdated){mutableStateOf(false)}
    val scope=rememberCoroutineScope()
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        message="Returned from device settings. OEM auto-start state cannot be independently verified."
    }
    fun open(details:Boolean){
        if(busy)return
        busy=true
        scope.launch {
            try {
                val intent=withContext(Dispatchers.IO){nativeOemReview(c,app,details)}
                if(intent==null){message="Matching app or trusted native settings handler unavailable";return@launch}
                runCatching{launcher.launch(intent)}.onFailure{message="Android settings unavailable"}
            } finally { busy=false }
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
        Text("OEM auto-start review",style=MaterialTheme.typography.titleSmall)
        Text(Build.MANUFACTURER+" "+Build.MODEL+" · Android API "+Build.VERSION.SDK_INT,style=MaterialTheme.typography.bodySmall)
        Text("Direct OEM read/write: unsupported on this build until a documented, qualified adapter exists. No startup permission is inferred from the AOSP background mode.",style=MaterialTheme.typography.bodySmall)
        if(Build.MANUFACTURER.equals("vivo",true)||Build.MANUFACTURER.equals("iQOO",true)){
            Text("On supported vivo software: Settings → Apps → Special app access → Autostart. Search for the selected package or app label. Menus vary by build.",style=MaterialTheme.typography.bodySmall)
        }
        Text(app.label+" · "+app.packageName,style=MaterialTheme.typography.bodySmall)
        TextButton(enabled=!busy,onClick={open(false)}){Text("Review in device settings")}
        TextButton(enabled=!busy,onClick={open(true)}){Text("Open selected app settings")}
        if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    }
}
