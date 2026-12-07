package `in`.amar.security

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun trustedHandler(c:Context,a:ActivityInfo):Boolean =
    a.exported && a.enabled && a.applicationInfo.enabled &&
        a.applicationInfo.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)!=0 &&
        (a.permission.isNullOrEmpty() || c.checkSelfPermission(a.permission)==PackageManager.PERMISSION_GRANTED)

@Suppress("DEPRECATION")
private fun matchingTarget(c:Context,app:AppEntry):Boolean=runCatching{
    val info=c.packageManager.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    currentUser(app.uid)&&app.signatureSha256!=null&&info.applicationInfo?.uid==app.uid&&
        info.lastUpdateTime==app.lastUpdated&&signingDigest(info)==app.signatureSha256
}.getOrDefault(false)

@Suppress("DEPRECATION")
private fun reviewIntent(c:Context,app:AppEntry,details:Boolean):Pair<Intent,Boolean>?{
    if(!matchingTarget(c,app))return null
    val pm=c.packageManager
    if(!details){
        for(route in autostartRoutes(Build.MANUFACTURER,Build.BRAND)){
            val component=ComponentName(route.pkg,route.activity)
            val info=runCatching{pm.getActivityInfo(component,0)}.getOrNull() ?: continue
            if(info.packageName==route.pkg&&info.name==route.activity&&trustedHandler(c,info)){
                return Intent().setComponent(component) to true
            }
        }
    }
    return runCatching{
        val request=if(details)Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.packageName,null))
            else Intent(Settings.ACTION_SETTINGS)
        val a=pm.resolveActivity(request,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo ?: return@runCatching null
        if(!trustedHandler(c,a))return@runCatching null
        request.setComponent(ComponentName(a.packageName,a.name)) to false
    }.getOrNull()
}

@Composable internal fun OemAccessPanel(app:AppEntry){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    var message by remember(app.packageName,app.lastUpdated){mutableStateOf<Int?>(null)}
    var desired by remember(app.packageName,app.lastUpdated){mutableStateOf<Boolean?>(null)}
    var busy by remember(app.packageName,app.lastUpdated){mutableStateOf(false)}
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        message=R.string.oem_return
    }
    fun open(details:Boolean){
        busy=true
        scope.launch{
            try{
                val result=withContext(Dispatchers.IO){reviewIntent(c,app,details)}
                if(result==null){message=R.string.oem_unavailable;return@launch}
                // Candidate list routes may open a different screen on a new firmware.
                // No extras, simulated clicks, writes, or assumed setting state.
                val launched=runCatching{launcher.launch(result.first)}.isSuccess
                if(!launched && result.second){
                    val fallback=withContext(Dispatchers.IO){
                        if(!matchingTarget(c,app))null else runCatching{
                            val intent=Intent(Settings.ACTION_SETTINGS)
                            @Suppress("DEPRECATION")
                            val a=c.packageManager.resolveActivity(intent,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo
                            if(a!=null&&trustedHandler(c,a))intent.setComponent(ComponentName(a.packageName,a.name)) else null
                        }.getOrNull()
                    }
                    if(fallback==null||!runCatching{launcher.launch(fallback)}.isSuccess)message=R.string.oem_unavailable
                }else if(!launched)message=R.string.oem_unavailable
            }finally{busy=false}
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text(stringResource(R.string.oem_title),style=MaterialTheme.typography.titleSmall)
        Text(Build.MANUFACTURER+" "+Build.MODEL+" · Android API "+Build.VERSION.SDK_INT,style=MaterialTheme.typography.bodySmall)
        Text(app.label+" · "+app.packageName,style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.oem_unknown),style=MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.oem_direct_unavailable),style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={desired=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
            Text(stringResource(R.string.oem_enable_request))
        }
        OutlinedButton(enabled=!busy,onClick={desired=false},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
            Text(stringResource(R.string.oem_disable_request))
        }
        TextButton(enabled=!busy,onClick={open(true)},modifier=Modifier.heightIn(min=48.dp)){Text(stringResource(R.string.oem_app_settings))}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        message?.let{Text(stringResource(it),style=MaterialTheme.typography.bodySmall)}
    }
    desired?.let{enable->
        AlertDialog(onDismissRequest={desired=null},title={Text(stringResource(if(enable)R.string.oem_enable_request else R.string.oem_disable_request))},
            text={Text(stringResource(if(enable)R.string.oem_enable_instruction else R.string.oem_disable_instruction,app.label))},
            confirmButton={TextButton(onClick={desired=null;open(false)}){Text(stringResource(R.string.oem_open))}},
            dismissButton={TextButton(onClick={desired=null}){Text(stringResource(android.R.string.cancel))}})
    }
}
