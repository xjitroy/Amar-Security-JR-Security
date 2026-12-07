package `in`.amar.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class GrantEvidence(val label:String,val identityVerified:Boolean)

@Suppress("DEPRECATION")
private fun notificationGrant(context:Context, app:AppEntry):GrantEvidence=runCatching{
    val pm=context.packageManager
    val info=pm.getPackageInfo(app.packageName,PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES)
    if(info.applicationInfo?.uid!=app.uid || info.lastUpdateTime!=app.lastUpdated ||
        app.signatureSha256==null || signingDigest(info)!=app.signatureSha256)return@runCatching GrantEvidence("App identity changed or unavailable",false)
    val permission="android.permission.POST_NOTIFICATIONS"
    if(Build.VERSION.SDK_INT<33 || permission !in info.requestedPermissions.orEmpty())
        return@runCatching GrantEvidence("Runtime grant not applicable",true)
    GrantEvidence(if(pm.checkPermission(permission,app.packageName)==PackageManager.PERMISSION_GRANTED)
        "Runtime permission granted" else "Runtime permission not granted",true)
}.getOrDefault(GrantEvidence("Unavailable",false))

@Composable
internal fun NotificationReviewPanel(targets:List<AppEntry>,onBack:()->Unit){
    val context=LocalContext.current
    var index by remember {mutableIntStateOf(0)}
    var revision by remember {mutableIntStateOf(0)}
    var before by remember {mutableStateOf<Map<String,String>>(emptyMap())}
    var after by remember {mutableStateOf<Map<String,String>>(emptyMap())}
    var identityVerified by remember {mutableStateOf(false)}
    var busy by remember {mutableStateOf(true)}
    var message by remember {mutableStateOf("")}
    val app=targets.getOrNull(index)
    val launch=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        revision++
    }
    LaunchedEffect(index,revision){
        busy=true;identityVerified=false
        try {
            if(app!=null){
                val actual=withContext(Dispatchers.IO){notificationGrant(context,app)}
                if(app.packageName !in before)before=before+(app.packageName to actual.label)
                after=after+(app.packageName to actual.label)
                identityVerified=actual.identityVerified
            }
        }finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text("Notification settings review",style=MaterialTheme.typography.titleLarge)
        Text("Review each selected app through Android's own notification settings. The runtime grant is re-read after returning; it does not describe every notification channel or exemption.")
        TextButton(onClick=onBack){Text("Back")}
        if(app==null){Text("No selected apps");return@Column}
        Text("App ${index+1} of ${targets.size}")
        Text(app.label,style=MaterialTheme.typography.titleMedium)
        Text(app.packageName,style=MaterialTheme.typography.bodySmall)
        Text("First read: ${before[app.packageName] ?: "Checking"}")
        Text("Latest read: ${after[app.packageName] ?: "Checking"}")
        Button(enabled=!busy&&identityVerified,onClick={
            runCatching{
                launch.launch(android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,app.packageName))
            }.onFailure{message="Notification settings unavailable"}
        }){Text("Open Android notification settings")}
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Refresh actual grant")}
        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
            OutlinedButton(enabled=index>0&&!busy,onClick={index--}){Text("Previous")}
            Button(enabled=index<targets.lastIndex&&!busy,onClick={index++}){Text("Next")}
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        Text("Reviewed ${after.size} of ${targets.size}")
        if(message.isNotBlank())Text(message)
    }
}
