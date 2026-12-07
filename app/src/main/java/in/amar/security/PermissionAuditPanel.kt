package `in`.amar.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.net.Uri
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class PermissionRow(val name:String,val group:String,val protection:String,val granted:Boolean)
private data class AccessEvidence(val rows:List<PermissionRow>,val accessibility:Boolean?,val admin:Boolean?,val listener:Boolean?,val declaredSpecial:List<String>,val indicators:String?)
@Suppress("DEPRECATION")
private fun scanPermissions(context:Context,app:AppEntry):AccessEvidence?=runCatching{
    val pm=context.packageManager
    val p=pm.getPackageInfo(app.packageName,PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES)
    if(!currentUser(app.uid)||app.signatureSha256==null||p.applicationInfo?.uid!=app.uid||
        p.lastUpdateTime!=app.lastUpdated||signingDigest(p)!=app.signatureSha256)return@runCatching null
    val rows=p.requestedPermissions.orEmpty().distinct().map{name->
        val permission=runCatching{pm.getPermissionInfo(name,0)}.getOrNull()
        val kind=when(permission?.protection){
            PermissionInfo.PROTECTION_DANGEROUS->"Dangerous / runtime"
            PermissionInfo.PROTECTION_NORMAL->"Normal"
            PermissionInfo.PROTECTION_SIGNATURE->"Signature"
            else->"Other or unknown"
        }
        PermissionRow(name,permission?.group ?: "Unspecified",kind,pm.checkPermission(name,app.packageName)==PackageManager.PERMISSION_GRANTED)
    }.sortedWith(compareBy<PermissionRow>{it.group}.thenBy{it.name})
    val accessibility=runCatching{
        context.getSystemService(AccessibilityManager::class.java)
            ?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            ?.any{it.resolveInfo.serviceInfo.packageName==app.packageName}
    }.getOrNull()
    val admin=runCatching{
        val manager=context.getSystemService(DevicePolicyManager::class.java) ?: return@runCatching null
        manager.activeAdmins.orEmpty().any{it.packageName==app.packageName}
    }.getOrNull()
    val listener=runCatching{
        // Public AndroidX API returns packages with enabled notification listeners.
        androidx.core.app.NotificationManagerCompat.getEnabledListenerPackages(context).contains(app.packageName)
    }.getOrNull()
    val special=rows.filter{it.name in setOf("android.permission.SYSTEM_ALERT_WINDOW","android.permission.PACKAGE_USAGE_STATS",
        "android.permission.REQUEST_INSTALL_PACKAGES","android.permission.SCHEDULE_EXACT_ALARM","android.permission.USE_EXACT_ALARM",
        "android.permission.MANAGE_EXTERNAL_STORAGE","android.permission.WRITE_SETTINGS")}
        .map{it.name}
    val fresh=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
    if(fresh.applicationInfo?.uid!=app.uid||fresh.lastUpdateTime!=app.lastUpdated||signingDigest(fresh)!=app.signatureSha256)return@runCatching null
    val indicators=NativeCore.reviewPrivacy(rows.filter{it.granted&&it.protection=="Dangerous / runtime"}.map{it.name},accessibility==true,admin==true,listener==true)
    AccessEvidence(rows,accessibility,admin,listener,special,indicators)
}.getOrNull()

@Composable
internal fun PermissionAuditPanel(app:AppEntry){
    val context=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var result by remember{mutableStateOf<AccessEvidence?>(null)}
    var busy by remember{mutableStateOf(false)}
    var dangerousOnly by remember{mutableStateOf(true)}
    var message by remember{mutableStateOf("")}
    LaunchedEffect(revision){
        if(revision==0)return@LaunchedEffect
        busy=true;result=null
        try{result=withContext(Dispatchers.IO){scanPermissions(context,app)}}
        finally{busy=false}
    }
    fun open(action:String,packageUri:Boolean=false){
        runCatching{
            val i=Intent(action)
            if(packageUri)i.data=Uri.fromParts("package",app.packageName,null)
            context.startActivity(i)
        }.onFailure{message="Settings unavailable on this device"}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("Permission & special access audit",style=MaterialTheme.typography.titleMedium)
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Read current evidence")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(revision>0&&!busy&&result==null)Text("Evidence unavailable or app identity changed.")
        result?.let{r->
            fun status(v:Boolean?)=when(v){true->"Detected";false->"Not detected";null->"Unavailable"}
            Text("Enabled accessibility service: "+status(r.accessibility))
            Text("Active device admin: "+status(r.admin))
            Text("Enabled notification listener: "+status(r.listener))
            Text("Granted dangerous permissions: "+r.rows.count{it.granted&&it.protection=="Dangerous / runtime"})
            Text("Privacy review indicators",style=MaterialTheme.typography.titleSmall)
            Text(r.indicators?.takeIf{it.isNotBlank()} ?: if(r.indicators==null)"Native review unavailable" else "No configured combination detected in visible evidence",style=MaterialTheme.typography.bodySmall)
            Text("Indicators are not spyware detection; unknown roles and unavailable evidence are not proof of safety.",style=MaterialTheme.typography.bodySmall)
            FilterChip(selected=dangerousOnly,onClick={dangerousOnly=!dangerousOnly},label={Text(if(dangerousOnly)"Runtime only" else "All declared permissions")})
            val visible=r.rows.filter{!dangerousOnly||it.protection=="Dangerous / runtime"}
            for(row in visible.take(100)){
                Text(row.name+" · "+if(row.granted)"Granted" else "Not granted",style=MaterialTheme.typography.bodySmall)
                Text(row.group+" · "+row.protection,style=MaterialTheme.typography.labelSmall)
            }
            if(visible.size>100)Text("Preview capped at 100. Full declarations appear in app details.")
            if(r.declaredSpecial.isNotEmpty())Text("Special access declarations (not actual authorization): "+r.declaredSpecial.joinToString(", "),style=MaterialTheme.typography.bodySmall)
        }
        TextButton(onClick={open(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,true)}){Text("App permissions settings")}
        TextButton(onClick={open(Settings.ACTION_ACCESSIBILITY_SETTINGS)}){Text("Accessibility settings")}
        TextButton(onClick={open(Settings.ACTION_SECURITY_SETTINGS)}){Text("Device security settings")}
        TextButton(onClick={open(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)}){Text("Notification listener settings")}
        TextButton(onClick={open(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)}){Text("Overlay settings")}
        TextButton(onClick={open(Settings.ACTION_USAGE_ACCESS_SETTINGS)}){Text("Usage Access settings")}
        Text("OEM auto-start",style=MaterialTheme.typography.titleSmall)
        Text("Manufacturer: "+android.os.Build.MANUFACTURER+". Auto-start is not a standard Android runtime permission. This app cannot currently verify or change the OEM auto-start state.",style=MaterialTheme.typography.bodySmall)
        if(android.os.Build.MANUFACTURER.equals("vivo",ignoreCase=true)||android.os.Build.MANUFACTURER.equals("iQOO",ignoreCase=true)){
            Text("On supported vivo software, review Settings → Apps → Special app access → Autostart. Menu names vary by build.",style=MaterialTheme.typography.bodySmall)
        }
        TextButton(onClick={open(Settings.ACTION_SETTINGS)}){Text("Open device settings for OEM review")}
        if(message.isNotEmpty())Text(message)
    }
}
