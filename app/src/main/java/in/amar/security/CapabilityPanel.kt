package `in`.amar.security

import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.Process
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

private data class CapabilityRow(val title:String,val status:String,val detail:String)

private fun scanCapabilities(context:Context):List<CapabilityRow>{
    val state=ShizukuSetup.state(context)
    val shell=runCatching{
        state==ShizukuState.READY && Shizuku.getUid()==2000 && Shizuku.getVersion()>=13
    }.getOrDefault(false)
    val roles=readProtectedRoles(context)
    val user=Process.myUid()/100000
    val usage=readUsageEvidence(context)
    val listener=NotificationEvidence.accessGranted(context)
    val native=NativeCore.validSnapshot("""{"schema":1,"captured":1,"apps":[{"package":"example.app","uid":10001,"signature":null,"enabled":true,"system":false,"version":"1","updated":1,"declared":[],"granted":[]}]}""")
    val vpn=runCatching { android.net.VpnService.prepare(context)==null }.getOrNull()
    val manager=context.getSystemService(NotificationManager::class.java)
    val notices=runCatching{manager?.areNotificationsEnabled()}.getOrNull()
    val adb=runCatching{Settings.Global.getInt(context.contentResolver,Settings.Global.ADB_ENABLED)}.getOrNull()
    return listOf(
        CapabilityRow("Android","API "+Build.VERSION.SDK_INT,""+Build.MANUFACTURER+" "+Build.MODEL+" · patch "+Build.VERSION.SECURITY_PATCH),
        CapabilityRow("Current profile",if(user==0)"Primary user" else "Other user/profile","Direct control is limited to primary user."),
        CapabilityRow("Rust native engine",if(native)"Self-check passed" else "Unavailable","JNI validation of a bounded schema fixture."),
        CapabilityRow("Shizuku",state.name,if(shell)"ADB shell mode v13+ detected" else "ADB authorization and compatible version required"),
        CapabilityRow("Role evidence",if(roles.complete)"Selected role probes returned" else "Incomplete","Not a complete OEM dependency proof; unknown system apps are excluded."),
        CapabilityRow("Background mode",if(shell&&native&&user==0)"Probe per app" else "Unavailable","Allow/ignore only; no OEM Smart Control or idle exemption guarantee."),
        CapabilityRow("System app control","Not certified","Non-essential system review and OEM adapters are not complete."),
        CapabilityRow("Usage history",if(usage.accessGranted)"Access granted" else "Not granted","Foreground time only; background duration not inferred."),
        CapabilityRow("Notification counts",if(listener&&NotificationEvidence.snapshot().active)"Connected" else if(listener)"Authorized, disconnected" else "Not granted","Package event counts only."),
        CapabilityRow("Direct notification setting",if(shell&&native&&user==0&&Build.VERSION.SDK_INT>=33)"Probe per app" else "Native settings fallback","Android 13+ runtime grant for eligible modern apps; recognized flags and exact grant readback required. No fixed-flag overrides; device testing pending."),
        CapabilityRow("Always-on / lockdown","Not supported","Production manifest opts out. Review existing Android VPN configuration before starting a local session."),
        CapabilityRow("Firewall",when(vpn){true->"VPN consent present";false->"VPN consent required";null->"Unavailable"},"One eligible ordinary app local discard; actual connectivity test required."),
        CapabilityRow("Own notifications",when(notices){true->"Enabled";false->"Disabled";null->"Unavailable"},"Firewall foreground-service notices depend on Android visibility policy."),
        CapabilityRow("ADB setting",when(adb){1->"Enabled";0->"Disabled";else->"Unavailable"},"USB debugging setting only; not proof of wireless pairing or exposure.")
    )
}

@Composable
internal fun CapabilityPanel(){
    val context=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var rows by remember{mutableStateOf<List<CapabilityRow>>(emptyList())}
    var busy by remember{mutableStateOf(true)}
    var error by remember{mutableStateOf(false)}
    LaunchedEffect(revision){
        busy=true;error=false
        try{rows=withContext(Dispatchers.IO){scanCapabilities(context)}}
        catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){rows=emptyList();error=true}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(10.dp)){
        Text("Device capability scanner",style=MaterialTheme.typography.titleLarge)
        Text("Results describe this phone and current authorization, not certified support for every feature.",style=MaterialTheme.typography.bodySmall)
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Refresh capabilities")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(error)Text("Capability evidence unavailable")
        VpnPolicyPanel()
        for(row in rows){
            ElevatedCard(Modifier.fillMaxWidth()){
                Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
                    Text(row.title,style=MaterialTheme.typography.titleSmall)
                    Text(row.status,color=MaterialTheme.colorScheme.primary)
                    Text(row.detail,style=MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
