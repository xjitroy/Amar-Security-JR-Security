package `in`.amar.security

import android.content.Intent
import android.provider.Settings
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

@Composable internal fun VpnPolicyPanel(){
    val c=LocalContext.current
    var revision by remember{mutableIntStateOf(0)}
    var policy by remember{mutableStateOf<VpnPolicyEvidence?>(null)}
    var busy by remember{mutableStateOf(false)}
    var message by remember{mutableStateOf("")}
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){
        revision++
    }
    val firewall by FirewallState.state.collectAsState()
    LaunchedEffect(revision,firewall.phase){
        busy=true
        try{policy=withContext(Dispatchers.IO){readVpnPolicy(c)}}
        finally{busy=false}
    }
    Column(verticalArrangement=Arrangement.spacedBy(6.dp)){
        Text("VPN policy & compatibility",style=MaterialTheme.typography.titleSmall)
        Text("Read-only device evidence. Amar Security does not currently support always-on or lockdown. Android may restrict visibility of other VPNs and secure settings; a missing value is not proof of a disabled policy.",style=MaterialTheme.typography.bodySmall)
        policy?.let{p->
            Text("Visible VPN network: "+when(p.visibleVpn){true->"Detected";false->"None visible";null->"Unavailable"})
            Text("Reported always-on package: "+(p.configured?.takeIf{it.isNotBlank()} ?: "Not reported"))
            Text("Reported lockdown setting: "+when(p.lockdown){1->"Enabled";0->"Disabled";else->"Not reported"})
            Text(if(!p.readable)"Secure policy evidence unavailable" else if(p.startupBlocked)"New local session blocked by detected conflict or unknown network evidence" else "No visible conflict; Android consent and service checks still required",style=MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(enabled=!busy,onClick={revision++}){Text("Refresh VPN evidence")}
        TextButton(onClick={
            runCatching{launcher.launch(Intent(Settings.ACTION_VPN_SETTINGS))}
                .onFailure{message="Android VPN settings unavailable"}
        }){Text("Review Android VPN settings")}
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(message.isNotBlank())Text(message)
    }
}
