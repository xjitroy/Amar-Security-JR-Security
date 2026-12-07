package `in`.amar.security

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable internal fun ThreatIsolationPanel(a:AppEntry,bn:Boolean,eligible:Boolean){
    val c=LocalContext.current
    fun tr(e:String,b:String)=if(bn)b else e
    val firewall by FirewallState.state.collectAsState()
    val monitor by LocalMonitorService.status.collectAsState()
    val global by GlobalVpnControllerService.status.collectAsState()
    var confirm by remember(a.packageName,a.lastUpdated){mutableStateOf(false)}
    var message by remember(a.packageName,a.lastUpdated){mutableStateOf("")}
    fun start(){
        if(firewall.target!=null||firewall.phase=="Starting"||monitor.active||global.active||readVpnPolicy(c).startupBlocked){
            message=tr("Disconnect the active VPN first.","আগে সক্রিয় VPN বন্ধ করুন।");return
        }
        runCatching{
            check(LocalMonitorService.ready(c))
            FirewallState.update("Starting")
            LocalFirewallService.start(c,a,observe=false,minutes=0,threatIsolation=true)
        }.onFailure{FirewallState.update("Not started");message=tr("VPN or notification setup unavailable","VPN বা নোটিফিকেশন সেটআপ অনুপলব্ধ")}
    }
    val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){r->
        if(r.resultCode==Activity.RESULT_OK)start()else message=tr("VPN permission not granted","VPN অনুমতি পাওয়া যায়নি")
    }
    if(firewall.target==a.packageName){
        Text(firewall.phase,style=MaterialTheme.typography.bodySmall)
        MotionOutlinedButton(onClick={c.stopService(Intent(c,LocalFirewallService::class.java))}){Text(tr("Stop network isolation","নেটওয়ার্ক বিচ্ছিন্নকরণ বন্ধ করুন"))}
    }else if(eligible){
        MotionOutlinedButton(enabled=firewall.target==null&&firewall.phase!="Starting"&&!monitor.active&&!global.active,onClick={confirm=true},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Isolate app internet · Local VPN","অ্যাপের ইন্টারনেট বিচ্ছিন্ন করুন · Local VPN"))}
        Text(tr("Dedicated selected-app IPv4/IPv6 discard VPN; requires VPN permission, cannot run with another VPN, and ends when stopped or revoked. Does not guarantee blocking system-mediated traffic.","নির্বাচিত অ্যাপের IPv4/IPv6 discard VPN; VPN অনুমতি লাগে, অন্য VPN-এর সঙ্গে চলবে না, বন্ধ বা অনুমতি প্রত্যাহার করলে শেষ হবে। সিস্টেমের মাধ্যমে যাওয়া সব ট্রাফিক বন্ধের নিশ্চয়তা নয়।"),style=MaterialTheme.typography.bodySmall)
    }
    if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
    if(confirm)AlertDialog(onDismissRequest={confirm=false},title={Text(tr("Isolate "+a.label+"?",a.label+"-এর ইন্টারনেট বিচ্ছিন্ন করবেন?"))},text={Text(tr("This selected-app VPN discards routed traffic until stopped. It may interrupt app functions. Other apps are not intentionally routed into this VPN. No system app is disabled or uninstalled.","বন্ধ না করা পর্যন্ত নির্বাচিত অ্যাপের VPN-এ আসা ট্রাফিক বাদ যাবে। অ্যাপের কাজ ব্যাহত হতে পারে। অন্য অ্যাপ ইচ্ছাকৃতভাবে VPN-এ পাঠানো হবে না। কোনো সিস্টেম অ্যাপ Disable বা Uninstall হবে না।"))},
        confirmButton={TextButton(onClick={confirm=false;VpnService.prepare(c)?.let{consent.launch(it)}?:start()}){Text(tr("Confirm isolation","বিচ্ছিন্নকরণ নিশ্চিত করুন"))}},dismissButton={TextButton(onClick={confirm=false}){Text(tr("Cancel","বাতিল"))}})
}
