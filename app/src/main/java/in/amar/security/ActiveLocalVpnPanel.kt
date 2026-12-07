package `in`.amar.security

import android.content.Intent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable internal fun ActiveLocalVpnPanel(){
    val c=LocalContext.current
    val state by FirewallState.state.collectAsState()
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    if(state.target!=null||state.phase=="Starting"){
        OutlinedCard(Modifier.fillMaxWidth()){
            Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                Text(tr("Local VPN session","লোকাল VPN সেশন"),style=MaterialTheme.typography.titleMedium)
                Text(state.phase,style=MaterialTheme.typography.bodySmall)
                Text(tr("This user-started session can continue in the background. It ends on stop, revocation, failure or the selected time limit. No always-on restart.","আপনার চালু করা সেশন ব্যাকগ্রাউন্ডে চলতে পারে। বন্ধ করলে, অনুমতি বাতিল হলে, ত্রুটি হলে বা সময় শেষ হলে বন্ধ হবে। Always-on পুনরায় চালু হবে না।"),style=MaterialTheme.typography.bodySmall)
                MotionOutlinedButton(onClick={c.stopService(Intent(c,LocalFirewallService::class.java))},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Stop local VPN","লোকাল VPN বন্ধ করুন"))}
            }
        }
    }
}
