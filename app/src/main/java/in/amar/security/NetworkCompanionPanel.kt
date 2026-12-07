package `in`.amar.security

import android.app.Activity
import android.content.Intent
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
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch

private const val PCAP_PACKAGE="com.emanuelef.remote_capture"
private fun controlIntent(action:String)=Intent(Intent.ACTION_VIEW).setClassName(PCAP_PACKAGE,PCAP_PACKAGE+".activities.CaptureCtrl").putExtra("action",action)
private fun captureIntent()=controlIntent("start")
    .putExtra("pcap_dump_mode","none")
    .putExtra("root_capture",false)
    .putExtra("tls_decryption",false)
    .putExtra("socks5_enabled",false)
    .putExtra("auto_block_private_dns",false)
    .putExtra("block_quic","never")
    .putExtra("full_payload",false)
    .putExtra("ip_mode","both")

/** Separate, optional companion; never silently start capture, export packets or bypass its consent. */
@Composable internal fun NetworkCompanionPanel(refresh:Int){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    var available by remember{mutableStateOf(false)}
    var version by remember{mutableIntStateOf(0)}
    var running by remember{mutableStateOf<Boolean?>(null)}
    var action by remember{mutableStateOf("")}
    var message by remember{mutableStateOf("")}
    var consent by remember{mutableStateOf(false)}
    var checking by remember{mutableStateOf(false)}
    LaunchedEffect(refresh){
        available=withContext(Dispatchers.IO){runCatching{c.packageManager.getPackageInfo(PCAP_PACKAGE,0);true}.getOrDefault(false)}
        if(!available){running=null;version=0}
    }
    val launcher=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){result->
        val previous=action;action=""
        if(result.resultCode!=Activity.RESULT_OK){
            running=null;message=tr("Companion request declined or unavailable.","অনুরোধ বাতিল হয়েছে বা সেবা পাওয়া যায়নি।")
        }else if(previous=="status"){
            val data=result.data
            running=if(data?.hasExtra("running")==true)data.getBooleanExtra("running",false)else null
            version=data?.getIntExtra("version_code",0)?:0
            message=if(running==null)tr("Status unavailable","অবস্থা অজানা")else ""
        }else if(previous=="stop"){
            running=null;message=tr("Stop request accepted; check capture status to verify.","বন্ধ করার অনুরোধ গৃহীত; স্ট্যাটাস যাচাই করুন।")
        }else{
            running=null
            message=tr("Start request accepted. Verify status or open companion.","শুরুর অনুরোধ গৃহীত। স্ট্যাটাস যাচাই করুন বা companion খুলুন।")
        }
    }
    fun launch(intent:Intent,kind:String){
        action=kind
        runCatching{launcher.launch(intent)}.onFailure{action="";running=null;message=tr("Companion API unavailable","Companion API পাওয়া যায়নি")}
    }
    OutlinedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Background live connection monitor","ব্যাকগ্রাউন্ড লাইভ কানেকশন মনিটর"),style=MaterialTheme.typography.titleMedium)
            Text(tr("After explicit start, the separate VPN app can continue monitoring while Amar Security is not visible. Stop from its ongoing notification or the controls below. No automatic start on opening Amar Security.","অনুমতি দিয়ে চালু করলে Amar Security সামনে না থাকলেও আলাদা VPN অ্যাপ মনিটরিং চালাতে পারে। তার নোটিফিকেশন বা নিচের কন্ট্রোল থেকে বন্ধ করুন। Amar Security খুললেই VPN নিজে থেকে চালু হবে না।"),style=MaterialTheme.typography.bodySmall)
            Text(tr("PCAPdroid is a separate app. It can review app/server connections using a local VPN. Amar Security does not receive packet data or live threat findings from it yet.","PCAPdroid আলাদা অ্যাপ। লোকাল VPN দিয়ে অ্যাপ ও সার্ভার কানেকশন দেখায়। Amar Security এখনও তার প্যাকেট বা লাইভ হুমকির তথ্য পায় না।"),style=MaterialTheme.typography.bodySmall)
            if(!available){
                MotionButton(onClick={runCatching{c.startActivity(Intent(Intent.ACTION_VIEW,Uri.parse("https://f-droid.org/packages/com.emanuelef.remote_capture/")))}.onFailure{message=tr("Browser unavailable","ব্রাউজার পাওয়া যায়নি")}},modifier=Modifier.fillMaxWidth()){Text(tr("Get official PCAPdroid","অফিসিয়াল PCAPdroid নিন"))}
            }else{
                Text(when(running){true->tr("Capture running (last reported)","ক্যাপচার চলছে (সর্বশেষ তথ্য)");false->tr("Capture stopped (last reported)","ক্যাপচার বন্ধ (সর্বশেষ তথ্য)");null->tr("Capture status not verified","ক্যাপচারের অবস্থা অজানা")},style=MaterialTheme.typography.bodySmall)
                MotionOutlinedButton(enabled=action.isEmpty()&&!checking,onClick={launch(controlIntent("get_status"),"status")},modifier=Modifier.fillMaxWidth()){Text(tr("Check capture status","ক্যাপচার স্ট্যাটাস দেখুন"))}
                if(running==false&&version>=92)MotionButton(enabled=action.isEmpty()&&!checking,onClick={consent=true},modifier=Modifier.fillMaxWidth()){Text(tr("Request local VPN monitoring","লোকাল VPN মনিটরিং অনুরোধ"))}
                if(running==true)MotionOutlinedButton(enabled=action.isEmpty()&&!checking,onClick={launch(controlIntent("stop"),"stop")},modifier=Modifier.fillMaxWidth()){Text(tr("Stop monitoring","মনিটরিং বন্ধ করুন"))}
                MotionTextButton(onClick={
                    runCatching{val i=c.packageManager.getLaunchIntentForPackage(PCAP_PACKAGE)?:error("Unavailable");c.startActivity(i)}.onFailure{message=tr("Companion unavailable","Companion পাওয়া যায়নি")}
                }){Text(tr("Open monitor / stop capture","মনিটর খুলুন / ক্যাপচার বন্ধ করুন"))}
            }
            if(checking||action.isNotEmpty())LinearProgressIndicator(Modifier.fillMaxWidth())
            if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
        }
    }
    if(consent)AlertDialog(onDismissRequest={consent=false},title={Text(tr("Start optional local VPN?","ঐচ্ছিক লোকাল VPN চালু করবেন?"))},
        text={Text(tr("PCAPdroid will ask for consent. No packet export or TLS decryption is requested. Existing VPN conflicts block this request. Use PCAPdroid to review or stop capture.","PCAPdroid অনুমতি চাইবে। প্যাকেট এক্সপোর্ট বা TLS decryption অনুরোধ করা হচ্ছে না। অন্য VPN থাকলে অনুরোধ বন্ধ থাকবে।"))},
        confirmButton={MotionTextButton(onClick={
            consent=false;checking=true
            scope.launch{
                try{
                    val policy=withContext(Dispatchers.IO){readVpnPolicy(c)}
                    if(policy.startupBlocked){message=tr("VPN conflict or policy unknown; no capture requested.","VPN সংঘাত বা পলিসি অজানা; ক্যাপচার চালু করা হয়নি.");running=null}
                    else if(running==false&&version>=92&&action.isEmpty())launch(captureIntent(),"start")
                }finally{checking=false}
            }
        }){Text(tr("Continue","এগিয়ে যান"))}},
        dismissButton={MotionTextButton(onClick={consent=false}){Text(tr("Cancel","বাতিল"))}})
}
