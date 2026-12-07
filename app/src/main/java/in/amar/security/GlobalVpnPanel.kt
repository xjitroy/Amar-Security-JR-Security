package `in`.amar.security

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun GlobalVpnPanel(){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val profiles by CountryVpnProfiles.profiles.collectAsState()
    val state by GlobalVpnControllerService.status.collectAsState()
    var country by rememberSaveable{mutableStateOf(state.country?:VpnCountry.CANADA)}
    LaunchedEffect(state.country){state.country?.let{country=it}}
    var requested by remember{mutableStateOf<VpnCountry?>(null)}
    var importCountry by remember{mutableStateOf<VpnCountry?>(null)}
    var setup by remember{mutableStateOf(false)}
    var importing by remember{mutableStateOf(false)}
    var notice by remember{mutableStateOf("")}
    val scope=rememberCoroutineScope()
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){r->
        val selected=requested;requested=null
        if(r.resultCode==Activity.RESULT_OK&&selected!=null){
            runCatching{GlobalVpnControllerService.start(c,selected)}.onFailure{notice=tr("Cannot safely start VPN. Check notification access and other VPNs.","নিরাপদে VPN চালু করা যায়নি। নোটিফিকেশন ও অন্য VPN পরীক্ষা করুন।")}
        }else notice=tr("VPN permission not granted.","VPN অনুমতি দেওয়া হয়নি।")
    }
    val notifications=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){ok->
        notice=if(ok)tr("Notification access granted. Tap Connect again.","নোটিফিকেশন অনুমতি দেওয়া হয়েছে। আবার Connect চাপুন।") else tr("Notifications are required for a visible VPN session.","VPN সেশনের জন্য নোটিফিকেশন প্রয়োজন।")
    }
    val importer=rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()){uris->
        val selected=importCountry;importCountry=null
        if(selected!=null&&uris.isNotEmpty()){
            importing=true
            scope.launch{
                try{
                    val items=withContext(Dispatchers.IO){require(uris.size<=20);uris.map{CountryVpnProfiles.read(c,it)}}
                    CountryVpnProfiles.put(selected,items)
                    notice=tr("Trusted profiles loaded for this app session.","এই অ্যাপ সেশনের জন্য বিশ্বস্ত প্রোফাইল লোড হয়েছে।")
                }catch(_:Exception){notice=tr("Invalid or unsupported VPN profiles. No changes saved.","ভুল বা অসমর্থিত VPN প্রোফাইল। কোনো পরিবর্তন সংরক্ষিত হয়নি।")}
                finally{importing=false}
            }
        }
    }
    ElevatedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp),colors=CardDefaults.elevatedCardColors(containerColor=MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha=.9f))){
        Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Global VPN","গ্লোবাল VPN"),style=MaterialTheme.typography.titleLarge)
            Text(globalVpnPhase(state.phase,bn),style=MaterialTheme.typography.bodyMedium)
            if(state.active){Text(state.country?.label.orEmpty());Text(tr("Country locked · Automatic retry until connected","দেশ লক করা আছে · সংযোগ না হওয়া পর্যন্ত পুনঃচেষ্টা"),style=MaterialTheme.typography.bodySmall);MotionOutlinedButton(onClick={GlobalVpnControllerService.stop(c)},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Disconnect","সংযোগ বন্ধ"))}}
            else {
                VpnCountry.entries.forEach{item->
                    Row(verticalAlignment=Alignment.CenterVertically){
                        RadioButton(selected=country==item,onClick={country=item},enabled=!importing)
                        Text(item.label)
                    }
                }
                Text(tr("Connect checks the VPN exit country using an HTTPS request to Cloudflare. The service sees the VPN exit IP; no credentials are sent. A wrong or unknown country is rejected.","Connect চাপলে Cloudflare-এ HTTPS অনুরোধ দিয়ে VPN-এর IP দেশ যাচাই হবে। সেবা VPN-এর exit IP দেখতে পায়; কোনো credentials পাঠানো হয় না। ভুল বা অজানা দেশ বাতিল হবে।"),style=MaterialTheme.typography.bodySmall)
                MotionButton(enabled=!importing&&profiles[country]?.isNotEmpty()==true,onClick={
                    notice=""
                    if(!GlobalVpnControllerService.notificationReady(c)){
                        if(android.os.Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
                            notifications.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                        else notice=tr("Enable VPN notifications in Android settings.","Android সেটিংসে VPN নোটিফিকেশন চালু করুন।")
                    }else if(readVpnPolicy(c).startupBlocked)notice=tr("Stop other VPNs first; unknown policy blocks startup.","আগে অন্য VPN বন্ধ করুন; অজানা VPN নীতিতে শুরু হবে না।")
                    else {
                        val consent=VpnService.prepare(c)
                        if(consent!=null){requested=country;permission.launch(consent)}
                        else runCatching{GlobalVpnControllerService.start(c,country)}.onFailure{notice=tr("Cannot safely start VPN.","নিরাপদে VPN চালু করা যায়নি।")}
                    }
                },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Connect","সংযোগ করুন"))}
                if(profiles[country].isNullOrEmpty())Text(tr("No verified provider profiles provisioned for this country.","এই দেশের জন্য অনুমোদিত সার্ভার প্রোফাইল নেই।"),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodySmall)
                MotionTextButton(onClick={setup=!setup},enabled=!importing){Text(tr("Provider setup","প্রোভাইডার সেটআপ"))}
                if(setup){
                    Text(tr("Import trusted full-tunnel WireGuard profiles for the selected country. Credentials stay in memory, not GitHub or cloud. Country is your provider's designation, not a verified geolocation.","নির্বাচিত দেশের বিশ্বস্ত ফুল-টানেল WireGuard প্রোফাইল আমদানি করুন। credentials শুধু মেমোরিতে থাকে, GitHub বা ক্লাউডে নয়। প্রোভাইডারের দেশ ও পর্যবেক্ষিত exit IP দেশের মিল থাকতে হবে।"),style=MaterialTheme.typography.bodySmall)
                    MotionOutlinedButton(enabled=!importing,onClick={importCountry=country;importer.launch(arrayOf("*/*"))}){Text(tr("Import profiles","প্রোফাইল আমদানি"))}
                }
            }
            Text(tr("Unlimited retries in the selected country while the session is running. No automatic country switching. No always-on. During reconnect, ordinary internet traffic may resume; leak-proof switching is not certified. Local VPN cannot run simultaneously.","সেশন চলাকালীন নির্বাচিত দেশেই সীমাহীন পুনঃচেষ্টা। নিজে থেকে দেশ পরিবর্তন হবে না। Always-on নয়। পুনঃসংযোগে সাধারণ ইন্টারনেট চলতে পারে; লিক-প্রুফ সুইচিং যাচাই হয়নি। লোকাল VPN একসঙ্গে চলবে না।"),style=MaterialTheme.typography.bodySmall)
            if(notice.isNotBlank())Text(notice,style=MaterialTheme.typography.bodySmall)
        }
    }
}
