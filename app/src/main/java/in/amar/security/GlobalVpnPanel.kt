package `in`.amar.security

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
    val guarded=GuardedWireNative.available
    val monitoring by NormalVpnPreferences.monitoring.collectAsState()
    val serverSnapshot by FreeServerRefresh.state.collectAsState()
    LaunchedEffect(Unit){NormalVpnPreferences.load(c);while(true){FreeServerRefresh.request();kotlinx.coroutines.delay(60000L)}}
    var requestedGuarded by remember{mutableStateOf(false)}
    var providerSetup by remember{mutableStateOf<VpnCountry?>(null)}
    var importCountry by remember{mutableStateOf<VpnCountry?>(null)}
    var setup by remember{mutableStateOf(false)}
    var chooseCountry by remember{mutableStateOf(false)}
    var countryQuery by remember{mutableStateOf("")}
    var freeConfirmed by remember{mutableStateOf(false)}

    var importing by remember{mutableStateOf(false)}
    var notice by remember{mutableStateOf("")}
    val scope=rememberCoroutineScope()
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){r->
        val selected=requested;requested=null
        if(r.resultCode==Activity.RESULT_OK&&selected!=null){
            runCatching{GlobalVpnControllerService.start(c,selected,requestedGuarded)}.onFailure{notice=tr("Cannot safely start VPN. Check notification access and other VPNs.","নিরাপদে VPN চালু করা যায়নি। নোটিফিকেশন ও অন্য VPN পরীক্ষা করুন।")}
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
                    notice=tr("Free profiles added to the selected country pool for this session.","নির্বাচিত দেশের পুলে এই সেশনের জন্য ফ্রি প্রোফাইল যোগ হয়েছে।")
                }catch(_:Exception){notice=tr("Invalid or unsupported VPN profiles. No changes saved.","ভুল বা অসমর্থিত VPN প্রোফাইল। কোনো পরিবর্তন সংরক্ষিত হয়নি।")}
                finally{importing=false}
            }
        }
    }
    fun connect(){
                    notice=""
                    FreeServerRefresh.request()
                    if(!guarded){notice=tr("Secure VPN engine is unavailable.","সিকিউর VPN ইঞ্জিন অনুপলব্ধ।");return}
                    if(CountryVpnProfiles.usable(country).isEmpty()){
                        if(FreeWireProvider.listed(country))providerSetup=country
                        else notice=tr("No compatible free profile is provisioned for this country.","এই দেশের সামঞ্জস্যপূর্ণ ফ্রি প্রোফাইল নেই।")
                        return
                    }
                    if(!GlobalVpnControllerService.notificationReady(c)){
                        if(android.os.Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)
                            notifications.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                        else notice=tr("Enable VPN notifications in Android settings.","Android সেটিংসে VPN নোটিফিকেশন চালু করুন।")
                    }else if(readVpnPolicy(c).startupBlocked)notice=tr("Stop other VPNs first; unknown policy blocks startup.","আগে অন্য VPN বন্ধ করুন; অজানা VPN নীতিতে শুরু হবে না।")
                    else {
                        val consent=VpnService.prepare(c)
                        if(consent!=null){requested=country;requestedGuarded=guarded;permission.launch(consent)}
                        else runCatching{GlobalVpnControllerService.start(c,country,guarded)}.onFailure{notice=tr("Cannot safely start VPN.","নিরাপদে VPN চালু করা যায়নি।")}
                    }

    }
    ElevatedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(32.dp),colors=CardDefaults.elevatedCardColors(containerColor=MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha=.9f))){
        Column(Modifier.padding(18.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Normal VPN","সাধারণ VPN"),style=MaterialTheme.typography.titleLarge)
            Text(tr("Free profiles only · No in-app purchases","শুধু ফ্রি প্রোফাইল · অ্যাপের মধ্যে কোনো কেনাকাটা নয়"),style=MaterialTheme.typography.labelMedium,color=MaterialTheme.colorScheme.primary)
            Text(globalVpnPhase(state.phase,bn),style=MaterialTheme.typography.bodyMedium)
            val rx=state.rxBytes
            val tx=state.txBytes
            if(rx!=null&&tx!=null){
                Text(tr("Tunnel received: ","টানেল ডাউনলোড: ")+android.text.format.Formatter.formatFileSize(c,rx)+" · "+tr("Sent: ","আপলোড: ")+android.text.format.Formatter.formatFileSize(c,tx),style=MaterialTheme.typography.bodySmall)
                Text(tr("Current attempt wire counters; not per-app byte totals.","বর্তমান চেষ্টার টানেল কাউন্টার; অ্যাপভিত্তিক মোট বাইট নয়।"),style=MaterialTheme.typography.bodySmall)
            }
            Row(verticalAlignment=Alignment.CenterVertically){
                Text(tr("Network monitoring","নেটওয়ার্ক মনিটরিং"),modifier=Modifier.weight(1f))
                Switch(checked=monitoring,onCheckedChange={NormalVpnPreferences.setMonitoring(c,it)})
            }
            Text(tr("Off stops ordinary endpoint history and country review, not VPN encryption or known-threat blocking. Known-threat alerts remain; optional imported-list monitoring pauses.","বন্ধ করলে সাধারণ এন্ডপয়েন্ট ইতিহাস ও দেশভিত্তিক পর্যালোচনা বন্ধ হয়, VPN এনক্রিপশন বা পরিচিত থ্রেট ব্লক নয়। পরিচিত থ্রেট সতর্কতা থাকবে; ঐচ্ছিক imported-list মনিটরিং বিরত থাকবে।"),style=MaterialTheme.typography.bodySmall)
            state.latencyMs?.let{Text(tr("Measured handshake latency: ","মাপা handshake latency: ")+"$it ms",style=MaterialTheme.typography.labelMedium)}
            if(state.phase=="qualifying")Text(tr("Checking candidate ","সার্ভার পরীক্ষা: ")+state.attempt+" / "+minOf(10,profiles[country]?.size?:0))
            if(state.phase=="renewal_required")Text(tr("All available profiles have reached their local age limit. Disconnect, then renew through the official provider. Internet remains paused until disconnect.","সব প্রোফাইলের স্থানীয় মেয়াদ শেষ। Disconnect করে অফিসিয়াল প্রোভাইডারে নবীকরণ করুন। Disconnect না করা পর্যন্ত ইন্টারনেট বিরত থাকবে।"),color=MaterialTheme.colorScheme.error)
            if(CountryVpnProfiles.renewalDue(country))Text(tr("VPNBook profile may expire within 24 hours. Generate a new profile before expiry.","VPNBook প্রোফাইল ২৪ ঘণ্টার মধ্যে মেয়াদোত্তীর্ণ হতে পারে। তার আগে নতুন প্রোফাইল তৈরি করুন।"),style=MaterialTheme.typography.bodySmall)
            if(state.active){Text(state.country?.label.orEmpty());Text(tr("Country locked · Automatic retry until connected","দেশ লক করা আছে · সংযোগ না হওয়া পর্যন্ত পুনঃচেষ্টা"),style=MaterialTheme.typography.bodySmall);MotionOutlinedButton(onClick={GlobalVpnControllerService.stop(c)},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Disconnect","সংযোগ বন্ধ"))}}
            else {
                Text(tr("Secure engine checks up to 10 authorized profiles and tries the lowest measured handshake latency first. Exit country verification remains mandatory.","সিকিউর ইঞ্জিন সর্বোচ্চ ১০টি অনুমোদিত প্রোফাইল পরীক্ষা করে কম handshake latency-রটি আগে চেষ্টা করে। দেশ যাচাই বাধ্যতামূলক।"),style=MaterialTheme.typography.bodySmall)
                Text(tr("Selected country","নির্বাচিত দেশ"),style=MaterialTheme.typography.labelLarge)
                MotionOutlinedButton(enabled=!importing,onClick={countryQuery="";chooseCountry=true},modifier=Modifier.fillMaxWidth().heightIn(min=56.dp)){
                    Text(country.flag+"  "+country.label,modifier=Modifier.weight(1f))
                    Text(tr("Change","বদলান"))
                }
                Text(tr("Usable free profiles: ","ব্যবহারযোগ্য ফ্রি প্রোফাইল: ")+CountryVpnProfiles.usable(country).size,style=MaterialTheme.typography.bodySmall)
                MotionOutlinedButton(enabled=!serverSnapshot.loading&&!importing,onClick={FreeServerRefresh.request(true)},modifier=Modifier.fillMaxWidth()){Text(if(serverSnapshot.loading)tr("Refreshing free server list…","ফ্রি সার্ভার তালিকা আপডেট হচ্ছে…")else tr("Refresh server list","সার্ভার তালিকা আপডেট"))}
                if(serverSnapshot.loading)LinearProgressIndicator(Modifier.fillMaxWidth())
                if(serverSnapshot.failed)Text(tr("Directory refresh failed. Last known list is not live availability.","তালিকা আপডেট ব্যর্থ। আগের তালিকা বর্তমান availability নয়।"),style=MaterialTheme.typography.bodySmall)
                val ranked=FreeRelayDirectory.ranked(serverSnapshot.rows,country)
                if(serverSnapshot.checked>0){
                    Text(tr("VPN Gate listed relays: ","VPN Gate তালিকাভুক্ত রিলে: ")+ranked.size+(if(serverSnapshot.stale)tr(" · stale"," · পুরোনো")else ""),style=MaterialTheme.typography.bodyMedium)
                    Text(tr("Updated: ","আপডেট: ")+java.text.DateFormat.getDateTimeInstance().format(java.util.Date(serverSnapshot.checked)),style=MaterialTheme.typography.bodySmall)
                    Text(tr("OpenVPN profile preflight: ","OpenVPN প্রাথমিক প্রোফাইল যাচাই: ")+ranked.count{it.profileMetadata!=null}+tr(" structurally recognized · not connected","টি গঠন শনাক্ত · সংযুক্ত নয়"),style=MaterialTheme.typography.bodySmall)
                    ranked.firstOrNull()?.ping?.let{Text(tr("Lowest directory-reported ping: ","তালিকায় সর্বনিম্ন ping: ")+"$it ms",style=MaterialTheme.typography.bodySmall)}
                }
                Text(tr("VPNBook published endpoints: ","VPNBook প্রকাশিত সার্ভার: ")+FreeWireProvider.serverCount(country)+(if(serverSnapshot.wireStale)tr(" · cached/unverified"," · পুরোনো/যাচাই হয়নি")else ""),style=MaterialTheme.typography.bodySmall)
                if(serverSnapshot.wireFailed)Text(tr("VPNBook list refresh failed; cached endpoints only.","VPNBook তালিকা আপডেট ব্যর্থ; পুরোনো তালিকা মাত্র।"),style=MaterialTheme.typography.bodySmall)
                Text(tr("Automatically refreshes VPN Gate and VPNBook while this page or a verified Normal VPN session is active (15-minute cache). Volunteer OpenVPN relays are discovery only; OpenVPN transport not included. Directory ping is not measured from this phone.","এই পেজ বা যাচাইকৃত Normal VPN চালু থাকলে VPN Gate ও VPNBook তালিকা নিজে আপডেট হয় (১৫ মিনিট cache)। স্বেচ্ছাসেবী OpenVPN রিলে শুধু discovery; OpenVPN engine নেই। তালিকার ping এই ফোন থেকে মাপা নয়।"),style=MaterialTheme.typography.bodySmall)
                Text(tr("Directory lookup contacts VPN Gate and VPNBook over HTTPS; providers see the request IP. No monitored app data is sent.","তালিকা যাচাই HTTPS দিয়ে VPN Gate ও VPNBook-এ যায়; সেবা request IP দেখতে পায়। পর্যবেক্ষিত অ্যাপের ডেটা পাঠানো হয় না।"),style=MaterialTheme.typography.bodySmall)
                Text(tr("Connect checks the VPN exit country using an HTTPS request to Cloudflare. The service sees the VPN exit IP; no credentials are sent. A wrong or unknown country is rejected.","Connect চাপলে Cloudflare-এ HTTPS অনুরোধ দিয়ে VPN-এর IP দেশ যাচাই হবে। সেবা VPN-এর exit IP দেখতে পায়; কোনো credentials পাঠানো হয় না। ভুল বা অজানা দেশ বাতিল হবে।"),style=MaterialTheme.typography.bodySmall)
                MotionButton(enabled=!importing&&(profiles[country]?.isNotEmpty()==true||FreeWireProvider.listed(country)),onClick={connect()},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Connect","সংযোগ করুন"))}
                if(profiles[country].isNullOrEmpty())Text(if(FreeWireProvider.listed(country))tr("Connect opens the official free setup inside this app. Provider verification may be required.","Connect চাপলে অ্যাপের মধ্যেই অফিসিয়াল ফ্রি সেটআপ খুলবে। প্রোভাইডারের যাচাই লাগতে পারে।")else tr("No compatible free profiles for this country yet.","এই দেশের সামঞ্জস্যপূর্ণ ফ্রি প্রোফাইল এখনও নেই।"),color=MaterialTheme.colorScheme.error,style=MaterialTheme.typography.bodySmall)
                MotionTextButton(onClick={setup=!setup;freeConfirmed=false},enabled=!importing){Text(tr("Provider setup","প্রোভাইডার সেটআপ"))}
                if(setup){
                    Text(tr("Use only authorized free full-tunnel WireGuard profiles. Multiple providers may be imported into the same country pool. The app never purchases service or signs into a provider. Profiles remain in memory for this session.","শুধু অনুমোদিত ফ্রি ফুল-টানেল WireGuard প্রোফাইল ব্যবহার করুন। একই দেশে একাধিক প্রোভাইডার যোগ করা যায়। অ্যাপ কোনো পরিষেবা কেনে না বা প্রোভাইডারে লগইন করে না। প্রোফাইল শুধু এই সেশনের মেমোরিতে থাকে।"),style=MaterialTheme.typography.bodySmall)
                    if(country.protonFreeListed)Text(tr("Proton Free requires its own account and authorized configuration; automatic setup is unavailable.","Proton Free-এর নিজস্ব account ও অনুমোদিত configuration প্রয়োজন; অটোমেটিক সেটআপ নেই।"),style=MaterialTheme.typography.bodySmall)
                    if(FreeWireProvider.listed(country))MotionTextButton(onClick={providerSetup=country}){Text(tr("VPNBook — generate / renew free profile","VPNBook — ফ্রি প্রোফাইল তৈরি / নবীকরণ"))}
                    Text(tr("VPNBook may log connection information and free profiles may expire. Check country and provider terms before import. Availability is not guaranteed.","VPNBook কানেকশন তথ্য লগ করতে পারে এবং ফ্রি প্রোফাইলের মেয়াদ শেষ হতে পারে। আমদানির আগে দেশ ও প্রোভাইডারের শর্ত যাচাই করুন।"),style=MaterialTheme.typography.bodySmall)
                    Row(verticalAlignment=Alignment.CenterVertically){
                        MotionCheckbox(checked=freeConfirmed,onCheckedChange={freeConfirmed=it})
                        Text(tr("I confirm these profiles are authorized and free to use.","আমি নিশ্চিত করছি প্রোফাইলগুলি অনুমোদিত ও বিনামূল্যে ব্যবহারযোগ্য।"),modifier=Modifier.weight(1f),style=MaterialTheme.typography.bodySmall)
                    }
                    MotionOutlinedButton(enabled=!importing&&freeConfirmed,onClick={importCountry=country;importer.launch(arrayOf("*/*"))}){Text(tr("Add free profiles","ফ্রি প্রোফাইল যোগ করুন"))}
                    if(!profiles[country].isNullOrEmpty())MotionTextButton(enabled=!importing,onClick={CountryVpnProfiles.clear(country)}){Text(tr("Clear selected country profiles","নির্বাচিত দেশের প্রোফাইল সরান"))}
                }
            }
            Text(tr("Unlimited retries in the selected country while the session is running. No automatic country switching. No always-on. The secure engine retains or hands over its TUN during retries. Leak-proof switching is not certified. Local VPN cannot run simultaneously.","সেশন চলাকালীন নির্বাচিত দেশেই সীমাহীন পুনঃচেষ্টা। নিজে থেকে দেশ পরিবর্তন হবে না। Always-on নয়। সিকিউর ইঞ্জিন retry-তে TUN ধরে রাখে অথবা handover করে। লিক-প্রুফ সুইচিং যাচাই হয়নি। লোকাল VPN একসঙ্গে চলবে না।"),style=MaterialTheme.typography.bodySmall)
            if(notice.isNotBlank())Text(notice,style=MaterialTheme.typography.bodySmall)
        }
    }
    providerSetup?.let{selected->FreeWireSetupPanel(selected,onClose={providerSetup=null},onReady={providerSetup=null;country=selected;connect()})}
    if(chooseCountry)AlertDialog(onDismissRequest={chooseCountry=false},
        title={Text(tr("Choose country","দেশ নির্বাচন করুন"))},
        text={Column(verticalArrangement=Arrangement.spacedBy(8.dp)){
            OutlinedTextField(value=countryQuery,onValueChange={countryQuery=it.take(80)},singleLine=true,modifier=Modifier.fillMaxWidth(),label={Text(tr("Search country","দেশ খুঁজুন"))})
            Column(Modifier.heightIn(max=320.dp).verticalScroll(rememberScrollState())){
                VpnCountry.entries.filter{it.label.contains(countryQuery,true)||it.code.equals(countryQuery,true)}
                    .sortedWith(compareByDescending<VpnCountry>{!profiles[it].isNullOrEmpty()}.thenBy{it.ordinal})
                    .forEach{item->
                        MotionTextButton(onClick={country=item;chooseCountry=false;freeConfirmed=false;notice=""},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
                            Column(Modifier.weight(1f)){
                                Text(item.flag+"  "+item.label)
                                Text(if(!profiles[item].isNullOrEmpty())tr("Profiles loaded","প্রোফাইল লোড আছে") else if(FreeWireProvider.listed(item))tr("Free setup available","ফ্রি সেটআপ আছে")else tr("Not provisioned","প্রোফাইল নেই"),style=MaterialTheme.typography.bodySmall)
                            }
                            if(country==item)Text("✓")
                        }
                    }
            }
        }},
        confirmButton={MotionTextButton(onClick={chooseCountry=false}){Text(tr("Close","বন্ধ করুন"))}})
}
