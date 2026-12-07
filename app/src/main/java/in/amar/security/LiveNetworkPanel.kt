package `in`.amar.security

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

@Composable internal fun LiveNetworkPanel(apps:List<AppEntry>?,showStart:Boolean=true){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(e:String,b:String)=if(bn)b else e
    val status by LocalMonitorService.status.collectAsState()
    val evidence by LiveNetworkEvidence.state.collectAsState()
    val threats by LiveNetworkThreats.state.collectAsState()
    val publicIntel by PublicNetworkIntelligence.state.collectAsState()
    var message by remember{mutableStateOf("")}
    var expanded by remember{mutableStateOf(false)}
    var search by remember{mutableStateOf("")}
    fun start(){runCatching{LocalMonitorService.start(c)}.onFailure{message=tr("Cannot start local monitoring. Stop other VPNs and check permissions.","লোকাল মনিটরিং চালু হয়নি। অন্য VPN বন্ধ করে অনুমতি দেখুন।")}}
    val consent=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){if(it.resultCode==Activity.RESULT_OK)start()else message=tr("VPN permission not granted","VPN অনুমতি নেই")}
    val notification=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()){message=if(it)tr("Tap Start Monitoring again","আবার Start Monitoring চাপুন")else tr("Notification permission required","নোটিফিকেশন অনুমতি প্রয়োজন")}
    OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
            Text(tr("Live network monitoring","লাইভ নেটওয়ার্ক মনিটরিং"),style=MaterialTheme.typography.titleLarge)
            Text(if(showStart)tr("Built-in local TCP/UDP forwarding candidate. No remote VPN server. Device validation required; unsupported traffic may fail.","বিল্ট-ইন লোকাল TCP/UDP ফরওয়ার্ডিং পরীক্ষামূলক। বাইরের VPN সার্ভার নেই। ফোনে যাচাই প্রয়োজন; অসমর্থিত ট্রাফিক ব্যর্থ হতে পারে।")else tr("Guarded Normal VPN · pre-encryption outgoing samples after exit verification. Experimental.","Guarded Normal VPN · exit যাচাইয়ের পরে এনক্রিপশনের আগের স্যাম্পল। পরীক্ষামূলক।"),style=MaterialTheme.typography.bodySmall)
            if(showStart){
                if(status.active)MotionOutlinedButton(onClick={LocalMonitorService.stop(c)},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Stop monitoring","মনিটরিং বন্ধ করুন"))}
                else MotionButton(enabled=LocalMonitorNative.available,onClick={
                    message=""
                    if(!LocalMonitorService.ready(c)){
                        if(android.os.Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=android.content.pm.PackageManager.PERMISSION_GRANTED)notification.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                        else message=tr("Enable notifications first","আগে নোটিফিকেশন চালু করুন")
                    }else if(readVpnPolicy(c).startupBlocked)message=tr("Stop other VPNs first","আগে অন্য VPN বন্ধ করুন")
                    else VpnService.prepare(c)?.let{consent.launch(it)}?:start()
                },modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Start Monitoring","মনিটরিং শুরু করুন"))}
                if(status.phase=="failed")Text(tr("Local session failed or unavailable","লোকাল সেশন ব্যর্থ বা অনুপলব্ধ"),color=MaterialTheme.colorScheme.error)
            }
            if(message.isNotBlank())Text(message,style=MaterialTheme.typography.bodySmall)
            Text(tr("Observed endpoint records: ","পর্যবেক্ষিত এন্ডপয়েন্ট: ")+evidence.endpoints.size)
            Text(tr("Unsupported packets: ","অসমর্থিত প্যাকেট: ")+evidence.unsupported+" · "+tr("Omitted samples: ","বাদ পড়া স্যাম্পল: ")+evidence.omitted,style=MaterialTheme.typography.bodySmall)
            Text(tr("Older endpoint records replaced: ","পুরোনো এন্ডপয়েন্ট রেকর্ড প্রতিস্থাপিত: ")+evidence.evicted,style=MaterialTheme.typography.bodySmall)
            Text(tr("Outgoing sampled packets, not HTTP requests, full byte totals or confirmed connections. DNS questions are not proof of a domain connection. Unknown/shared UIDs are not guessed.","বহির্গামী প্যাকেটের নমুনা, HTTP request, সম্পূর্ণ বাইট বা সফল কানেকশন নয়। DNS প্রশ্ন ডোমেইন কানেকশনের প্রমাণ নয়। অজানা বা shared UID অনুমান করা হয় না।"),style=MaterialTheme.typography.bodySmall)
            MotionTextButton(onClick={expanded=!expanded}){Text(if(expanded)tr("Hide endpoints","এন্ডপয়েন্ট লুকান")else tr("View endpoints","এন্ডপয়েন্ট দেখুন"))}
            if(expanded){
                OutlinedTextField(value=search,onValueChange={search=it.take(100)},modifier=Modifier.fillMaxWidth(),singleLine=true,label={Text(tr("Search app or endpoint","অ্যাপ বা এন্ডপয়েন্ট খুঁজুন"))})
                val byUid=remember(apps){apps.orEmpty().groupBy{it.uid}}
                evidence.endpoints.filter{row->
                    val label=byUid[row.uid]?.singleOrNull()?.takeIf{it.uniqueUid}?.label.orEmpty()
                    search.isBlank()||label.contains(search,true)||row.ip.contains(search,true)||row.domain?.contains(search,true)==true
                }.take(40).forEach{row->
                    val app=byUid[row.uid]?.singleOrNull()?.takeIf{it.uniqueUid}
                    Text(app?.label?:if(row.uid>=0)tr("UID ","UID ")+row.uid+tr(" · unattributed"," · অ্যাপ অজানা")else tr("Unknown owner","অজানা অ্যাপ"),style=MaterialTheme.typography.titleSmall)
                    Text(row.ip+" · "+row.protocol+" "+row.port+" · "+row.samples+tr(" samples"," স্যাম্পল"),style=MaterialTheme.typography.bodySmall)
                    val country=publicIntel.countries[row.ip]?:threats.countries[row.ip]?.takeIf{threats.expires>System.currentTimeMillis()}
                    Text(tr("IP country: ","IP দেশ: ")+(country?:tr("Unknown","অজানা")),style=MaterialTheme.typography.bodySmall)
                    if(country=="CN")Text(tr("China endpoint · geographic observation, not malware","চীনের এন্ডপয়েন্ট · দেশভিত্তিক তথ্য, ম্যালওয়্যার নয়"),color=MaterialTheme.colorScheme.primary,style=MaterialTheme.typography.bodySmall)
                    row.domain?.let{Text(tr("DNS question: ","DNS প্রশ্ন: ")+it,style=MaterialTheme.typography.bodySmall)}
                    HorizontalDivider()
                }
            }
            Text(tr("Automatic public threat databases","স্বয়ংক্রিয় পাবলিক থ্রেট ডেটাবেস"),style=MaterialTheme.typography.titleMedium)
            if(publicIntel.loading)LinearProgressIndicator(Modifier.fillMaxWidth())
            Text("IP Geolocation by DB-IP (CC BY 4.0) · "+publicIntel.geoMonth.ifBlank{tr("Not loaded","লোড হয়নি")},style=MaterialTheme.typography.bodySmall)
            Text("Feodo Tracker (CC0) · "+(publicIntel.ipCount?.toString()?:tr("Not loaded","লোড হয়নি")),style=MaterialTheme.typography.bodySmall)
            Text("HaGeZi TIF Mini (GPL-3.0) · "+(publicIntel.domainCount?.toString()?:tr("Not loaded","লোড হয়নি")),style=MaterialTheme.typography.bodySmall)
            Text(tr("Database downloads begin during active sampled monitoring. Local lookup only; no observed IP/domain is uploaded. Feeds can be stale, unavailable or contain false positives. DNS questions may not identify the actual website.","সক্রিয় মনিটরিং চললে ডেটাবেস ডাউনলোড শুরু হয়। লোকাল lookup; পর্যবেক্ষিত IP/domain আপলোড হয় না। তালিকা পুরোনো, অনুপলব্ধ বা ভুল হতে পারে। DNS প্রশ্ন প্রকৃত সাইটের প্রমাণ নয়।"),style=MaterialTheme.typography.bodySmall)
            LiveThreatPanel()
            MotionTextButton(onClick={LiveNetworkEvidence.clear()}){Text(tr("Clear session evidence","সেশনের তথ্য মুছুন"))}
        }
    }
}
