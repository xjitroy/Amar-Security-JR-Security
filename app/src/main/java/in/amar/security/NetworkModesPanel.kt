package `in`.amar.security

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

/** Both user-facing VPN modes share the dashboard, not a second simultaneous VPN slot. */
@Composable internal fun NetworkModesPanel(apps:List<AppEntry>?,refresh:Int,usageGranted:Boolean){
    val c=LocalContext.current
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    val global by GlobalVpnControllerService.status.collectAsState()
    val local by FirewallState.state.collectAsState()
    var normal by rememberSaveable{mutableStateOf(global.active)}
    var selectedPackage by rememberSaveable{mutableStateOf<String?>(null)}
    var query by rememberSaveable{mutableStateOf("")}
    var expanded by rememberSaveable{mutableStateOf(false)}
    LaunchedEffect(global.active,local.target){if(global.active)normal=true else if(local.target!=null)normal=false}
    Text(tr("VPN & Network Security","VPN ও নেটওয়ার্ক সিকিউরিটি"),style=MaterialTheme.typography.titleLarge)
    MotionCard(onClick={normal=false},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.fillMaxWidth().padding(16.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
            Text(tr("Network Monitoring VPN","নেটওয়ার্ক মনিটরিং VPN"),style=MaterialTheme.typography.titleMedium,color=if(!normal)MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface)
            Text(tr("Local analysis · No remote VPN server","লোকাল বিশ্লেষণ · বাইরের VPN সার্ভার নয়"),style=MaterialTheme.typography.bodySmall)
            if(!normal)Text(tr("Selected mode","নির্বাচিত মোড"),style=MaterialTheme.typography.labelMedium)
        }
    }
    MotionCard(onClick={normal=true},modifier=Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
        Column(Modifier.fillMaxWidth().padding(16.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
            Text(tr("Normal VPN","সাধারণ VPN"),style=MaterialTheme.typography.titleMedium,color=if(normal)MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface)
            Text(tr("Free-only · 27 country options","শুধু ফ্রি · ২৭টি দেশের অপশন"),style=MaterialTheme.typography.bodySmall)
            if(normal)Text(tr("Selected mode","নির্বাচিত মোড"),style=MaterialTheme.typography.labelMedium)
        }
    }
    Text(tr("Only one VPN can be active at a time. Selecting a mode does not start or disconnect a VPN.","একসঙ্গে একটি VPN সক্রিয় থাকতে পারে। মোড নির্বাচন করলে নিজে থেকে VPN চালু বা বন্ধ হবে না।"),style=MaterialTheme.typography.bodySmall)
    if(normal){
        ActiveLocalVpnPanel()
        GlobalVpnPanel()
        Text(tr("Normal VPN changes the exit IP. Built-in per-app traffic observation inside its WireGuard tunnel is not available yet.","সাধারণ VPN exit IP পরিবর্তন করে। এর WireGuard টানেলের মধ্যে বিল্ট-ইন অ্যাপভিত্তিক ট্রাফিক পর্যবেক্ষণ এখনও নেই।"),style=MaterialTheme.typography.bodySmall)
    }else{
        if(global.active){
            OutlinedCard(Modifier.fillMaxWidth(),shape=RoundedCornerShape(26.dp)){
                Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                    Text(tr("Normal VPN is active","সাধারণ VPN সক্রিয়"))
                    Text(global.country?.label.orEmpty())
                    MotionOutlinedButton(onClick={GlobalVpnControllerService.stop(c)},modifier=Modifier.fillMaxWidth()){Text(tr("Disconnect Normal VPN","সাধারণ VPN বন্ধ করুন"))}
                }
            }
        }
        ActiveLocalVpnPanel()
        SimpleNetworkReview(apps,refresh,usageGranted)
        Text(tr("Live monitoring","লাইভ মনিটরিং"),style=MaterialTheme.typography.titleMedium)
        Text(tr("Full transparent local monitoring currently uses the optional separate PCAPdroid app. Built-in tests below are limited and may block selected traffic. They are not full internet forwarding.","পূর্ণ স্বচ্ছ লোকাল মনিটরিং বর্তমানে ঐচ্ছিক পৃথক PCAPdroid অ্যাপ দিয়ে হয়। নিচের বিল্ট-ইন পরীক্ষা সীমিত এবং নির্বাচিত ট্রাফিক বন্ধ করতে পারে। এগুলি পূর্ণ ইন্টারনেট ফরওয়ার্ডিং নয়।"),style=MaterialTheme.typography.bodySmall)
        NetworkCompanionPanel(refresh)
        MotionTextButton(onClick={expanded=!expanded}){Text(if(expanded)tr("Hide advanced local review","উন্নত লোকাল রিভিউ লুকান") else tr("Advanced local review","উন্নত লোকাল রিভিউ"))}
        if(expanded){
            OutlinedTextField(value=query,onValueChange={query=it.take(100)},modifier=Modifier.fillMaxWidth(),singleLine=true,label={Text(tr("Find app","অ্যাপ খুঁজুন"))})
            val candidates=remember(apps,query){apps.orEmpty().asSequence().filter{query.isBlank()||it.label.contains(query,true)||it.packageName.contains(query,true)}.take(12).toList()}
            candidates.forEach{a->
                MotionTextButton(onClick={selectedPackage=a.packageName},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
                    Text(a.label+" · "+a.packageName,modifier=Modifier.weight(1f))
                }
            }
            val selected=apps?.firstOrNull{it.packageName==selectedPackage}
            if(selected!=null){
                Text(selected.label,style=MaterialTheme.typography.titleLarge)
                key(selected.packageName,selected.lastUpdated){
                    FirewallPanel(selected)
                    IndicatorReviewPanel(selected)
                }
            }
        }
    }
}
