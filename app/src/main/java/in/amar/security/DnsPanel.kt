package `in`.amar.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun AdBlockDnsPanel(ready:Boolean,quick:Boolean=false,onOpen:()->Unit={}){
    val c=LocalContext.current
    val store=remember(c){DnsStore(c)}
    val scope=rememberCoroutineScope()
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,bengali:String)=if(bn)bengali else en
    var actual by remember{mutableStateOf<DnsState?>(null)}
    var journal by remember{mutableStateOf<DnsJournal?>(null)}
    var network by remember{mutableStateOf("")}
    var eligible by remember{mutableStateOf(false)}
    var known by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var msg by remember{mutableStateOf("")}
    var discard by remember{mutableStateOf(false)}
    suspend fun refresh(){
        known=false
        journal=store.record()
        val snapshot=withContext(Dispatchers.IO){Triple(readDnsState(c),dnsNetworkEvidence(c),dnsMayWrite(c))}
        actual=snapshot.first;network=snapshot.second;eligible=snapshot.third
        known=true
    }
    fun work(action:suspend ()->Unit){
        if(busy)return
        busy=true
        scope.launch{
            try{action();refresh()}
            catch(e:kotlinx.coroutines.CancellationException){throw e}
            catch(_:Exception){known=false;msg=tr("DNS state or recovery unavailable","DNS বা রিকভারি তথ্য পাওয়া যায়নি")}
            finally{busy=false}
        }
    }
    LaunchedEffect(ready){
        busy=true
        try{refresh()}catch(e:kotlinx.coroutines.CancellationException){throw e}
        catch(_:Exception){known=false}
        finally{busy=false}
    }
    val blocked=journal?.let{it.phase!="VERIFIED"||actual!=it.target}==true
    val applyReady=ready&&known&&eligible&&!busy&&actual!=null&&!blocked
    fun apply(p:DnsPreset){work{msg=store.apply(p.host)}}
    fun settings(){runCatching{c.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))}.onFailure{msg=tr("Network settings unavailable","নেটওয়ার্ক সেটিংস পাওয়া যায়নি")}}
    ElevatedCard(Modifier.fillMaxWidth(),colors=CardDefaults.elevatedCardColors(containerColor=MaterialTheme.colorScheme.surfaceContainerHigh)){
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(9.dp)){
            Text(tr("Ad Block DNS","অ্যাড ব্লক DNS"),style=MaterialTheme.typography.titleLarge,modifier=Modifier.semantics{heading()})
            Text(tr("Encrypted Private DNS · one-tap presets","এনক্রিপ্টেড Private DNS · এক ট্যাপে প্রিসেট"),style=MaterialTheme.typography.bodyMedium)
            val label=if(actual?.mode=="hostname")actual?.host.orEmpty() else when(actual?.mode){
                "off"->tr("Off","বন্ধ")
                "opportunistic"->tr("Automatic","অটোমেটিক")
                else->tr("System default / unavailable","সিস্টেম ডিফল্ট / অজানা")
            }
            Text(tr("Configured: ","কনফিগার করা: ")+label,style=MaterialTheme.typography.bodyMedium)
            if(network.isNotBlank())Text(network,style=MaterialTheme.typography.bodySmall)
            Text(tr("Changes device-wide DNS. Filtering varies by provider; some ads (including many video ads) cannot be blocked by DNS. Queries go to the selected provider.",
                "পুরো ডিভাইসের DNS পরিবর্তন হবে। ফিল্টারিং প্রোভাইডার অনুযায়ী আলাদা; অনেক ভিডিও বিজ্ঞাপন DNS দিয়ে বন্ধ হয় না। DNS কুয়েরি নির্বাচিত প্রোভাইডারে যায়।"),style=MaterialTheme.typography.bodySmall)
            if(!ready)Text(tr("Authorize ADB Shizuku for direct Apply. Native settings remain available.","সরাসরি Apply করতে ADB Shizuku অনুমতি দিন। Android সেটিংস ব্যবহার করা যাবে।"),style=MaterialTheme.typography.bodySmall)
            else if(known&&!eligible)Text(tr("Device policy, profile or VPN blocks direct changes.","ডিভাইস পলিসি, প্রোফাইল বা VPN-এর কারণে সরাসরি পরিবর্তন বন্ধ।"),style=MaterialTheme.typography.bodySmall)
            if(blocked)Text(tr("Resolve the saved recovery record before switching.","পরিবর্তনের আগে রিকভারি রেকর্ড সমাধান করুন।"),color=MaterialTheme.colorScheme.error)
            if(quick){
                Button(enabled=applyReady&&actual!=DnsState("hostname",dnsPresets.first().host),onClick={apply(dnsPresets.first())},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){
                    Text(tr("Quick Apply · AdGuard","দ্রুত Apply · AdGuard"))
                }
                OutlinedButton(onClick=onOpen,modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("All DNS options & Family filter","সব DNS ও Family filter"))}
            }else{
                OutlinedButton(enabled=!busy,onClick={work{}},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Refresh actual status","বর্তমান অবস্থা যাচাই"))}
            }
            if(journal!=null){
                OutlinedButton(enabled=ready&&known&&eligible&&!busy,onClick={work{msg=store.restore()}},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Restore previous DNS","আগের DNS ফিরিয়ে আনুন"))}
                if(!quick)TextButton(enabled=!busy,onClick={discard=true}){Text(tr("Keep current DNS / discard recovery","বর্তমান DNS রাখুন / রিকভারি বাদ দিন"))}
            }
            if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
            if(msg.isNotBlank())Text(msg,style=MaterialTheme.typography.bodySmall)
        }
    }
    if(!quick){
        Column(verticalArrangement=Arrangement.spacedBy(10.dp)){
            Text(tr("Choose a DNS provider","DNS প্রোভাইডার বেছে নিন"),style=MaterialTheme.typography.titleMedium)
            for(p in dnsPresets){
                val selected=actual==DnsState("hostname",p.host)
                OutlinedCard(Modifier.fillMaxWidth()){
                    Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(6.dp)){
                        Text(p.name,style=MaterialTheme.typography.titleMedium)
                        Text(p.host,style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.primary)
                        Text(p.detail,style=MaterialTheme.typography.bodySmall)
                        if(selected)Text(tr("Configured on device","ডিভাইসে কনফিগার করা আছে"),style=MaterialTheme.typography.labelMedium)
                        Button(enabled=applyReady&&!selected,onClick={apply(p)},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(if(selected)tr("Applied","প্রয়োগ করা আছে")else tr("Apply","Apply করুন"))}
                        TextButton(onClick={
                            runCatching{c.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Private DNS",p.host))}
                            settings()
                        }){Text(tr("Copy hostname & open Android settings","Hostname কপি করে Android সেটিংস খুলুন"))}
                    }
                }
            }
            Text(tr("A strict DNS server may fail on captive portals or restricted networks. Restore the previous setting or use Android Private DNS settings if connectivity stops.",
                "কিছু Wi-Fi বা সীমাবদ্ধ নেটওয়ার্কে Private DNS কাজ নাও করতে পারে। ইন্টারনেট বন্ধ হলে আগের DNS ফিরিয়ে আনুন অথবা Android Private DNS সেটিংস ব্যবহার করুন।"),style=MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick={settings()},modifier=Modifier.fillMaxWidth().heightIn(min=48.dp)){Text(tr("Open Android network settings","Android নেটওয়ার্ক সেটিংস"))}
        }
    }
    if(discard)AlertDialog(onDismissRequest={discard=false},title={Text(tr("Discard recovery?","রিকভারি বাদ দেবেন?"))},
        text={Text(tr("This removes the saved original DNS only; Android settings do not change.","শুধু আগের DNS-এর সংরক্ষিত তথ্য মুছবে; Android সেটিংস পরিবর্তন হবে না।"))},
        confirmButton={TextButton(onClick={discard=false;work{store.discard();msg=tr("Recovery discarded","রিকভারি বাদ দেওয়া হয়েছে")}}){Text(tr("Confirm","নিশ্চিত করুন"))}},
        dismissButton={TextButton(onClick={discard=false}){Text(tr("Cancel","বাতিল"))}})
}
