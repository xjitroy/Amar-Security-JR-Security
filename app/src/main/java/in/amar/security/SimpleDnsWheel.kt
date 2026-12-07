package `in`.amar.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun SimpleDnsWheel(ready:Boolean,refresh:Int){
    val c=LocalContext.current
    val scope=rememberCoroutineScope()
    val store=remember(c){DnsStore(c)}
    val bn=ExperiencePreferences.language(c)=="bn"
    fun tr(en:String,b:String)=if(bn)b else en
    val presets=remember{listOf("Ad block" to "dns.adguard-dns.com","Family" to "family.adguard-dns.com","Security" to "security.cloudflare-dns.com","Safe family" to "family.cloudflare-dns.com")}
    var actual by remember{mutableStateOf<DnsState?>(null)}
    var evidence by remember{mutableStateOf("")}
    var open by remember{mutableStateOf(false)}
    var busy by remember{mutableStateOf(false)}
    var msg by remember{mutableStateOf("")}
    var fallback by remember{mutableStateOf<String?>(null)}
    suspend fun read(){val r=withContext(Dispatchers.IO){readDnsState(c) to dnsNetworkEvidence(c)};actual=r.first;evidence=r.second}
    LaunchedEffect(refresh){read()}
    fun apply(host:String){
        busy=true;fallback=null
        scope.launch{
            try{msg=if(ready)store.apply(host) else tr("Use native Private DNS settings","ফোনের Private DNS সেটিংস ব্যবহার করুন");read()
                if(actual!=DnsState("hostname",host)||!evidence.startsWith("Active:"))fallback=host
            }catch(e:kotlinx.coroutines.CancellationException){throw e}catch(_:Exception){fallback=host;msg=tr("Direct change unavailable","সরাসরি পরিবর্তন সম্ভব নয়")}
            finally{busy=false}
        }
    }
    @Composable fun node(i:Int){
        val (name,host)=presets[i]
        FilledTonalButton(onClick={apply(host)},enabled=!busy,shape=CircleShape,modifier=Modifier.size(86.dp),contentPadding=PaddingValues(6.dp)){
            Text(name,textAlign=TextAlign.Center,style=MaterialTheme.typography.labelMedium)
        }
    }
    Column(Modifier.fillMaxWidth(),horizontalAlignment=Alignment.CenterHorizontally,verticalArrangement=Arrangement.spacedBy(10.dp)){
        Text(tr("Encrypted Private DNS","এনক্রিপ্টেড Private DNS"),style=MaterialTheme.typography.titleLarge)
        if(open)node(0)
        Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.Center,verticalAlignment=Alignment.CenterVertically){
            if(open)node(1)
            Button(onClick={open=!open},shape=CircleShape,modifier=Modifier.size(100.dp),contentPadding=PaddingValues(4.dp)){Text("DNS",style=MaterialTheme.typography.titleLarge)}
            if(open)node(2)
        }
        if(open)node(3)
        Text(actual?.host?:tr("Automatic / unknown","অটোমেটিক / অজানা"))
        Text(evidence,style=MaterialTheme.typography.bodySmall)
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth())
        if(msg.isNotBlank())Text(msg,style=MaterialTheme.typography.bodySmall)
        fallback?.let{host->
            Text(host)
            OutlinedButton(onClick={
                c.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Private DNS",host))
                runCatching{c.startActivity(Intent("android.settings.PRIVATE_DNS_SETTINGS"))}.onFailure{runCatching{c.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))}}
            },modifier=Modifier.heightIn(min=48.dp)){Text(tr("Copy DNS & open settings","DNS কপি ও সেটিংস খুলুন"))}
        }
        TextButton(enabled=!busy,onClick={scope.launch{busy=true;try{msg=store.restore();read()}finally{busy=false}}}){Text(tr("Restore previous DNS","আগের DNS ফিরিয়ে আনুন"))}
        Text(tr("DNS filtering varies. It cannot block every ad or identify all app connections.","DNS সব বিজ্ঞাপন বন্ধ বা সব অ্যাপ কানেকশন শনাক্ত করতে পারে না।"),style=MaterialTheme.typography.bodySmall)
    }
}
